package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

type exitStatusMsg struct {
	Status uint32
}

// RFC 4254 Section 6.5.
type execMsg struct {
	Command string
}

var (
	password       = flag.String("pass", "", "SSH password (env: SSH_PASSWORD)")
	username       = flag.String("user", "root", "SSH username, default is root")
	port           = flag.String("port", "2222", "SSH port, default is 2222")
	privateKeyPath = flag.String("key", "ssh_host_rsa_key", "Path to private key file, default is ssh_host_rsa_key")
	keyPassphrase  = flag.String("key-pass", "", "Passphrase for the host key (env: SSH_KEY_PASSPHRASE)")
)

// getShellCommand returns the appropriate shell command based on OS
func getShellCommand() *exec.Cmd {
	if runtime.GOOS == "windows" {
		// Git Bash path on Windows
		return exec.Command("C:\\Program Files\\Git\\bin\\bash.exe", "--login", "-i")
	}
	// Default Unix/Linux shell
	return exec.Command("/bin/bash", "-i")
}

func handleConnection(nConn net.Conn, config *ssh.ServerConfig) {
	if nConn == nil {
		log.Println("nConn is nil")
		return
	}
	if config == nil {
		log.Println("config is nil")
		return
	}

	_, chans, reqs, err := ssh.NewServerConn(nConn, config)
	if err != nil {
		log.Printf("Failed to establish SSH connection: %v", err)
		return
	}

	log.Printf("New SSH connection from %s", nConn.RemoteAddr().String())

	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}

		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Printf("Could not accept channel: %v", err)
			continue
		}

		go handleRequests(channel, requests)
	}
}

func runExecCommand(command string, ch ssh.Channel) {
	cmd := exec.Command("/bin/bash", "-c", command)
	cmd.Stdout = ch
	cmd.Stderr = ch.Stderr()
	cmd.Stdin = ch
	cmd.Run()
	fmt.Println("exec command: ", command)
	ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
	ch.Close()
}

func handleRequests(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()

	if runtime.GOOS == "windows" {
		handleWindowsSession(channel, requests)
		return
	}
	handleUnixSession(channel, requests)
}

func handleWindowsSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	cmd := exec.Command("C:\\Program Files\\Git\\bin\\bash.exe", "--login", "-i")

	// Setup working directory
	cmd.Dir = os.Getenv("USERPROFILE")

	// Enhanced environment variables
	cmd.Env = append(os.Environ(),
		"TERM=xterm-256color",
		"PATH=C:\\Program Files\\Git\\bin;C:\\Program Files\\Git\\usr\\bin;C:\\Program Files\\Git\\mingw64\\bin;"+os.Getenv("PATH"),
		"HOME="+os.Getenv("USERPROFILE"),
		"SHELL=C:\\Program Files\\Git\\bin\\bash.exe",
		"MSYSTEM=MINGW64",
		"CHERE_INVOKING=1",
		"PS1=\\[\\033[32m\\]\\u@\\h\\[\\033[0m\\]:\\[\\033[34m\\]\\w\\[\\033[0m\\]\\$ ", // Set colored prompt
	)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		log.Printf("Failed to create stdin pipe: %v", err)
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		log.Printf("Failed to create stdout pipe: %v", err)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		log.Printf("Failed to create stderr pipe: %v", err)
		return
	}

	if err := cmd.Start(); err != nil {
		log.Printf("Failed to start command: %v", err)
		return
	}

	go handleWindowsRequests(stdin, channel, requests)
	go copyAndClose(stdin, channel)
	go copyWindowsOutput(stderr, channel, false)
	copyWindowsOutput(stdout, channel, true)
	cmd.Wait()
}

func handleWindowsRequests(stdin io.WriteCloser, channel ssh.Channel, requests <-chan *ssh.Request) {
	interactive := false
	for req := range requests {
		fmt.Printf("Request type %s\n", req.Type)
		switch req.Type {
		case "shell":
			interactive = true
			io.WriteString(stdin, "export TERM=xterm-256color\n")
			io.WriteString(stdin, "cd \"$HOME\"\n")
			io.WriteString(stdin, "clear\n")
			req.Reply(true, nil)
		case "pty-req":
			interactive = true
			termLen := req.Payload[3]
			w, h := parseDims(req.Payload[termLen+4:])
			log.Printf("Terminal size: %dx%d", w, h)
			req.Reply(true, nil)
		case "subsystem", "exec":
			channel.Write([]byte("Request of type subsystem or exec are not suppprted\n"))
			req.Reply(false, nil)
		case "window-change":
			if interactive {
				w, h := parseDims(req.Payload)
				log.Printf("Window size changed: %dx%d", w, h)
			}
		}
	}
}

func copyAndClose(dst io.WriteCloser, src io.Reader) {
	io.Copy(dst, src)
	dst.Close()
}

func copyWindowsOutput(src io.Reader, channel ssh.Channel, leadingCR bool) {
	buf := make([]byte, 32*1024)
	for {
		nr, err := src.Read(buf)
		if nr > 0 {
			writeWindowsLines(channel, buf[:nr], leadingCR)
		}
		if err != nil {
			return
		}
	}
}

func writeWindowsLines(channel ssh.Channel, data []byte, leadingCR bool) {
	if leadingCR {
		channel.Write([]byte("\r"))
	}
	lines := bytes.Split(data, []byte("\n"))
	for i, line := range lines {
		if i == len(lines)-1 {
			channel.Write(line)
			continue
		}
		channel.Write(append(line, '\r', '\n'))
	}
}

type unixSession struct {
	channel ssh.Channel
	mu      sync.Mutex
	shell   *os.File
	size    *pty.Winsize
}

func handleUnixSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	session := &unixSession{channel: channel}
	for req := range requests {
		fmt.Printf("Request type: %s\n", req.Type)
		switch req.Type {
		case "shell":
			session.handleShell(req)
		case "pty-req":
			session.handlePTY(req)
		case "window-change":
			session.handleWindowChange(req)
		case "subsystem":
			channel.Write([]byte("Request of type subsystem is not suppprted\n"))
			req.Reply(false, nil)
		case "exec":
			handleExec(req, channel)
		}
	}
}

func (s *unixSession) startShell() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shell != nil {
		return nil
	}

	f, err := pty.Start(getShellCommand())
	if err != nil {
		return err
	}
	s.shell = f
	if s.size != nil {
		pty.Setsize(f, s.size)
	}

	go func() {
		io.Copy(f, s.channel)
		f.Close()
	}()
	go func() {
		io.Copy(s.channel, f)
		s.channel.Close()
	}()
	return nil
}

func (s *unixSession) handleShell(req *ssh.Request) {
	if err := s.startShell(); err != nil {
		log.Printf("Failed to start shell: %v", err)
		req.Reply(false, nil)
		return
	}
	req.Reply(true, nil)
}

func (s *unixSession) handlePTY(req *ssh.Request) {
	termLen := req.Payload[3]
	w, h := parseDims(req.Payload[termLen+4:])
	term := string(req.Payload[4 : termLen+4])
	log.Printf("pty-req '%s' %dx%d", term, w, h)

	s.mu.Lock()
	s.size = &pty.Winsize{Rows: uint16(h), Cols: uint16(w)}
	if s.shell != nil {
		pty.Setsize(s.shell, s.size)
	}
	s.mu.Unlock()
	req.Reply(true, nil)
}

func (s *unixSession) handleWindowChange(req *ssh.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shell == nil {
		return
	}
	w, h := parseDims(req.Payload)
	pty.Setsize(s.shell, &pty.Winsize{Rows: uint16(h), Cols: uint16(w)})
}

func handleExec(req *ssh.Request, channel ssh.Channel) {
	var msg execMsg
	if err := ssh.Unmarshal(req.Payload, &msg); err != nil {
		log.Printf("error parsing ssh execMsg: %s\n", err)
		req.Reply(false, nil)
		return
	}
	fmt.Printf("Subsystem request: %s", msg.Command)
	go func() {
		runExecCommand(msg.Command, channel)
		ex := exitStatusMsg{Status: 0}
		if _, err := channel.SendRequest("exit-status", false, ssh.Marshal(&ex)); err != nil {
			log.Printf("unable to send status: %v", err)
		}
		channel.Close()
	}()
	req.Reply(true, nil)
}

func parseDims(b []byte) (width, height int) {
	width = int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	height = int(b[4])<<24 | int(b[5])<<16 | int(b[6])<<8 | int(b[7])
	return
}

func resolveSetting(flagValue, envName string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv(envName)
}

func buildServerConfig(username, loginPass string, hostKey ssh.Signer) *ssh.ServerConfig {
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == username &&
				subtle.ConstantTimeCompare([]byte(loginPass), pass) == 1 {
				return nil, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		},
	}
	config.AddHostKey(hostKey)
	return config
}

func serve(listener net.Listener, config *ssh.ServerConfig) {
	for {
		nConn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("failed to accept incoming connection: %v", err)
			}
			return
		}
		go handleConnection(nConn, config)
	}
}

func main() {
	flag.Parse()

	loginPass := resolveSetting(*password, "SSH_PASSWORD")
	if *username == "" || loginPass == "" {
		log.Fatal("Username and password are required. Use -user and -pass, or set SSH_PASSWORD")
	}

	privateBytes, err := os.ReadFile(*privateKeyPath)
	if err != nil {
		log.Fatal("Failed to load private key: ", err)
	}

	passphrase := resolveSetting(*keyPassphrase, "SSH_KEY_PASSPHRASE")
	var signer ssh.Signer
	if passphrase == "" {
		signer, err = ssh.ParsePrivateKey(privateBytes)
	} else {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(privateBytes, []byte(passphrase))
	}
	if err != nil {
		log.Fatal("Failed to parse private key. If it is encrypted, set -key-pass or SSH_KEY_PASSPHRASE: ", err)
	}

	config := buildServerConfig(*username, loginPass, signer)

	host := fmt.Sprintf("0.0.0.0:%s", *port)
	listener, err := net.Listen("tcp", host)
	if err != nil {
		log.Fatal("failed to listen for connection: ", err)
	}
	log.Printf("Listening on %s... (OS: %s)", host, runtime.GOOS)

	serve(listener, config)
}
