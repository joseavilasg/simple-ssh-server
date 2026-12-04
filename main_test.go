package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return signer
}

func startTestServer(t *testing.T, password string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	go serve(listener, buildServerConfig("root", password, testSigner(t)))
	return listener.Addr().String()
}

func dial(t *testing.T, addr, password string) (*ssh.Client, error) {
	t.Helper()
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

func TestPasswordAuthentication(t *testing.T) {
	addr := startTestServer(t, "secret")

	if client, err := dial(t, addr, "wrong"); err == nil {
		client.Close()
		t.Fatal("connection with the wrong password succeeded")
	}

	client, err := dial(t, addr, "secret")
	if err != nil {
		t.Fatalf("connection with the right password failed: %v", err)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	session.Close()
}

func TestShellStartsAfterPTYRequest(t *testing.T) {
	cmd := getShellCommand()
	if _, err := os.Stat(cmd.Path); err != nil {
		t.Skipf("shell not available: %v", err)
	}

	addr := startTestServer(t, "secret")
	client, err := dial(t, addr, "secret")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("request pty: %v", err)
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}

	if err := session.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}

	if _, err := stdin.Write([]byte("echo MARKER_OK\n")); err != nil {
		t.Fatalf("write command: %v", err)
	}

	found := make(chan bool, 1)
	go func() {
		reader := bufio.NewReader(stdout)
		for {
			line, err := reader.ReadString('\n')
			if strings.Contains(line, "MARKER_OK") {
				found <- true
				return
			}
			if err != nil {
				found <- false
				return
			}
		}
	}()

	select {
	case ok := <-found:
		if !ok {
			t.Fatal("shell closed before running the command")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timeout waiting for shell output")
	}

	stdin.Write([]byte("exit\n"))
	stdin.Close()
	if err := session.Wait(); err != nil {
		t.Logf("wait returned: %v", err)
	}
}

func TestExecCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec runs through /bin/bash")
	}

	addr := startTestServer(t, "secret")
	client, err := dial(t, addr, "secret")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	out, err := session.CombinedOutput("echo MARKER_EXEC")
	if err != nil {
		t.Logf("exec returned: %v", err)
	}
	if !strings.Contains(string(out), "MARKER_EXEC") {
		t.Fatalf("exec did not run the command; output: %q", out)
	}
}

func TestResolveSetting(t *testing.T) {
	t.Setenv("SSH_PASSWORD", "from-env")

	if got := resolveSetting("", "SSH_PASSWORD"); got != "from-env" {
		t.Fatalf("empty flag: got %q, want %q", got, "from-env")
	}
	if got := resolveSetting("from-flag", "SSH_PASSWORD"); got != "from-flag" {
		t.Fatalf("flag set: got %q, want %q", got, "from-flag")
	}

	t.Setenv("SSH_PASSWORD", "")
	if got := resolveSetting("", "SSH_PASSWORD"); got != "" {
		t.Fatalf("empty environment: got %q, want empty", got)
	}
}
