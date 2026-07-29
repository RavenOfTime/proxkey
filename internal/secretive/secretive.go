// Package secretive locates the Secretive Secure Enclave ssh-agent socket and
// extracts the user's public key by shelling out to ssh-add -L against it.
package secretive

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// socketRel is the Secretive agent socket path relative to the user's home dir.
const socketRel = "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"

// InstallHint is shown when the socket is missing.
const InstallHint = "Secretive SecretAgent socket not found. Install Secretive from " +
	"https://github.com/maxgoedjen/secretive, create a Secure Enclave key, and ensure " +
	"the SecretAgent is running."

// SocketPath returns the absolute path to the Secretive agent socket.
func SocketPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, socketRel), nil
}

// SocketExists reports whether the Secretive agent socket is present.
func SocketExists() bool {
	p, err := SocketPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Env returns an environment slice with SSH_AUTH_SOCK pointed at the Secretive
// socket, suitable for passing to exec.Cmd.Env for ssh / ssh-add invocations.
func Env() ([]string, error) {
	sock, err := SocketPath()
	if err != nil {
		return nil, err
	}
	env := os.Environ()
	// Remove any pre-existing SSH_AUTH_SOCK, then append ours.
	filtered := env[:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
			filtered = append(filtered, kv)
		}
	}
	return append(filtered, "SSH_AUTH_SOCK="+sock), nil
}

// PublicKey returns the first public key line reported by ssh-add -L against the
// Secretive agent (e.g. "ssh-ed25519 AAAA... comment").
func PublicKey() (string, error) {
	if !SocketExists() {
		return "", fmt.Errorf("%s", InstallHint)
	}
	env, err := Env()
	if err != nil {
		return "", err
	}
	cmd := exec.Command("ssh-add", "-L")
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	// ssh-add -L exits 1 when the agent holds no identities, and prints that
	// notice on stdout (not stderr), so parse stdout before judging the exit
	// code — otherwise a useful message is lost behind "exit status 1".
	key, keyErr := FirstKeyLine(stdout.Bytes())
	if keyErr == nil {
		return key, nil
	}
	if strings.Contains(stdout.String(), "no identities") {
		return "", keyErr // actionable: "create a Secure Enclave key"
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return "", fmt.Errorf("ssh-add -L against Secretive agent: %s", msg)
	}
	return "", keyErr
}

// FirstKeyLine returns the first non-empty, non-comment key line from ssh-add -L
// output. Split out for testability.
func FirstKeyLine(out []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "The agent has no identities") {
			return "", fmt.Errorf("Secretive agent has no keys; create a Secure Enclave key in Secretive")
		}
		return line, nil
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no public key returned by Secretive agent")
}
