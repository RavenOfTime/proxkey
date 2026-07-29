package secretive

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSocketPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	got, err := SocketPath()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")
	if got != want {
		t.Errorf("SocketPath = %q, want %q", got, want)
	}
}

func TestSocketExistsFalseWhenMissing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if SocketExists() {
		t.Error("SocketExists should be false in an empty HOME")
	}
}

func TestEnvOverridesSSHAuthSock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "/tmp/some-other-agent.sock")

	env, err := Env()
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, kv := range env {
		if strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
			found = append(found, kv)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected exactly one SSH_AUTH_SOCK entry, got %v", found)
	}
	if strings.Contains(found[0], "some-other-agent") {
		t.Errorf("pre-existing SSH_AUTH_SOCK must be replaced, got %q", found[0])
	}
	if !strings.Contains(found[0], "Secretive") {
		t.Errorf("SSH_AUTH_SOCK should point at the Secretive socket, got %q", found[0])
	}
}

func TestFirstKeyLine(t *testing.T) {
	out := []byte("ssh-ed25519 AAAAC3Nza1 secretive@mac\nssh-ed25519 AAAAC3Nza2 second@mac\n")
	got, err := FirstKeyLine(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "ssh-ed25519 AAAAC3Nza1 secretive@mac"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFirstKeyLineSkipsBlanksAndComments(t *testing.T) {
	out := []byte("\n# a comment\n\nssh-ed25519 AAAAKEY test@host\n")
	got, err := FirstKeyLine(out)
	if err != nil {
		t.Fatal(err)
	}
	if got != "ssh-ed25519 AAAAKEY test@host" {
		t.Errorf("got %q", got)
	}
}

func TestFirstKeyLineNoIdentities(t *testing.T) {
	_, err := FirstKeyLine([]byte("The agent has no identities.\n"))
	if err == nil {
		t.Fatal("expected an error when the agent has no identities")
	}
	if !strings.Contains(err.Error(), "no keys") {
		t.Errorf("error should be actionable, got %v", err)
	}
}

func TestFirstKeyLineEmpty(t *testing.T) {
	if _, err := FirstKeyLine(nil); err == nil {
		t.Fatal("expected an error for empty output")
	}
}

// --- PublicKey() with a fake ssh-add ----------------------------------------

// fakeAgent sets up a temp HOME containing a stand-in Secretive socket and puts
// a fake `ssh-add` on PATH that emits the given stdout and exit code.
func fakeAgent(t *testing.T, stdout string, exitCode int) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)

	sockPath, err := SocketPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	script := "#!/bin/sh\ncat <<'PROXKEY_EOF'\n" + stdout + "\nPROXKEY_EOF\nexit " +
		strconv.Itoa(exitCode) + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh-add"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestPublicKeySuccess(t *testing.T) {
	want := "ssh-ed25519 AAAAC3NzaKEY secretive@mac"
	fakeAgent(t, want, 0)

	got, err := PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestPublicKeyNoIdentities is a regression test: ssh-add -L exits 1 and writes
// "The agent has no identities." to STDOUT, so the actionable message must not
// be replaced by a bare "exit status 1".
func TestPublicKeyNoIdentities(t *testing.T) {
	fakeAgent(t, "The agent has no identities.", 1)

	_, err := PublicKey()
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "exit status") {
		t.Errorf("error must be actionable, not an exit code: %v", err)
	}
	if !strings.Contains(err.Error(), "Secure Enclave key") {
		t.Errorf("error should tell the user to create a key, got: %v", err)
	}
}

func TestPublicKeyMissingSocket(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, err := PublicKey()
	if err == nil {
		t.Fatal("expected an error when the socket is missing")
	}
	if !strings.Contains(err.Error(), "Install Secretive") {
		t.Errorf("error should include the install hint, got: %v", err)
	}
}
