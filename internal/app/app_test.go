package app

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc123 test@host"

func TestKeyBodyIgnoresComment(t *testing.T) {
	a := keyBody("ssh-ed25519 AAAAB3 test@host")
	b := keyBody("ssh-ed25519 AAAAB3 someone@other")
	if a != b {
		t.Errorf("key body should ignore the comment: %q vs %q", a, b)
	}
	if a != "ssh-ed25519 AAAAB3" {
		t.Errorf("keyBody = %q", a)
	}
}

func TestAppendKeyIsIdempotent(t *testing.T) {
	first := appendKey("", key)
	second := appendKey(first, key)
	if first != second {
		t.Errorf("appendKey not idempotent:\nfirst:  %q\nsecond: %q", first, second)
	}
	if n := strings.Count(second, "AAAAC3NzaC1lZDI1NTE5AAAAIabc123"); n != 1 {
		t.Errorf("key appears %d times, want 1", n)
	}
}

// TestAppendKeyMatchesDespiteDifferentComment ensures we do not add a duplicate
// entry when the same key is already present under another comment.
func TestAppendKeyMatchesDespiteDifferentComment(t *testing.T) {
	existing := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc123 old-comment\n"
	got := appendKey(existing, key)
	if got != existing {
		t.Errorf("should not append when the key body already exists, got %q", got)
	}
}

func TestAppendKeyPreservesOtherKeys(t *testing.T) {
	existing := "ssh-rsa AAAAOTHER alice@box\n"
	got := appendKey(existing, key)
	if !strings.Contains(got, "AAAAOTHER") {
		t.Error("existing keys must be preserved")
	}
	if !strings.Contains(got, "AAAAC3NzaC1lZDI1NTE5AAAAIabc123") {
		t.Error("new key must be appended")
	}
	if !strings.HasSuffix(got, "\n") {
		t.Error("authorized_keys should end with a newline")
	}
}

func TestAppendKeyHandlesMissingTrailingNewline(t *testing.T) {
	existing := "ssh-rsa AAAAOTHER alice@box" // no trailing newline
	got := appendKey(existing, key)
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 2 {
		t.Errorf("expected 2 key lines, got %d: %q", len(lines), got)
	}
}

func TestRemoveKey(t *testing.T) {
	content := "ssh-rsa AAAAOTHER alice@box\n" + key + "\n"
	got := removeKey(content, key)
	if strings.Contains(got, "AAAAC3NzaC1lZDI1NTE5AAAAIabc123") {
		t.Errorf("key not removed: %q", got)
	}
	if !strings.Contains(got, "AAAAOTHER") {
		t.Errorf("other keys must survive: %q", got)
	}
}

func TestRemoveKeyOnlyEntryYieldsEmpty(t *testing.T) {
	if got := removeKey(key+"\n", key); got != "" {
		t.Errorf("expected empty content, got %q", got)
	}
}

func TestRemoveKeyAbsentIsNoOp(t *testing.T) {
	content := "ssh-rsa AAAAOTHER alice@box\n"
	if got := removeKey(content, key); got != content {
		t.Errorf("removing an absent key changed content: %q", got)
	}
}

func TestKeyPresent(t *testing.T) {
	if !keyPresent(key+"\n", key) {
		t.Error("keyPresent should find an exact match")
	}
	if keyPresent("ssh-rsa AAAAOTHER alice@box\n", key) {
		t.Error("keyPresent matched an unrelated key")
	}
	if keyPresent("", key) {
		t.Error("keyPresent should be false for empty content")
	}
}

func TestShellSingleQuote(t *testing.T) {
	cases := map[string]string{
		"simple":       `'simple'`,
		"has space":    `'has space'`,
		"it's":         `'it'\''s'`,
		"a'b'c":        `'a'\''b'\''c'`,
		"$(rm -rf /)":  `'$(rm -rf /)'`,
		"`whoami`":     "'`whoami`'",
		"semi; danger": `'semi; danger'`,
	}
	for in, want := range cases {
		if got := shellSingleQuote(in); got != want {
			t.Errorf("shellSingleQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestShellSingleQuoteNeutralisesInjection is a security check: the quoted form
// must survive a real shell verbatim, so no metacharacter can escape it. We
// verify by asking /bin/sh to echo it back and comparing byte for byte.
func TestShellSingleQuoteNeutralisesInjection(t *testing.T) {
	inputs := []string{
		"ssh-ed25519 AAAAKEY test@host",
		"key'; rm -rf / #",
		"$(whoami)",
		"`id`",
		"a && b || c; d",
		`back\slash`,
		"quote'inside",
		"$HOME ${PATH}",
	}
	for _, in := range inputs {
		quoted := shellSingleQuote(in)
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+quoted).Output()
		if err != nil {
			t.Fatalf("sh failed for input %q (quoted %s): %v", in, quoted, err)
		}
		if string(out) != in {
			t.Errorf("shell round trip mismatch:\n input  %q\n quoted %s\n output %q", in, quoted, out)
		}
	}
}

func TestIsAgentUnavailable(t *testing.T) {
	yes := []string{
		"proxmox /x: HTTP 500: QEMU guest agent is not running",
		"No QEMU guest agent configured",
		"error: guest agent is not enabled",
	}
	for _, m := range yes {
		if !isAgentUnavailable(errors.New(m)) {
			t.Errorf("should detect agent-unavailable: %q", m)
		}
	}
	no := []string{
		"proxmox /x: HTTP 500: open /root/.ssh/authorized_keys: No such file or directory",
		"connection refused",
	}
	for _, m := range no {
		if isAgentUnavailable(errors.New(m)) {
			t.Errorf("should NOT be treated as agent-unavailable: %q", m)
		}
	}
	if isAgentUnavailable(nil) {
		t.Error("nil error must not be agent-unavailable")
	}
}
