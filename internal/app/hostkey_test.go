package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	ed25519Key = "AAAAC3NzaC1lZDI1NTE5AAAAIExampleEd25519HostKeyBodyForTests"
	rsaKey     = "AAAAB3NzaC1yc2EAAAADAQABAAABExampleRsaHostKeyBodyForTests"
)

func TestParseHostPubkey(t *testing.T) {
	e, ok := parseHostPubkey("ssh-ed25519 " + ed25519Key + " root@guest\n")
	if !ok {
		t.Fatal("well-formed pubkey should parse")
	}
	if e.keyType != "ssh-ed25519" || e.keyB64 != ed25519Key {
		t.Errorf("parsed %+v, want type ssh-ed25519 and the body", e)
	}
	for _, bad := range []string{"", "   ", "ssh-ed25519", "\n"} {
		if _, ok := parseHostPubkey(bad); ok {
			t.Errorf("parseHostPubkey(%q) should report false", bad)
		}
	}
}

func TestParseKeyscanOutput(t *testing.T) {
	out := "# 10.0.0.5:22 SSH-2.0-OpenSSH_9.6\n" +
		"10.0.0.5 ssh-ed25519 " + ed25519Key + "\n" +
		"# 10.0.0.5:22 SSH-2.0-OpenSSH_9.6\n" +
		"10.0.0.5 ssh-rsa " + rsaKey + "\n" +
		"\n" +
		"10.0.0.5 ssh-ed25519 " + ed25519Key + "\n" // duplicate, collapsed

	entries := parseKeyscanOutput(out)
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2 (comments skipped, duplicate collapsed): %+v", len(entries), entries)
	}
	if entries[0].keyType != "ssh-ed25519" || entries[1].keyType != "ssh-rsa" {
		t.Errorf("unexpected types: %+v", entries)
	}
	if got := parseKeyscanOutput(""); len(got) != 0 {
		t.Errorf("empty output should yield no entries, got %+v", got)
	}
	if got := parseKeyscanOutput("# only a comment\n\n"); len(got) != 0 {
		t.Errorf("comment-only output should yield no entries, got %+v", got)
	}
}

func TestMergeKnownHostsAppendsToEmpty(t *testing.T) {
	entries := []hostKeyEntry{
		{keyType: "ssh-ed25519", keyB64: ed25519Key},
		{keyType: "ssh-rsa", keyB64: rsaKey},
	}
	out, changed, err := mergeKnownHosts("", "10.0.0.5", entries)
	if err != nil || !changed {
		t.Fatalf("merge into empty: changed=%v err=%v", changed, err)
	}
	want := "10.0.0.5 ssh-ed25519 " + ed25519Key + "\n10.0.0.5 ssh-rsa " + rsaKey + "\n"
	if out != want {
		t.Errorf("merged =\n%q\nwant\n%q", out, want)
	}
}

func TestMergeKnownHostsPreservesExistingAndAddsNewline(t *testing.T) {
	// Existing content without a trailing newline must not be joined onto the
	// appended line.
	existing := "192.168.1.1 ssh-ed25519 SomeNodeKey"
	out, changed, err := mergeKnownHosts(existing, "10.0.0.5", []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	want := existing + "\n10.0.0.5 ssh-ed25519 " + ed25519Key + "\n"
	if out != want {
		t.Errorf("merged =\n%q\nwant\n%q", out, want)
	}
}

func TestMergeKnownHostsDedupesPresent(t *testing.T) {
	existing := "10.0.0.5 ssh-ed25519 " + ed25519Key + "\n"
	out, changed, err := mergeKnownHosts(existing, "10.0.0.5", []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if changed {
		t.Error("an already-present key must not be appended again")
	}
	if out != existing {
		t.Errorf("content changed: %q", out)
	}
}

func TestMergeKnownHostsDedupesAcrossCommaList(t *testing.T) {
	// A comma-separated host field must count as a match for this host.
	existing := "10.0.0.5,vm.local ssh-ed25519 " + ed25519Key + "\n"
	_, changed, err := mergeKnownHosts(existing, "10.0.0.5", []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if changed {
		t.Error("host listed in a comma-separated field must be treated as present")
	}
}

func TestMergeKnownHostsConflictFailsLoudly(t *testing.T) {
	existing := "10.0.0.5 ssh-ed25519 AAAAStaleDifferentKeyFromAPriorVM\n"
	_, changed, err := mergeKnownHosts(existing, "10.0.0.5", []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}})
	if err == nil {
		t.Fatal("a differing key for the same host+type must be a conflict error")
	}
	if changed {
		t.Error("a conflict must not report a change")
	}
	if !strings.Contains(err.Error(), "different") || !strings.Contains(err.Error(), "10.0.0.5") {
		t.Errorf("conflict message should name the problem and host: %v", err)
	}
}

func TestMergeKnownHostsIgnoresHashedEntries(t *testing.T) {
	// A hashed entry cannot be compared, so it is neither a match nor a conflict:
	// the plain entry is appended alongside it.
	existing := "|1|abc=|def= ssh-ed25519 AAAASomethingHashedAndUnknowable\n"
	out, changed, err := mergeKnownHosts(existing, "10.0.0.5", []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}})
	if err != nil || !changed {
		t.Fatalf("hashed line must not block a plain append: changed=%v err=%v", changed, err)
	}
	if !strings.Contains(out, "10.0.0.5 ssh-ed25519 "+ed25519Key) {
		t.Errorf("expected the plain entry to be appended: %q", out)
	}
}

func TestPinHostKeysToFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	entries := []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}}
	if err := pinHostKeysToFile("10.0.0.5", entries); err != nil {
		t.Fatalf("first pin: %v", err)
	}
	path := filepath.Join(home, ".ssh", "known_hosts")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("known_hosts not written: %v", err)
	}
	if !strings.Contains(string(data), "10.0.0.5 ssh-ed25519 "+ed25519Key) {
		t.Errorf("known_hosts missing the pinned entry: %q", data)
	}
	// The .ssh dir and file must be tightly scoped.
	if fi, _ := os.Stat(path); fi != nil && fi.Mode().Perm() != 0o600 {
		t.Errorf("known_hosts mode = %v, want 0600", fi.Mode().Perm())
	}

	// A second pin of the same key is idempotent: content unchanged.
	if err := pinHostKeysToFile("10.0.0.5", entries); err != nil {
		t.Fatalf("second pin: %v", err)
	}
	data2, _ := os.ReadFile(path)
	if string(data2) != string(data) {
		t.Errorf("re-pinning changed the file:\n%q\n->\n%q", data, data2)
	}
}

func TestPinHostKeysToFileConflictLeavesFileUntouched(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sshDir, "known_hosts")
	original := "10.0.0.5 ssh-ed25519 AAAAStaleDifferentKey\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	err := pinHostKeysToFile("10.0.0.5", []hostKeyEntry{{keyType: "ssh-ed25519", keyB64: ed25519Key}})
	if err == nil {
		t.Fatal("conflicting key must fail")
	}
	data, _ := os.ReadFile(path)
	if string(data) != original {
		t.Errorf("known_hosts must be left untouched on conflict, got %q", data)
	}
}
