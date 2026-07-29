package sshcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func block(name string, vmid int, ip, user string) Block {
	return Block{Endpoint: "home", VMID: vmid, Name: name, HostName: ip, User: user}
}

func TestRenderShape(t *testing.T) {
	got := Render(block("web", 100, "10.0.0.5", "root"))
	want := `# proxkey:begin home/100
Host web
  HostName 10.0.0.5
  User root
  IdentityAgent "~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"
# proxkey:end home/100
`
	if got != want {
		t.Errorf("Render mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestUpsertAddsBlock(t *testing.T) {
	out := Upsert("", block("web", 100, "10.0.0.5", "root"))
	if !strings.Contains(out, "Host web") {
		t.Fatalf("block not added: %q", out)
	}
	keys := ParseKeys(out)
	if len(keys) != 1 || keys[0] != "home/100" {
		t.Errorf("keys = %v, want [home/100]", keys)
	}
}

// TestUpsertIsIdempotent is the core guarantee: applying the same block twice
// must not duplicate it.
func TestUpsertIsIdempotent(t *testing.T) {
	b := block("web", 100, "10.0.0.5", "root")
	once := Upsert("", b)
	twice := Upsert(once, b)
	if once != twice {
		t.Errorf("second Upsert changed content:\nonce:\n%s\ntwice:\n%s", once, twice)
	}
	if n := strings.Count(twice, "# proxkey:begin home/100"); n != 1 {
		t.Errorf("begin marker appears %d times, want 1", n)
	}
}

// TestUpsertUpdatesInPlace verifies an IP/user change rewrites the existing
// block rather than appending a second one, and preserves position.
func TestUpsertUpdatesInPlace(t *testing.T) {
	content := Upsert("", block("web", 100, "10.0.0.5", "root"))
	content = Upsert(content, block("db", 200, "10.0.0.6", "root"))
	updated := Upsert(content, block("web", 100, "192.168.1.9", "admin"))

	if n := strings.Count(updated, "# proxkey:begin home/100"); n != 1 {
		t.Fatalf("duplicate block after update: %d markers\n%s", n, updated)
	}
	if strings.Contains(updated, "10.0.0.5") {
		t.Error("old HostName should be gone")
	}
	if !strings.Contains(updated, "HostName 192.168.1.9") {
		t.Error("new HostName missing")
	}
	if !strings.Contains(updated, "User admin") {
		t.Error("new User missing")
	}
	// The unrelated block must survive intact.
	if !strings.Contains(updated, "Host db") || !strings.Contains(updated, "HostName 10.0.0.6") {
		t.Error("unrelated block was damaged")
	}
	// Order must be preserved: home/100 still before home/200.
	if strings.Index(updated, "home/100") > strings.Index(updated, "home/200") {
		t.Error("block order was not preserved on update")
	}
}

func TestRemoveKey(t *testing.T) {
	content := Upsert("", block("web", 100, "10.0.0.5", "root"))
	content = Upsert(content, block("db", 200, "10.0.0.6", "root"))

	out, removed := RemoveKey(content, "home/100")
	if !removed {
		t.Fatal("expected removal")
	}
	if strings.Contains(out, "home/100") || strings.Contains(out, "Host web") {
		t.Errorf("block still present:\n%s", out)
	}
	if !strings.Contains(out, "Host db") {
		t.Errorf("unrelated block removed:\n%s", out)
	}

	// Removing again is a no-op.
	out2, removed2 := RemoveKey(out, "home/100")
	if removed2 {
		t.Error("second removal should report false")
	}
	if out2 != out {
		t.Error("second removal changed content")
	}
}

func TestRemoveAllLeavesCleanFile(t *testing.T) {
	content := Upsert("", block("web", 100, "10.0.0.5", "root"))
	out, _ := RemoveKey(content, "home/100")
	if strings.TrimSpace(out) != "" {
		t.Errorf("expected empty content, got %q", out)
	}
}

func TestPreservesForeignContent(t *testing.T) {
	existing := "# hand written\nHost bastion\n  HostName 1.2.3.4\n"
	out := Upsert(existing, block("web", 100, "10.0.0.5", "root"))
	if !strings.Contains(out, "Host bastion") {
		t.Error("foreign content lost on add")
	}
	out, _ = RemoveKey(out, "home/100")
	if !strings.Contains(out, "Host bastion") {
		t.Error("foreign content lost on remove")
	}
	if strings.Contains(out, "Host web") {
		t.Error("managed block not removed")
	}
}

func TestParseBlocks(t *testing.T) {
	content := Upsert("", block("web", 100, "10.0.0.5", "root"))
	content = Upsert(content, block("db", 200, "10.0.0.6", "admin"))

	blocks := ParseBlocks(content)
	if len(blocks) != 2 {
		t.Fatalf("got %d blocks, want 2", len(blocks))
	}
	if blocks[0].Endpoint != "home" || blocks[0].VMID != 100 || blocks[0].Name != "web" ||
		blocks[0].HostName != "10.0.0.5" || blocks[0].User != "root" {
		t.Errorf("block 0 = %+v", blocks[0])
	}
	if blocks[1].VMID != 200 || blocks[1].User != "admin" {
		t.Errorf("block 1 = %+v", blocks[1])
	}
}

// --- file-level round trip --------------------------------------------------

func TestFileRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := WriteBlock(block("web", 100, "10.0.0.5", "root")); err != nil {
		t.Fatalf("WriteBlock: %v", err)
	}
	has, err := HasBlock("home", 100)
	if err != nil || !has {
		t.Fatalf("HasBlock = %v, %v; want true, nil", has, err)
	}

	// Permissions: config.d must be 0700, the conf file 0600.
	confPath, _ := ConfPath()
	fi, err := os.Stat(confPath)
	if err != nil {
		t.Fatalf("stat conf: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("conf perm = %o, want 600", perm)
	}
	di, err := os.Stat(filepath.Dir(confPath))
	if err != nil {
		t.Fatalf("stat config.d: %v", err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Errorf("config.d perm = %o, want 700", perm)
	}

	alias, ok, err := FindBlockAlias("home", 100)
	if err != nil || !ok || alias != "web" {
		t.Errorf("FindBlockAlias = %q, %v, %v", alias, ok, err)
	}

	// Rewriting with a new IP must not duplicate.
	if err := WriteBlock(block("web", 100, "10.9.9.9", "root")); err != nil {
		t.Fatalf("WriteBlock update: %v", err)
	}
	blocks, _ := AllBlocks()
	if len(blocks) != 1 {
		t.Fatalf("got %d blocks after update, want 1", len(blocks))
	}
	if blocks[0].HostName != "10.9.9.9" {
		t.Errorf("HostName = %q, want 10.9.9.9", blocks[0].HostName)
	}

	removed, err := RemoveBlock("home", 100)
	if err != nil || !removed {
		t.Fatalf("RemoveBlock = %v, %v", removed, err)
	}
	has, _ = HasBlock("home", 100)
	if has {
		t.Error("block still present after removal")
	}
}

func TestEnsureIncludeCreatesConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := EnsureInclude(); err != nil {
		t.Fatalf("EnsureInclude: %v", err)
	}
	path := filepath.Join(home, ".ssh", "config")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.HasPrefix(string(data), includeLine) {
		t.Errorf("Include must be first line, got:\n%s", data)
	}
	fi, _ := os.Stat(path)
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("config perm = %o, want 600", perm)
	}
}

func TestEnsureIncludeIsIdempotent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".ssh", "config")
	first, _ := os.ReadFile(path)

	if err := EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(path)

	if string(first) != string(second) {
		t.Errorf("EnsureInclude not idempotent:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	if n := strings.Count(string(second), includeLine); n != 1 {
		t.Errorf("Include line appears %d times, want 1", n)
	}
}

func TestEnsureIncludePrependsToExistingConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	original := "Host myserver\n  HostName 1.2.3.4\n  User bob\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	got := string(data)

	if !strings.HasPrefix(got, includeLine) {
		t.Errorf("Include must be the first line, got:\n%s", got)
	}
	if !strings.Contains(got, "Host myserver") {
		t.Error("existing config content was lost")
	}
	if !strings.Contains(got, "User bob") {
		t.Error("existing config body was lost")
	}
}

// TestEnsureIncludeMovesMisplacedLine covers an Include that exists but is not
// first — ssh applies Host-block options in first-match order, so position
// matters.
func TestEnsureIncludeMovesMisplacedLine(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	original := "Host myserver\n  HostName 1.2.3.4\n" + includeLine + "\n"
	os.WriteFile(filepath.Join(sshDir, "config"), []byte(original), 0o600)

	if err := EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	got := string(data)

	if !strings.HasPrefix(got, includeLine) {
		t.Errorf("Include should have been moved to the top:\n%s", got)
	}
	if n := strings.Count(got, includeLine); n != 1 {
		t.Errorf("Include line appears %d times, want 1:\n%s", n, got)
	}
	if !strings.Contains(got, "Host myserver") {
		t.Error("existing content lost")
	}
}
