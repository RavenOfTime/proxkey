package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingFileReturnsEmptyConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load on a missing file must not error, got %v", err)
	}
	if len(cfg.Endpoints) != 0 {
		t.Errorf("expected no endpoints, got %d", len(cfg.Endpoints))
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	want := &Config{Endpoints: []Endpoint{
		{Name: "home", APIURL: "https://pve1.local:8006", TokenID: "root@pam!proxkey", SSHUser: "root", InsecureTLS: true},
		{Name: "lab", APIURL: "https://pve2.local:8006", TokenID: "auto@pve!key", SSHUser: "debian", InsecureTLS: false},
	}}
	if err := Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(got.Endpoints))
	}
	for i := range want.Endpoints {
		if got.Endpoints[i] != want.Endpoints[i] {
			t.Errorf("endpoint %d = %+v, want %+v", i, got.Endpoints[i], want.Endpoints[i])
		}
	}
}

// TestSaveNeverWritesSecrets guards the security invariant: token secrets live
// in the Keychain, never in config.json.
func TestSaveNeverWritesSecrets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := Save(&Config{Endpoints: []Endpoint{
		{Name: "home", APIURL: "https://pve1:8006", TokenID: "root@pam!k", SSHUser: "root"},
	}}); err != nil {
		t.Fatal(err)
	}
	path, _ := Path()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("config.json is not valid JSON: %v", err)
	}
	for _, banned := range []string{"secret", "password", "token_secret"} {
		if strings.Contains(strings.ToLower(string(data)), `"`+banned+`"`) {
			t.Errorf("config.json must not contain a %q field:\n%s", banned, data)
		}
	}
}

func TestSavePermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := Save(&Config{}); err != nil {
		t.Fatal(err)
	}
	path, _ := Path()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("config.json perm = %o, want 600", perm)
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Errorf("config dir perm = %o, want 700", perm)
	}
}

func TestAddOrUpdateReplacesByName(t *testing.T) {
	cfg := &Config{}
	cfg.AddOrUpdate(Endpoint{Name: "home", APIURL: "https://old:8006"})
	cfg.AddOrUpdate(Endpoint{Name: "lab", APIURL: "https://lab:8006"})
	cfg.AddOrUpdate(Endpoint{Name: "home", APIURL: "https://new:8006"})

	if len(cfg.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, want 2 (update must not append)", len(cfg.Endpoints))
	}
	ep, ok := cfg.Find("home")
	if !ok {
		t.Fatal("home endpoint missing")
	}
	if ep.APIURL != "https://new:8006" {
		t.Errorf("APIURL = %q, want the updated value", ep.APIURL)
	}
	// Order must be stable: home stays at index 0.
	if cfg.Endpoints[0].Name != "home" {
		t.Errorf("endpoint order changed: %+v", cfg.Endpoints)
	}
}

func TestFindMissing(t *testing.T) {
	cfg := &Config{Endpoints: []Endpoint{{Name: "home"}}}
	if _, ok := cfg.Find("nope"); ok {
		t.Error("Find should report false for an unknown endpoint")
	}
}

func TestEndpointUserDefaultsToRoot(t *testing.T) {
	if got := (Endpoint{}).User(); got != "root" {
		t.Errorf("User() = %q, want root", got)
	}
	if got := (Endpoint{SSHUser: "debian"}).User(); got != "debian" {
		t.Errorf("User() = %q, want debian", got)
	}
}

func TestLoadCorruptFileErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir, _ := Dir()
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte("{not json"), 0o600)

	if _, err := Load(); err == nil {
		t.Fatal("expected an error for a corrupt config file")
	}
}
