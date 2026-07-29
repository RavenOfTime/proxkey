package main

import (
	"flag"
	"testing"

	"github.com/RavenOfTime/proxkey/internal/config"
)

// newSpawnSet mirrors the flag set built in cmdSpawn, so the parsing behaviour
// (defaults, and flags appearing in any order) is covered without touching the
// network.
func newSpawnSet() *flag.FlagSet {
	fs := flag.NewFlagSet("spawn", flag.ContinueOnError)
	fs.String("name", "", "")
	fs.String("node", "", "")
	fs.String("os", "26.04", "")
	fs.Int("cores", 2, "")
	fs.Int("mem", 2048, "")
	fs.Int("disk", 10, "")
	fs.String("storage", "", "")
	fs.String("template", "auto", "")
	fs.String("user", "ubuntu", "")
	fs.String("endpoint", "", "")
	return fs
}

func TestSpawnFlagDefaults(t *testing.T) {
	fs := newSpawnSet()
	if err := fs.Parse([]string{"--name", "web"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := fs.Lookup("os").Value.String(); got != "26.04" {
		t.Errorf("--os default = %q, want 26.04 (latest LTS)", got)
	}
	if got := fs.Lookup("cores").Value.String(); got != "2" {
		t.Errorf("--cores default = %q, want 2", got)
	}
	if got := fs.Lookup("disk").Value.String(); got != "10" {
		t.Errorf("--disk default = %q, want 10", got)
	}
	if got := fs.Lookup("template").Value.String(); got != "auto" {
		t.Errorf("--template default = %q, want auto", got)
	}
	if got := fs.Lookup("user").Value.String(); got != "ubuntu" {
		t.Errorf("--user default = %q, want ubuntu", got)
	}
}

func TestSpawnFlagsParseAllValues(t *testing.T) {
	fs := newSpawnSet()
	args := []string{
		"--name", "db", "--node", "pve2", "--os", "24.04",
		"--cores", "4", "--mem", "4096", "--disk", "40",
		"--storage", "tank", "--template", "9001", "--user", "admin", "--endpoint", "home",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := map[string]string{
		"name": "db", "node": "pve2", "os": "24.04", "cores": "4",
		"mem": "4096", "disk": "40", "storage": "tank", "template": "9001",
		"user": "admin", "endpoint": "home",
	}
	for name, exp := range want {
		if got := fs.Lookup(name).Value.String(); got != exp {
			t.Errorf("--%s = %q, want %q", name, got, exp)
		}
	}
}

func TestResolveSpawnEndpoint(t *testing.T) {
	single := &config.Config{Endpoints: []config.Endpoint{{Name: "home"}}}
	if ep, err := resolveSpawnEndpoint(single, ""); err != nil || ep.Name != "home" {
		t.Errorf("single endpoint should be chosen automatically, got %q (%v)", ep.Name, err)
	}

	multi := &config.Config{Endpoints: []config.Endpoint{{Name: "a"}, {Name: "b"}}}
	if _, err := resolveSpawnEndpoint(multi, ""); err == nil {
		t.Error("multiple endpoints with no --endpoint must be an error")
	}
	if ep, err := resolveSpawnEndpoint(multi, "b"); err != nil || ep.Name != "b" {
		t.Errorf("named endpoint should resolve, got %q (%v)", ep.Name, err)
	}
	if _, err := resolveSpawnEndpoint(multi, "nope"); err == nil {
		t.Error("unknown endpoint name must be an error")
	}
	if _, err := resolveSpawnEndpoint(&config.Config{}, ""); err == nil {
		t.Error("no endpoints must be an error")
	}
}
