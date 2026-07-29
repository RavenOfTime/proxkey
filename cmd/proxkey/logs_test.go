package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStripVerbose(t *testing.T) {
	tests := []struct {
		name     string
		in       []string
		wantArgs []string
		wantV    bool
	}{
		{"absent", []string{"list", "--endpoint", "home"}, []string{"list", "--endpoint", "home"}, false},
		{"long flag mid", []string{"spawn", "--verbose", "--name", "web"}, []string{"spawn", "--name", "web"}, true},
		{"single dash", []string{"-verbose", "doctor"}, []string{"doctor"}, true},
		{"trailing", []string{"list", "--verbose"}, []string{"list"}, true},
		{"empty", nil, []string{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotArgs, gotV := stripVerbose(tt.in)
			if gotV != tt.wantV {
				t.Errorf("verbose = %v, want %v", gotV, tt.wantV)
			}
			if len(gotArgs) != len(tt.wantArgs) {
				t.Fatalf("args = %v, want %v", gotArgs, tt.wantArgs)
			}
			for i := range gotArgs {
				if gotArgs[i] != tt.wantArgs[i] {
					t.Fatalf("args = %v, want %v", gotArgs, tt.wantArgs)
				}
			}
		})
	}
}

func TestTailLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log.txt")
	if err := os.WriteFile(path, []byte("one\ntwo\nthree\nfour\nfive\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := tailLines(path, 2)
	if err != nil {
		t.Fatalf("tailLines: %v", err)
	}
	if len(got) != 2 || got[0] != "four" || got[1] != "five" {
		t.Errorf("tailLines(2) = %v, want [four five]", got)
	}

	// Asking for more lines than exist returns them all.
	got, err = tailLines(path, 100)
	if err != nil {
		t.Fatalf("tailLines: %v", err)
	}
	if len(got) != 5 {
		t.Errorf("tailLines(100) returned %d lines, want 5", len(got))
	}

	// A missing file is reported as not-exist so the caller can handle it.
	if _, err := tailLines(filepath.Join(dir, "nope.txt"), 5); !os.IsNotExist(err) {
		t.Errorf("expected not-exist error, got %v", err)
	}
}
