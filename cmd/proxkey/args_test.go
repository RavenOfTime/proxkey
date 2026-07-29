package main

import (
	"flag"
	"testing"
)

func newSet() (*flag.FlagSet, *string, *string) {
	fs := flag.NewFlagSet("keyify", flag.ContinueOnError)
	host := fs.String("host", "", "override IP discovery")
	user := fs.String("user", "", "ssh user")
	return fs, host, user
}

// The documented usage puts the guest first, which is exactly the shape Go's
// flag package refuses to parse past.
func TestParseOperandsReadsFlagsAfterTheOperand(t *testing.T) {
	fs, host, user := newSet()
	operands, err := parseOperands(fs, []string{"122", "--host", "10.0.0.175", "--user", "ubuntu"})
	if err != nil {
		t.Fatalf("parseOperands: %v", err)
	}
	if len(operands) != 1 || operands[0] != "122" {
		t.Fatalf("operands = %v, want [122]", operands)
	}
	if *host != "10.0.0.175" {
		t.Errorf("--host after the guest name was dropped: %q", *host)
	}
	if *user != "ubuntu" {
		t.Errorf("--user after the guest name was dropped: %q", *user)
	}
}

func TestParseOperandsStillAcceptsFlagsFirst(t *testing.T) {
	fs, host, _ := newSet()
	operands, err := parseOperands(fs, []string{"--host", "10.0.0.1", "myvm"})
	if err != nil {
		t.Fatalf("parseOperands: %v", err)
	}
	if len(operands) != 1 || operands[0] != "myvm" {
		t.Fatalf("operands = %v, want [myvm]", operands)
	}
	if *host != "10.0.0.1" {
		t.Errorf("host = %q", *host)
	}
}

// A flag's value must never be mistaken for a positional argument.
func TestParseOperandsDoesNotStealFlagValues(t *testing.T) {
	fs, host, _ := newSet()
	operands, err := parseOperands(fs, []string{"--host", "10.0.0.175", "122", "--user", "root"})
	if err != nil {
		t.Fatalf("parseOperands: %v", err)
	}
	if len(operands) != 1 || operands[0] != "122" {
		t.Fatalf("operands = %v, want only the guest [122]", operands)
	}
	if *host != "10.0.0.175" {
		t.Errorf("host = %q", *host)
	}
}

func TestParseOperandsNoArgs(t *testing.T) {
	fs, _, _ := newSet()
	operands, err := parseOperands(fs, nil)
	if err != nil {
		t.Fatalf("parseOperands: %v", err)
	}
	if len(operands) != 0 {
		t.Fatalf("operands = %v, want none", operands)
	}
}

func TestParseOperandsReportsUnknownFlags(t *testing.T) {
	fs, _, _ := newSet()
	fs.SetOutput(discard{})
	if _, err := parseOperands(fs, []string{"122", "--nope"}); err == nil {
		t.Fatal("an unknown flag must be an error, not silently ignored")
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
