package main

import (
	"strings"
	"testing"
)

func TestSplitAddons(t *testing.T) {
	cases := map[string][]string{
		"":                       nil,
		"ingress":                {"ingress"},
		"dns,ingress":            {"dns", "ingress"},
		" dns , hostpath , gpu ": {"dns", "hostpath", "gpu"},
		",,ingress,,":            {"ingress"},
	}
	for in, want := range cases {
		got := splitAddons(in)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("splitAddons(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSplitIPRange(t *testing.T) {
	start, end, err := splitIPRange(" 10.42.0.50 - 10.42.0.99 ")
	if err != nil {
		t.Fatalf("splitIPRange: %v", err)
	}
	if start != "10.42.0.50" || end != "10.42.0.99" {
		t.Errorf("got %q-%q", start, end)
	}
	for _, bad := range []string{"", "10.42.0.50", "-10.42.0.99", "10.42.0.50-"} {
		if _, _, err := splitIPRange(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}
