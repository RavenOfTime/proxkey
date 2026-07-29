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
