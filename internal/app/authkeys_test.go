package app

import "testing"

const probeKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc123 test@host"

// A substring match would call every one of these "already authorized". Only
// the plain entry actually grants the interactive access keyify promises.
func TestKeyStatus_DistinguishesRestrictedEntries(t *testing.T) {
	cases := []struct {
		name       string
		content    string
		present    bool
		restricted bool
	}{
		{
			name:    "absent",
			content: "ssh-rsa AAAAOTHER alice@box\n",
		},
		{
			name:    "plain entry",
			content: probeKey + "\n",
			present: true,
		},
		{
			name:    "different comment still matches",
			content: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc123 someone-else@other\n",
			present: true,
		},
		{
			name:       "forced command only",
			content:    `command="/usr/bin/backup",no-pty ` + probeKey + "\n",
			present:    true,
			restricted: true,
		},
		{
			name:       "from restriction only",
			content:    `from="10.0.0.0/8" ` + probeKey + "\n",
			present:    true,
			restricted: true,
		},
		{
			name:    "restricted and plain both present",
			content: `command="/x" ` + probeKey + "\n" + probeKey + "\n",
			present: true,
		},
		{
			name:    "commented out does not count",
			content: "# " + probeKey + "\n",
		},
		{
			name:    "key body appearing inside a comment does not count",
			content: "ssh-rsa AAAAOTHER alice@box # rotated from AAAAC3NzaC1lZDI1NTE5AAAAIabc123\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			present, restricted := keyStatus(tc.content, probeKey)
			if present != tc.present {
				t.Errorf("present = %v, want %v", present, tc.present)
			}
			if restricted != tc.restricted {
				t.Errorf("restricted = %v, want %v", restricted, tc.restricted)
			}
		})
	}
}

// A key present only under a forced command must still get a clean entry added,
// otherwise keyify reports success while leaving the operator without the access
// they asked for.
func TestAppendKey_AddsCleanEntryAlongsideRestrictedOne(t *testing.T) {
	restricted := `command="/usr/bin/backup" ` + probeKey + "\n"
	got := appendKey(restricted, probeKey)
	if got == restricted {
		t.Fatal("appendKey must add an unrestricted entry when only a restricted one exists")
	}
	present, stillRestricted := keyStatus(got, probeKey)
	if !present || stillRestricted {
		t.Errorf("after append: present=%v restricted=%v, want present and unrestricted", present, stillRestricted)
	}
	// The original restricted entry must be preserved, not rewritten.
	if !contains(got, `command="/usr/bin/backup"`) {
		t.Error("the pre-existing restricted entry must be left intact")
	}
}

func TestAppendKey_IdempotentForPlainEntry(t *testing.T) {
	content := probeKey + "\n"
	if got := appendKey(content, probeKey); got != content {
		t.Errorf("appendKey should be a no-op, got %q", got)
	}
}

// Revoke must clear restricted entries too, or a forced-command grant survives
// a revoke that reports success.
func TestRemoveKey_RemovesRestrictedEntries(t *testing.T) {
	content := "ssh-rsa AAAAOTHER alice@box\n" +
		`command="/usr/bin/backup",no-pty ` + probeKey + "\n" +
		probeKey + "\n"

	got := removeKey(content, probeKey)
	if present, _ := keyStatus(got, probeKey); present {
		t.Errorf("key still present after removeKey: %q", got)
	}
	if !contains(got, "alice@box") {
		t.Errorf("unrelated key was removed: %q", got)
	}
}

func TestSplitKey_RejectsMalformed(t *testing.T) {
	for _, s := range []string{"", "   ", "ssh-ed25519", "\n"} {
		if _, _, ok := splitKey(s); ok {
			t.Errorf("splitKey(%q) should report failure", s)
		}
	}
	typ, body, ok := splitKey("  ssh-ed25519 AAAA comment here  ")
	if !ok || typ != "ssh-ed25519" || body != "AAAA" {
		t.Errorf("splitKey = (%q, %q, %v)", typ, body, ok)
	}
}

// A malformed key must never match everything.
func TestKeyStatus_MalformedKeyMatchesNothing(t *testing.T) {
	if present, _ := keyStatus("ssh-ed25519 AAAA x\n", ""); present {
		t.Error("an empty key must not match")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
