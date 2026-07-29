package app

import "testing"

// TestValidGuestAction pins the lifecycle action allow-list: exactly the four
// recognised actions pass, everything else (including surrounding whitespace's
// content, empty, and near-misses) is rejected before any Proxmox call.
func TestValidGuestAction(t *testing.T) {
	cases := []struct {
		action string
		want   bool
	}{
		{"start", true},
		{"shutdown", true},
		{"reboot", true},
		{"delete", true},
		{" start ", true}, // trimmed
		{"", false},
		{"stop", false},    // hard stop is not exposed as a quick-action
		{"restart", false}, // the UI verb is "restart"; the action is "reboot"
		{"destroy", false},
		{"START", false}, // case-sensitive
	}
	for _, tc := range cases {
		if got := ValidGuestAction(tc.action); got != tc.want {
			t.Errorf("ValidGuestAction(%q) = %v, want %v", tc.action, got, tc.want)
		}
	}
}
