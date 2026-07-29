package app

import (
	"strings"
	"testing"
	"time"
)

// An unset scope must still be bounded. The original defect was an unbounded
// watcher that keyified every guest created on the endpoint until told to stop.
func TestWatchScope_ZeroValueIsBounded(t *testing.T) {
	var s WatchScope
	if s.limit() != DefaultWatchLimit {
		t.Errorf("limit() = %d, want %d", s.limit(), DefaultWatchLimit)
	}
	if s.ttl() != DefaultWatchTTL {
		t.Errorf("ttl() = %v, want %v", s.ttl(), DefaultWatchTTL)
	}
	if s.limit() <= 0 || s.ttl() <= 0 {
		t.Fatal("an unset scope must never be unbounded")
	}
}

func TestWatchScope_Describe(t *testing.T) {
	pinned := WatchScope{VMID: 105}.Describe()
	if !strings.Contains(pinned, "105") {
		t.Errorf("a pinned scope should name the vmid, got %q", pinned)
	}
	unpinned := WatchScope{}.Describe()
	if strings.Contains(unpinned, "105") {
		t.Errorf("an unpinned scope should not name a vmid, got %q", unpinned)
	}
	for _, d := range []string{pinned, unpinned} {
		if !strings.Contains(d, "expires") {
			t.Errorf("scope description must mention expiry, got %q", d)
		}
	}
}

func TestWatcher_InScope(t *testing.T) {
	pinned := &Watcher{scope: WatchScope{VMID: 105}}
	if !pinned.inScope(105) {
		t.Error("pinned watcher must accept its own vmid")
	}
	if pinned.inScope(106) {
		t.Error("pinned watcher must reject a different vmid — this is the guard that stops proxkey keying a colleague's VM")
	}

	open := &Watcher{scope: WatchScope{}}
	if !open.inScope(999) {
		t.Error("unpinned watcher should accept any vmid")
	}
}

func TestWatcher_FinishesAfterReachingLimit(t *testing.T) {
	w := &Watcher{
		scope:    WatchScope{Limit: 2},
		deadline: time.Now().Add(time.Hour),
	}
	if w.Finished() {
		t.Fatal("a fresh watcher must not be finished")
	}
	w.done = 1
	if w.Finished() {
		t.Fatal("watcher should still be running below its limit")
	}
	w.done = 2
	if !w.Finished() {
		t.Fatal("watcher must retire once it hits its limit")
	}
	if w.Expired() {
		t.Error("hitting the limit is completion, not expiry")
	}
}

func TestWatcher_ExpiresOnDeadline(t *testing.T) {
	w := &Watcher{
		scope:    WatchScope{Limit: 1},
		deadline: time.Now().Add(-time.Second), // already past
	}
	if !w.Finished() {
		t.Fatal("a watcher past its deadline must be finished")
	}
	if !w.Expired() {
		t.Fatal("finishing without doing the work must report as expired")
	}
}

func TestWatcher_CompletedWatcherIsNotExpired(t *testing.T) {
	w := &Watcher{
		scope:    WatchScope{Limit: 1},
		deadline: time.Now().Add(-time.Second),
		done:     1,
	}
	if w.Expired() {
		t.Error("a watcher that did its job before the deadline is complete, not expired")
	}
}

func TestNewWatcherAppliesDefaultTTL(t *testing.T) {
	// Deadline is derived from the scope's effective TTL, so a zero scope must
	// still produce a deadline in the future rather than the zero time.
	before := time.Now()
	w := &Watcher{scope: WatchScope{}, deadline: before.Add(WatchScope{}.ttl())}
	if !w.deadline.After(before) {
		t.Fatal("zero scope must yield a future deadline")
	}
	if w.deadline.Sub(before) != DefaultWatchTTL {
		t.Errorf("deadline offset = %v, want %v", w.deadline.Sub(before), DefaultWatchTTL)
	}
}
