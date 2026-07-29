package app

import "testing"

// Synthetic `ip -4 neigh show` output covering the states that must not be trusted.
const neighTable = `10.0.0.1 dev vmbr0 lladdr 00:11:22:33:44:55 REACHABLE
10.0.0.50 dev vmbr0 lladdr bc:24:11:00:00:01 STALE
10.0.0.77 dev vmbr0 lladdr de:ad:be:ef:00:01 FAILED
10.0.0.78 dev vmbr0  INCOMPLETE
10.0.0.90 dev vmbr1 lladdr aa:bb:cc:dd:ee:01 DELAY
`

func TestMatchNeighborFindsMAC(t *testing.T) {
	ip, err := matchNeighbor(neighTable, []string{"BC:24:11:00:00:01"})
	if err != nil {
		t.Fatalf("matchNeighbor: %v", err)
	}
	if ip != "10.0.0.50" {
		t.Errorf("ip = %q, want 10.0.0.50 (MAC match must be case-insensitive)", ip)
	}
}

func TestMatchNeighborPrefersFirstMAC(t *testing.T) {
	ip, err := matchNeighbor(neighTable, []string{"aa:bb:cc:dd:ee:01", "bc:24:11:00:00:01"})
	if err != nil {
		t.Fatalf("matchNeighbor: %v", err)
	}
	if ip != "10.0.0.90" {
		t.Errorf("ip = %q, want the net0 MAC's address 10.0.0.90", ip)
	}
}

func TestMatchNeighborSkipsDeadEntries(t *testing.T) {
	if ip, err := matchNeighbor(neighTable, []string{"de:ad:be:ef:00:01"}); err == nil {
		t.Errorf("FAILED entry must not be reported as an address, got %q", ip)
	}
}

func TestMatchNeighborPrefersReachableOverStale(t *testing.T) {
	table := `10.0.0.5 dev vmbr0 lladdr bc:24:11:00:00:01 STALE
10.0.0.6 dev vmbr0 lladdr bc:24:11:00:00:01 REACHABLE
`
	ip, err := matchNeighbor(table, []string{"bc:24:11:00:00:01"})
	if err != nil {
		t.Fatalf("matchNeighbor: %v", err)
	}
	if ip != "10.0.0.6" {
		t.Errorf("ip = %q, want the REACHABLE entry 10.0.0.6", ip)
	}
}

func TestMatchNeighborNoMatch(t *testing.T) {
	if _, err := matchNeighbor(neighTable, []string{"11:22:33:44:55:66"}); err == nil {
		t.Fatal("expected an error when the MAC is absent from the table")
	}
	if _, err := matchNeighbor("", []string{"11:22:33:44:55:66"}); err == nil {
		t.Fatal("expected an error for an empty table")
	}
}
