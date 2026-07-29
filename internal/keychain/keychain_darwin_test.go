//go:build darwin

package keychain

import "testing"

// TestRoundTrip exercises the real login Keychain, so it is skipped in short
// mode. It uses a dedicated account name and always cleans up after itself.
func TestRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("touches the real Keychain; skipped in -short mode")
	}
	const acct = "proxkey-selftest-probe"
	const secret = "s3cr3t-value-Ø-\n\t" // non-ASCII and control bytes must survive
	defer Delete(acct)

	if err := Set(acct, secret); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := Get(acct)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != secret {
		t.Fatalf("Get = %q, want %q", got, secret)
	}

	// Set on an existing account must update in place, not duplicate.
	if err := Set(acct, "rotated"); err != nil {
		t.Fatalf("Set(update): %v", err)
	}
	if got, _ := Get(acct); got != "rotated" {
		t.Fatalf("after update Get = %q, want %q", got, "rotated")
	}

	if err := Delete(acct); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := Get(acct); err != ErrNotFound {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
	if err := Delete(acct); err != nil {
		t.Fatalf("Delete of missing item should succeed, got %v", err)
	}
}
