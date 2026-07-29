package proxmox

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFormatAndNormalizeFingerprint(t *testing.T) {
	const hexFP = "a41f9c228e07b3d4"
	formatted := FormatFingerprint(hexFP)
	if want := "A4:1F:9C:22:8E:07:B3:D4"; formatted != want {
		t.Errorf("FormatFingerprint = %q, want %q", formatted, want)
	}
	// Formatting then normalizing must round-trip, so a fingerprint copied out
	// of openssl output compares equal to one we stored.
	if got := NormalizeFingerprint(formatted); got != hexFP {
		t.Errorf("round trip = %q, want %q", got, hexFP)
	}
	if got := NormalizeFingerprint("  A4:1F 9C-22:8E:07:B3:D4 "); got != hexFP {
		t.Errorf("NormalizeFingerprint with mixed separators = %q, want %q", got, hexFP)
	}
}

// TestPinnedClientAcceptsMatchingCertificate proves the pin actually gates the
// connection rather than merely being recorded.
func TestPinnedClientAcceptsMatchingCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	want := Fingerprint(srv.Certificate())

	c := New(srv.URL, "t", "s", Options{CertSHA256: want})
	if _, err := c.ClusterResources(); err != nil {
		t.Fatalf("request with correct pin failed: %v", err)
	}

	// The same fingerprint in openssl's display format must work too.
	c2 := New(srv.URL, "t", "s", Options{CertSHA256: FormatFingerprint(want)})
	if _, err := c2.ClusterResources(); err != nil {
		t.Fatalf("request with colon-formatted pin failed: %v", err)
	}
}

func TestPinnedClientRejectsDifferentCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	// A syntactically valid fingerprint that is not this server's.
	const wrong = "0000000000000000000000000000000000000000000000000000000000000000"

	c := New(srv.URL, "t", "s", Options{CertSHA256: wrong})
	_, err := c.ClusterResources()
	if err == nil {
		t.Fatal("expected a pin mismatch, got a successful request")
	}

	var mismatch *ErrPinMismatch
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected ErrPinMismatch, got %T: %v", err, err)
	}
	if mismatch.Actual != Fingerprint(srv.Certificate()) {
		t.Errorf("mismatch reported actual %q, want the server's real fingerprint", mismatch.Actual)
	}
	// The message must tell the operator how to recover.
	if !strings.Contains(mismatch.Error(), "proxkey trust") {
		t.Errorf("mismatch error should suggest re-pinning, got: %v", mismatch)
	}
}

// TestUnpinnedClientRejectsSelfSignedCertificate is the regression guard for the
// original defect: verification must be on unless explicitly disabled.
func TestUnpinnedClientRejectsSelfSignedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{}) // no pin, not insecure
	if _, err := c.ClusterResources(); err == nil {
		t.Fatal("a self-signed certificate must be rejected when no pin is configured")
	}
}

func TestInsecureOptionStillWorksAsEscapeHatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	if _, err := c.ClusterResources(); err != nil {
		t.Fatalf("insecure mode should still connect: %v", err)
	}
}

// TestPinTakesPrecedenceOverInsecure guards the precedence rule: a configured
// pin must not be silently ignored because insecure_tls was left set from an
// older config file.
func TestPinTakesPrecedenceOverInsecure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	const wrong = "1111111111111111111111111111111111111111111111111111111111111111"
	c := New(srv.URL, "t", "s", Options{CertSHA256: wrong, Insecure: true})
	if _, err := c.ClusterResources(); err == nil {
		t.Fatal("a mismatched pin must fail even when Insecure is also set")
	}
}

func TestPeekCertificateReportsSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	info, err := PeekCertificate(srv.URL)
	if err != nil {
		t.Fatalf("PeekCertificate: %v", err)
	}
	if info.Fingerprint != Fingerprint(srv.Certificate()) {
		t.Errorf("fingerprint mismatch: got %s", info.Fingerprint)
	}
	if info.TrustError == nil {
		t.Error("httptest's certificate should not be accepted by the system trust store")
	}
}
