package proxmox

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Proxmox installs a self-signed certificate by default, so the system trust
// store rejects it. The historical workaround — disabling verification — leaks
// the API token to anyone who can intercept the connection, because the token
// travels in a plain Authorization header on every request.
//
// Pinning is the middle path: record the server's leaf certificate fingerprint
// once, after the operator has verified it out-of-band, then require an exact
// match forever after. That authenticates the server without needing a CA.

// Fingerprint returns the SHA-256 fingerprint of a certificate as lowercase hex.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// FormatFingerprint renders a hex fingerprint in the colon-separated uppercase
// form that openssl and the Proxmox UI display, so operators can compare the two
// strings character by character.
func FormatFingerprint(hexFP string) string {
	s := strings.ToUpper(strings.ReplaceAll(hexFP, ":", ""))
	var b strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		end := i + 2
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
	}
	return b.String()
}

// NormalizeFingerprint strips separators and lowercases a user-supplied
// fingerprint so that "A4:1F:..." and "a41f..." compare equal.
func NormalizeFingerprint(s string) string {
	r := strings.NewReplacer(":", "", " ", "", "-", "")
	return strings.ToLower(r.Replace(strings.TrimSpace(s)))
}

// ErrPinMismatch reports a certificate that did not match the configured pin.
// This is the signature of an interception attempt — or of a legitimate
// certificate renewal, which is why the message says how to re-pin.
type ErrPinMismatch struct {
	Host     string
	Expected string
	Actual   string
}

func (e *ErrPinMismatch) Error() string {
	return fmt.Sprintf(
		"TLS certificate for %s does not match the pinned fingerprint\n"+
			"  expected: %s\n"+
			"  received: %s\n"+
			"This means either the certificate was renewed, or the connection is being intercepted.\n"+
			"Verify the new fingerprint on the server, then re-pin with:\n"+
			"    proxkey trust <endpoint>",
		e.Host, FormatFingerprint(e.Expected), FormatFingerprint(e.Actual))
}

// pinnedVerifier returns a VerifyPeerCertificate function that accepts exactly
// one leaf certificate fingerprint.
//
// Note the deliberate combination: InsecureSkipVerify disables the *chain* check
// (a self-signed cert has no chain to verify and no CA to verify it against),
// while this callback supplies the identity check that replaces it. Skipping
// verification without such a callback would leave the connection unauthenticated.
func pinnedVerifier(host, wantHex string) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("tls: server presented no certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("tls: cannot parse server certificate: %w", err)
		}
		got := Fingerprint(leaf)
		if got != wantHex {
			return &ErrPinMismatch{Host: host, Expected: wantHex, Actual: got}
		}
		return nil
	}
}

// tlsConfigFor builds the TLS configuration for an endpoint.
func tlsConfigFor(host, pinHex string, insecure bool) *tls.Config {
	switch {
	case pinHex != "":
		return &tls.Config{
			// The chain check is replaced by, not weakened to, the pin check.
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: pinnedVerifier(host, pinHex),
			MinVersion:            tls.VersionTLS12,
		}
	case insecure:
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	default:
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
}

// CertInfo describes a server certificate for operator review before pinning.
type CertInfo struct {
	Subject     string
	Issuer      string
	NotBefore   time.Time
	NotAfter    time.Time
	DNSNames    []string
	Fingerprint string // lowercase hex SHA-256
	SelfSigned  bool
	TrustError  error // non-nil when the system trust store rejects it
}

// PeekCertificate connects to the endpoint and returns its leaf certificate
// without trusting it, so `proxkey setup` can show the operator what they are
// about to pin. It reports separately whether the system trust store accepts
// the certificate, because an endpoint with a real CA-issued certificate does
// not need pinning at all.
func PeekCertificate(apiURL string) (*CertInfo, error) {
	u, err := url.Parse(apiURL)
	if err != nil {
		return nil, fmt.Errorf("invalid API URL %q: %w", apiURL, err)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "8006")
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", host, &tls.Config{
		InsecureSkipVerify: true, // we are inspecting, not trusting
		MinVersion:         tls.VersionTLS12,
		ServerName:         u.Hostname(),
	})
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", host, err)
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s presented no certificate", host)
	}
	leaf := certs[0]

	info := &CertInfo{
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
		DNSNames:    leaf.DNSNames,
		Fingerprint: Fingerprint(leaf),
		SelfSigned:  leaf.Subject.String() == leaf.Issuer.String(),
	}

	// Does the system trust store already accept this chain?
	pool := x509.NewCertPool()
	for _, c := range certs[1:] {
		pool.AddCert(c)
	}
	_, info.TrustError = leaf.Verify(x509.VerifyOptions{
		DNSName:       u.Hostname(),
		Intermediates: pool,
	})
	return info, nil
}
