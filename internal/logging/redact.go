package logging

import "regexp"

// Redact scrubs sensitive values out of a string before it is written to the
// log file. It is deliberately conservative about what it removes: it targets
// the exact secret shapes this codebase handles, and leaves IP addresses and
// hostnames intact because they are the operator's own infrastructure and are
// needed to make the logs useful.
//
// The patterns handled, and the concrete shapes they match in proxkey:
//
//   - Proxmox API token secrets in the Authorization header:
//     "PVEAPIToken=user@realm!tokenname=SECRET" — only the trailing secret is
//     removed, the token id is kept because it names the credential.
//   - PEM blocks (client keys, CA certs from kubeconfig bodies).
//   - kubeconfig base64 credential fields: certificate-authority-data,
//     client-certificate-data, client-key-data, and bare "token:"/"password:".
//   - cloud-init sshkeys= / LXC ssh-public-keys= URL-encoded config values.
//   - microk8s join connection strings "<host>:25000/<token>/<fingerprint>" —
//     the token and fingerprint after the port are removed.
//   - SSH public keys ("ssh-ed25519 AAAA... comment"): the base64 body is
//     abbreviated to its first 16 characters so a key stays identifiable
//     without logging the whole thing.
//   - Tailscale auth keys ("tskey-auth-…"), and the value of any --authkey /
//     --auth-key flag or TS_AUTHKEY variable — the latter covering a
//     self-hosted control server's opaque pre-auth keys, which have no
//     recognisable shape of their own.
//   - Bare UUIDs, the shape of a Proxmox API token secret, in case one is
//     logged on its own without the surrounding header.
//
// Redact is idempotent: running it over already-redacted text is a no-op.
func Redact(s string) string {
	for _, r := range redactors {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	// SSH public keys need a function replacement (keep a prefix of the body),
	// so they are handled after the straight substitutions above.
	s = sshPubKeyRE.ReplaceAllStringFunc(s, abbreviateSSHKey)
	return s
}

const placeholder = "[REDACTED]"

type redactor struct {
	re   *regexp.Regexp
	repl string
}

// redactors are applied in order. PEM blocks come first so their contents are
// gone before any narrower pattern can match a fragment of a key body.
var redactors = []redactor{
	// PEM blocks (multi-line): CA certs, client keys embedded anywhere.
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`), placeholder},

	// Proxmox API token: PVEAPIToken=<id>=<secret>. The id (user@realm!token)
	// contains no '=', so the secret is everything after the second '='.
	{regexp.MustCompile(`(PVEAPIToken=[^\s=,;"']+=)[^\s,;"']+`), "${1}" + placeholder},

	// Generic Authorization header for scheme-prefixed credentials (Bearer,
	// Basic, ...). PVEAPIToken has no space and is handled by the rule above;
	// restricting this to a known scheme keeps it from swallowing whatever
	// token follows the header on a command line.
	{regexp.MustCompile(`(?i)(Authorization:\s*(?:Bearer|Basic|Negotiate|Digest)\s+)\S+`), "${1}" + placeholder},

	// kubeconfig base64 credential fields.
	{regexp.MustCompile(`(?i)((?:certificate-authority|client-certificate|client-key)-data:\s*)\S+`), "${1}" + placeholder},
	{regexp.MustCompile(`(?i)((?:^|\s)(?:token|password):\s*)\S+`), "${1}" + placeholder},

	// cloud-init sshkeys= and LXC ssh-public-keys= config values (URL-encoded,
	// so the plain ssh-key matcher below would miss them). Value runs to the
	// next form separator.
	{regexp.MustCompile(`(?i)(\bssh-?public-?keys=|\bsshkeys=)[^&\s]+`), "${1}" + placeholder},

	// microk8s join connection string: <host>:25000/<token>/<fingerprint>. Keep
	// the reachable host:port, drop the token and fingerprint after it. Two
	// patterns: one anchored on the literal "join" verb (any port), and one on
	// the cluster-agent port 25000. Anchoring on 25000 (not any port) is what
	// keeps ordinary API paths like "host:8006/api2/json/..." untouched.
	{regexp.MustCompile(`(\bjoin\s+[\w.\-]+:\d+/)[A-Za-z0-9+/=._-]+`), "${1}" + placeholder},
	{regexp.MustCompile(`(\b[\w.\-]+:25000/)[A-Za-z0-9+/=._-]+`), "${1}" + placeholder},

	// Tailscale auth keys, by their documented prefix (tskey-auth-…,
	// tskey-client-…). Matching the shape catches one wherever it appears — in a
	// remote script, an error, or a stray echo — not only where we expected it.
	{regexp.MustCompile(`\btskey-[A-Za-z0-9]+-[A-Za-z0-9_-]+`), placeholder},

	// The value of an auth-key flag or environment variable, whatever its shape.
	// This is what covers a self-hosted control server (Headscale), whose
	// pre-auth keys are opaque hex with no recognisable prefix. The flag name is
	// kept so the log still shows what was run.
	{regexp.MustCompile(`(?i)(--auth-?key[= ]|\bTS_AUTHKEY=)\S+`), "${1}" + placeholder},

	// Bare UUID — the shape of a Proxmox API token secret — in case one is
	// logged on its own, outside the Authorization header handled above. UUIDs
	// do not collide with IPs or hostnames, so this is safe to apply globally.
	{regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`), placeholder},
}

// sshPubKeyRE matches an OpenSSH public key: an algorithm name followed by a
// base64 body (and an optional trailing comment, which is not captured).
var sshPubKeyRE = regexp.MustCompile(`\b(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-[\w-]+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-[\w-]+@openssh\.com)\s+([A-Za-z0-9+/]{20,}={0,3})`)

// abbreviateSSHKey keeps the key algorithm and the first 16 characters of the
// base64 body, enough to recognise which key it is without recording it whole.
func abbreviateSSHKey(match string) string {
	m := sshPubKeyRE.FindStringSubmatch(match)
	if m == nil {
		return match
	}
	body := m[2]
	if len(body) > 16 {
		body = body[:16]
	}
	return m[1] + " " + body + "…"
}
