package logging

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		wantAbsent []string // substrings that must NOT survive
		wantKept   []string // substrings that MUST survive (context/IDs)
	}{
		{
			name:       "proxmox api token header",
			in:         "Authorization: PVEAPIToken=proxkey@pve!provision=9f8e7d6c-1234-5678-9abc-def012345678",
			wantAbsent: []string{"9f8e7d6c-1234-5678-9abc-def012345678"},
			wantKept:   []string{"PVEAPIToken=proxkey@pve!provision="},
		},
		{
			name:       "token secret inside a curl command line",
			in:         `curl -H "Authorization: PVEAPIToken=svc@pam!laptop=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" https://pve1.local:8006/api2/json/nodes`,
			wantAbsent: []string{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
			wantKept:   []string{"pve1.local:8006", "svc@pam!laptop"},
		},
		{
			name:       "bare uuid secret",
			in:         "stored secret 12345678-90ab-cdef-1234-567890abcdef in keychain",
			wantAbsent: []string{"12345678-90ab-cdef-1234-567890abcdef"},
			wantKept:   []string{"keychain"},
		},
		{
			name:       "ssh ed25519 public key",
			in:         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyBodyHereMoreChars user@host",
			wantAbsent: []string{"AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyBodyHereMoreChars"},
			wantKept:   []string{"ssh-ed25519", "AAAAC3NzaC1lZDI1"},
		},
		{
			name:       "ssh key inside authorized_keys append script",
			in:         "grep -qxF 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefGhijklMnopQrst me@mac' ~/.ssh/authorized_keys",
			wantAbsent: []string{"AbcdefGhijklMnopQrst"},
			wantKept:   []string{"authorized_keys", "ssh-ed25519"},
		},
		{
			name:       "cloud-init sshkeys form body double-encoded",
			in:         "PUT /nodes/pve/qemu/100/config body: name=web&sshkeys=ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5%20me&ipconfig0=ip=dhcp",
			wantAbsent: []string{"AAAAC3NzaC1lZDI1NTE5"},
			wantKept:   []string{"name=web", "ipconfig0=ip=dhcp"},
		},
		{
			name:       "lxc ssh-public-keys form body",
			in:         "ssh-public-keys=ssh-ed25519%20AAAASecretKeyBody%20me%40host",
			wantAbsent: []string{"AAAASecretKeyBody"},
			wantKept:   []string{"ssh-public-keys="},
		},
		{
			name:       "microk8s join command",
			in:         "sudo microk8s join 10.0.0.5:25000/abc123def456token789ghijkl/fingerprintbase64data==",
			wantAbsent: []string{"abc123def456token789ghijkl", "fingerprintbase64data"},
			wantKept:   []string{"10.0.0.5:25000", "microk8s join"},
		},
		{
			name:       "bare cluster-agent connection string",
			in:         "join connection 10.0.0.10:25000/deadbeefcafetokenvalue/aabbccddeeff",
			wantAbsent: []string{"deadbeefcafetokenvalue", "aabbccddeeff"},
			wantKept:   []string{"10.0.0.10:25000"},
		},
		{
			name:       "kubeconfig client key data",
			in:         "users:\n- user:\n    client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ==",
			wantAbsent: []string{"LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ=="},
			wantKept:   []string{"client-key-data:"},
		},
		{
			name:       "kubeconfig certificate-authority-data",
			in:         "certificate-authority-data: Zm9vYmFyYmF6cXV4Y2VydGRhdGE=",
			wantAbsent: []string{"Zm9vYmFyYmF6cXV4Y2VydGRhdGE="},
			wantKept:   []string{"certificate-authority-data:"},
		},
		{
			name:       "kubeconfig bearer token",
			in:         "    token: eyJhbGciOiJSUzI1NiIsImtpZCI6ImFiYy1zZWNyZXQtdG9rZW4ifQ",
			wantAbsent: []string{"eyJhbGciOiJSUzI1NiIsImtpZCI6ImFiYy1zZWNyZXQtdG9rZW4ifQ"},
		},
		{
			name:       "PEM private key block",
			in:         "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234secretkeymaterial\nabcdef\n-----END RSA PRIVATE KEY-----\ndone",
			wantAbsent: []string{"secretkeymaterial", "MIIEpAIBAAKCAQEA"},
			wantKept:   []string{"done"},
		},
		{
			name:     "api path with port is not eaten by join redaction",
			in:       "GET https://pve1.local:8006/api2/json/cluster/resources status=200",
			wantKept: []string{"api2/json/cluster/resources", "pve1.local:8006", "status=200"},
		},
		{
			name:     "plain ip and hostname survive",
			in:       "keyified web (10.0.0.90) on node pve2",
			wantKept: []string{"10.0.0.90", "pve2", "web"},
		},
		{
			name:     "idempotent on already-redacted text",
			in:       "PVEAPIToken=svc@pve!t=" + placeholder,
			wantKept: []string{placeholder},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Redact(tt.in)
			for _, absent := range tt.wantAbsent {
				if strings.Contains(got, absent) {
					t.Errorf("secret survived redaction:\n  in:  %s\n  out: %s\n  leaked: %q", tt.in, got, absent)
				}
			}
			for _, kept := range tt.wantKept {
				if !strings.Contains(got, kept) {
					t.Errorf("context was lost in redaction:\n  in:  %s\n  out: %s\n  missing: %q", tt.in, got, kept)
				}
			}
			// Idempotence: redacting the output again changes nothing.
			if again := Redact(got); again != got {
				t.Errorf("Redact is not idempotent:\n  once:  %s\n  twice: %s", got, again)
			}
		})
	}
}

func TestRedactEmpty(t *testing.T) {
	if got := Redact(""); got != "" {
		t.Errorf("Redact(\"\") = %q, want empty", got)
	}
}
