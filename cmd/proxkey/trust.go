package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/keychain"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/secretive"
)

// negotiateTLS decides how proxkey will authenticate an endpoint's certificate.
//
// The API token travels in a plain Authorization header, so this decision is
// what stands between the token and anyone on the network path. The order of
// preference is: a certificate the system already trusts, then a fingerprint the
// operator has verified out-of-band, and only then — explicitly, and never by
// default — no verification at all.
func negotiateTLS(in *bufio.Reader, apiURL string) (pin string, insecure bool, err error) {
	fmt.Printf("\n  Checking the TLS certificate at %s ...\n", apiURL)
	info, err := proxmox.PeekCertificate(apiURL)
	if err != nil {
		return "", false, fmt.Errorf("could not reach %s: %w", apiURL, err)
	}

	if info.TrustError == nil {
		fmt.Printf("  ✓ Certificate is valid and trusted by the system trust store.\n")
		fmt.Printf("    Subject: %s\n", info.Subject)
		fmt.Printf("    Expires: %s\n", info.NotAfter.Format("2006-01-02"))
		return "", false, nil
	}

	printCertForReview(info)

	if promptYesNo(in, "  Pin this certificate?", true) {
		return info.Fingerprint, false, nil
	}

	fmt.Println()
	fmt.Println("  Without a pin, the only way to reach this endpoint is with certificate")
	fmt.Println("  verification disabled. That sends your API token over a connection that")
	fmt.Println("  anyone on the network path can read and modify.")
	if promptYesNo(in, "  Disable certificate verification anyway?", false) {
		return "", true, nil
	}
	return "", false, errors.New("setup aborted: no way to authenticate the endpoint was chosen")
}

// printCertForReview shows the operator what they are being asked to trust,
// alongside the command that produces the same fingerprint on the server. The
// point of trust-on-first-use is that the operator actually compares the two.
func printCertForReview(info *proxmox.CertInfo) {
	fmt.Println()
	fmt.Printf("  ! The system trust store does not accept this certificate:\n")
	fmt.Printf("      %v\n", info.TrustError)
	if info.SelfSigned {
		fmt.Printf("    It is self-signed, which is what a default Proxmox install ships.\n")
	}
	fmt.Println()
	fmt.Printf("    Subject:  %s\n", info.Subject)
	fmt.Printf("    Issuer:   %s\n", info.Issuer)
	if len(info.DNSNames) > 0 {
		fmt.Printf("    Names:    %s\n", strings.Join(info.DNSNames, ", "))
	}
	fmt.Printf("    Valid:    %s to %s\n",
		info.NotBefore.Format("2006-01-02"), info.NotAfter.Format("2006-01-02"))
	fmt.Printf("    SHA-256:  %s\n", proxmox.FormatFingerprint(info.Fingerprint))
	fmt.Println()
	fmt.Println("    Verify this matches the server before pinning. On the Proxmox node:")
	fmt.Println("        openssl x509 -noout -sha256 -fingerprint -in /etc/pve/local/pve-ssl.pem")
	fmt.Println()
	fmt.Println("    Pinning records this exact certificate. Any different certificate —")
	fmt.Println("    including an interceptor's — is then rejected.")
	fmt.Println()
}

// verifyEndpoint exercises the API calls proxkey depends on and reports which
// ones the token is actually allowed to make. A token that lists guests but
// cannot read cluster tasks looks fine until the wizard integration silently
// stops working, so it is worth finding out during setup.
func verifyEndpoint(ep config.Endpoint, secret string) {
	client := proxmox.New(ep.APIURL, ep.TokenID, secret, proxmox.Options{
		CertSHA256: ep.CertSHA256,
		Insecure:   ep.InsecureTLS,
	})

	fmt.Println("\n  Verifying token privileges:")

	type check struct {
		label string
		fix   string
		run   func() error
	}
	checks := []check{
		{
			label: "list guests (/cluster/resources)",
			fix:   "grant VM.Audit on /vms",
			run:   func() error { _, err := client.ClusterResources(); return err },
		},
		{
			label: "read task log (/cluster/tasks) — needed for wizard auto-keyify",
			fix:   "grant Sys.Audit on /",
			run:   func() error { _, err := client.ClusterTasks(); return err },
		},
		{
			label: "read cluster members (/cluster/config/nodes) — needed for LXC on clusters",
			fix:   "grant Sys.Audit on /",
			run:   func() error { _, err := client.ClusterConfigNodes(); return err },
		},
	}

	var failed int
	for _, c := range checks {
		if err := c.run(); err != nil {
			failed++
			fmt.Printf("    ✗ %s\n", c.label)
			fmt.Printf("        %v\n", err)
			if proxmox.StatusCode(err) == 401 || proxmox.StatusCode(err) == 403 {
				fmt.Printf("        fix: %s (see 'proxkey token')\n", c.fix)
			}
			continue
		}
		fmt.Printf("    ✓ %s\n", c.label)
	}

	// An empty guest list with working auth is the classic privilege-separation
	// symptom: the token authenticates but was never granted an ACL, so Proxmox
	// filters every result away rather than returning an error.
	if failed == 0 {
		if res, err := client.ClusterResources(); err == nil && len(res) == 0 {
			fmt.Println()
			fmt.Println("    ! The API answered, but no VMs or containers were visible.")
			fmt.Println("      With privilege separation enabled (the default), a token starts")
			fmt.Println("      with no permissions of its own and sees nothing until you give it")
			fmt.Println("      an ACL. Run 'proxkey token' for the exact commands.")
		}
	}
}

// cmdTrust re-pins an endpoint's certificate, for use after a legitimate
// certificate renewal or when adopting an endpoint configured by hand.
func cmdTrust(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: proxkey trust <endpoint>")
	}
	name := args[0]

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ep, ok := cfg.Find(name)
	if !ok {
		return fmt.Errorf("unknown endpoint %q", name)
	}

	info, err := proxmox.PeekCertificate(ep.APIURL)
	if err != nil {
		return err
	}

	if ep.CertSHA256 != "" {
		current := proxmox.NormalizeFingerprint(ep.CertSHA256)
		if current == info.Fingerprint {
			fmt.Printf("Endpoint %q already pins this exact certificate:\n  %s\n",
				name, proxmox.FormatFingerprint(info.Fingerprint))
			return nil
		}
		fmt.Printf("Endpoint %q currently pins a DIFFERENT certificate.\n", name)
		fmt.Printf("  pinned:   %s\n", proxmox.FormatFingerprint(current))
		fmt.Printf("  presented: %s\n", proxmox.FormatFingerprint(info.Fingerprint))
		fmt.Println("\nIf you did not just renew this certificate, stop: the connection may be intercepted.")
	}

	if info.TrustError == nil {
		fmt.Println("\nThis certificate is trusted by the system trust store; a pin is not required.")
	} else {
		printCertForReview(info)
	}

	in := bufio.NewReader(os.Stdin)
	if !promptYesNo(in, "Pin the presented certificate?", false) {
		return errors.New("aborted; configuration unchanged")
	}

	ep.CertSHA256 = info.Fingerprint
	ep.InsecureTLS = false // a pin supersedes any prior insecure setting
	cfg.AddOrUpdate(ep)
	if err := config.Save(cfg); err != nil {
		return err
	}
	fmt.Printf("Pinned %s for endpoint %q (certificate verification is now enforced).\n",
		proxmox.FormatFingerprint(info.Fingerprint), name)

	if secret, err := keychain.Get(name); err == nil {
		verifyEndpoint(ep, secret)
	}
	return nil
}

// cmdDoctor re-runs the endpoint verification against saved configuration.
func cmdDoctor(args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if len(cfg.Endpoints) == 0 {
		return fmt.Errorf("no endpoints configured; run 'proxkey setup'")
	}
	for _, ep := range cfg.Endpoints {
		fmt.Printf("\n=== %s (%s)\n", ep.Name, ep.APIURL)
		fmt.Printf("  TLS: %s\n", ep.TLSMode())
		if ep.InsecureTLS {
			fmt.Println("  ! Certificate verification is DISABLED for this endpoint.")
			fmt.Printf("    Your API token is exposed to anyone on the network path.\n")
			fmt.Printf("    Fix with: proxkey trust %s\n", ep.Name)
		}
		secret, err := keychain.Get(ep.Name)
		if err != nil {
			fmt.Printf("  ✗ no token secret in Keychain: %v\n", err)
			continue
		}
		verifyEndpoint(ep, secret)
	}

	// The Secure Enclave key is the other half of the system.
	fmt.Println()
	if key, err := secretive.PublicKey(); err != nil {
		fmt.Printf("✗ Secretive key unavailable: %v\n", err)
	} else {
		fmt.Printf("✓ Secretive key: %s\n", abbreviate(key))
	}
	return nil
}
