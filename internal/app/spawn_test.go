package app

import (
	"net/url"
	"strings"
	"testing"
)

func TestNormalizeUbuntuVersion(t *testing.T) {
	if v, err := NormalizeUbuntuVersion(""); err != nil || v != DefaultUbuntuVersion {
		t.Errorf("empty version should default to %q, got %q (%v)", DefaultUbuntuVersion, v, err)
	}
	for _, ok := range []string{"22.04", "24.04", "26.04", " 24.04 "} {
		if _, err := NormalizeUbuntuVersion(ok); err != nil {
			t.Errorf("version %q should be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{"20.04", "25.10", "latest", "24"} {
		if _, err := NormalizeUbuntuVersion(bad); err == nil {
			t.Errorf("version %q should be rejected", bad)
		}
	}
}

func TestValidGuestName(t *testing.T) {
	valid := []string{"web", "a", "vm1", "my-vm", "db-01", "x" + strings.Repeat("y", 62)}
	for _, n := range valid {
		if !ValidGuestName(n) {
			t.Errorf("ValidGuestName(%q) = false, want true", n)
		}
	}
	invalid := []string{
		"", "-web", "web-", "my_vm", "my vm", "bad!", "web.example",
		"x" + strings.Repeat("y", 63), // 64 chars, over the label limit
		"héllo",
	}
	for _, n := range invalid {
		if ValidGuestName(n) {
			t.Errorf("ValidGuestName(%q) = true, want false", n)
		}
	}
}

// The Progress hook must fire for opted-in callers and be a silent no-op for the
// CLI, which leaves it nil so its output stays fixed.
func TestSpawnOptionsProgress(t *testing.T) {
	var got []string
	o := SpawnOptions{Progress: func(m string) { got = append(got, m) }}
	o.progress("one")
	o.progress("two")
	if len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Errorf("progress captured %v, want [one two]", got)
	}

	var zero SpawnOptions
	zero.progress("noop") // must not panic when Progress is nil
}

func TestUbuntuImageURLPerVersion(t *testing.T) {
	cases := map[string]string{
		"22.04": "https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-amd64.img",
		"24.04": "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img",
		"26.04": "https://cloud-images.ubuntu.com/releases/26.04/release/ubuntu-26.04-server-cloudimg-amd64.img",
	}
	for ver, want := range cases {
		if got := UbuntuImageURL(ver); got != want {
			t.Errorf("UbuntuImageURL(%q) = %q, want %q", ver, got, want)
		}
	}
}

func TestTemplateName(t *testing.T) {
	if got := TemplateName("26.04"); got != "ubuntu-26.04-cloud" {
		t.Errorf("TemplateName = %q, want ubuntu-26.04-cloud", got)
	}
}

// spawnConfigForm carries the cloud-init settings that make a spawned VM
// SSH-ready on first boot. The sshkeys value must be double-encoded and the
// agent must be turned on so IP discovery and later keyify work.
func TestSpawnConfigForm(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI+Ab/Cd= test@host"
	form := spawnConfigForm("web", 2, 2048, "ubuntu", pub, agentSnippetRef, "", "")

	if form.Get("name") != "web" {
		t.Errorf("name = %q", form.Get("name"))
	}
	if form.Get("cores") != "2" || form.Get("memory") != "2048" {
		t.Errorf("cores/memory = %q/%q", form.Get("cores"), form.Get("memory"))
	}
	if form.Get("ciuser") != "ubuntu" {
		t.Errorf("ciuser = %q", form.Get("ciuser"))
	}
	if form.Get("ipconfig0") != "ip=dhcp" {
		t.Errorf("ipconfig0 = %q, want ip=dhcp", form.Get("ipconfig0"))
	}
	if form.Get("agent") != "1" {
		t.Errorf("agent = %q, want 1", form.Get("agent"))
	}
	if form.Get("cicustom") != "vendor="+agentSnippetRef {
		t.Errorf("cicustom = %q", form.Get("cicustom"))
	}

	// sshkeys must be double-encoded: still URL-encoded here, decoding once back
	// to the original key.
	stored := form.Get("sshkeys")
	if !strings.Contains(stored, "%20") {
		t.Errorf("sshkeys should keep spaces as %%20: %q", stored)
	}
	decoded, err := url.QueryUnescape(stored)
	if err != nil {
		t.Fatalf("QueryUnescape: %v", err)
	}
	if decoded != pub {
		t.Errorf("sshkeys round trip = %q, want %q", decoded, pub)
	}
}

// Without a snippet, cicustom must be omitted entirely — an empty value would
// otherwise tell Proxmox to clear the auto-generated user-data.
func TestSpawnConfigFormOmitsCicustomWhenEmpty(t *testing.T) {
	form := spawnConfigForm("web", 2, 2048, "ubuntu", "ssh-ed25519 AAAA x", "", "", "")
	if _, ok := form["cicustom"]; ok {
		t.Errorf("cicustom must be absent when no snippet is used, got %q", form.Get("cicustom"))
	}
}

func TestTemplateBootstrapScriptShape(t *testing.T) {
	script := templateBootstrapScript(9000, "ubuntu-26.04-cloud", "local-lvm", UbuntuImageURL("26.04"), "26.04")
	for _, want := range []string{
		"qm create 9000",
		"--name ubuntu-26.04-cloud",
		"--agent enabled=1",
		"import-from=",
		"local-lvm:cloudinit",
		"qm template 9000",
		"cloud-images.ubuntu.com/releases/26.04",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("bootstrap script missing %q\n%s", want, script)
		}
	}
}

// The guest-agent snippet is what makes qemu-guest-agent end up running, so it
// must install the package and enable the service.
func TestAgentSnippetScriptInstallsAgent(t *testing.T) {
	script := agentSnippetScript()
	for _, want := range []string{
		"proxkey-agent.yaml",
		"qemu-guest-agent",
		"systemctl, enable, --now, qemu-guest-agent",
		"pvesm set local --content",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("agent snippet script missing %q\n%s", want, script)
		}
	}
}

// A static spawn puts the address straight into the same Proxmox field DHCP
// uses, which is why nothing else about the spawn has to change.
func TestSpawnConfigFormStaticAddressing(t *testing.T) {
	form := spawnConfigForm("web", 2, 2048, "ubuntu", "ssh-ed25519 AAAA x", "",
		"ip=10.0.0.50/24,gw=10.0.0.1", "10.0.0.1 1.1.1.1")
	if got := form.Get("ipconfig0"); got != "ip=10.0.0.50/24,gw=10.0.0.1" {
		t.Errorf("ipconfig0 = %q", got)
	}
	if got := form.Get("nameserver"); got != "10.0.0.1 1.1.1.1" {
		t.Errorf("nameserver = %q", got)
	}
}

// An empty nameserver must be omitted entirely: the API rejects a blank value,
// and leaving the key out preserves the image's own resolver configuration.
func TestSpawnConfigFormOmitsEmptyNameserver(t *testing.T) {
	form := spawnConfigForm("web", 2, 2048, "ubuntu", "ssh-ed25519 AAAA x", "", "ip=10.0.0.50/24", "  ")
	if _, present := form["nameserver"]; present {
		t.Errorf("an empty nameserver must not be sent at all, got %q", form.Get("nameserver"))
	}
}

// The default is unchanged: no networking options means DHCP, exactly as before.
func TestSpawnConfigFormDefaultsToDHCP(t *testing.T) {
	form := spawnConfigForm("web", 2, 2048, "ubuntu", "ssh-ed25519 AAAA x", "", "", "")
	if got := form.Get("ipconfig0"); got != "ip=dhcp" {
		t.Errorf("ipconfig0 = %q, want ip=dhcp", got)
	}
}
