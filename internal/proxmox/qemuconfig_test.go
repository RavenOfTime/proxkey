package proxmox

import "testing"

// A VM as Proxmox reports it when nobody ever attached a cloud-init drive: this
// is the shape that made keyify store an sshkeys value the guest never read.
var plainVM = map[string]string{
	"boot":   "order=scsi0;net0",
	"net0":   "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1",
	"ostype": "l26",
	"scsi0":  "local-lvm:vm-100-disk-0,iothread=1,size=32G",
}

var cloudInitVM = map[string]string{
	"boot":      "order=scsi0",
	"ide2":      "local-lvm:vm-101-cloudinit,media=cdrom",
	"ipconfig0": "ip=10.20.30.40/24,gw=10.20.30.1",
	"net0":      "virtio=BC:24:11:00:00:02,bridge=vmbr1",
	"scsi0":     "local-lvm:vm-101-disk-0,size=32G",
}

func TestHasCloudInitDrive(t *testing.T) {
	if HasCloudInitDrive(plainVM) {
		t.Error("a VM with no cloudinit volume must not be treated as cloud-init capable")
	}
	if !HasCloudInitDrive(cloudInitVM) {
		t.Error("ide2 cloudinit volume should be detected")
	}
	if !HasCloudInitDrive(map[string]string{"cicustom": "user=local:snippets/user.yml"}) {
		t.Error("cicustom snippet should count as cloud-init configured")
	}
	if HasCloudInitDrive(map[string]string{"cicustom": "  "}) {
		t.Error("blank cicustom must not count")
	}
	if HasCloudInitDrive(map[string]string{"description": "cloudinit notes"}) {
		t.Error("only drive slots may be inspected, not arbitrary keys")
	}
}

func TestQemuMACsOrderedByInterface(t *testing.T) {
	cfg := map[string]string{
		"net1":  "virtio=AA:BB:CC:DD:EE:01,bridge=vmbr1",
		"net0":  "e1000=aa:bb:cc:dd:ee:00,bridge=vmbr0",
		"net10": "virtio=AA:BB:CC:DD:EE:10,bridge=vmbr0",
		"scsi0": "local-lvm:vm-1-disk-0",
	}
	got := QemuMACs(cfg)
	want := []string{"aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:10"}
	if len(got) != len(want) {
		t.Fatalf("QemuMACs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("QemuMACs = %v, want %v (net10 must sort after net1, not lexically)", got, want)
		}
	}
}

func TestQemuMACsIgnoresNonNetKeys(t *testing.T) {
	if got := QemuMACs(plainVM); len(got) != 1 || got[0] != "bc:24:11:00:00:01" {
		t.Fatalf("QemuMACs = %v", got)
	}
	if got := QemuMACs(map[string]string{"net0": "virtio=,bridge=vmbr0"}); len(got) != 0 {
		t.Fatalf("a NIC with no MAC should yield nothing, got %v", got)
	}
}

func TestStaticIPv4(t *testing.T) {
	cases := []struct {
		name string
		cfg  map[string]string
		want string
	}{
		{"cloud-init static", cloudInitVM, "10.20.30.40"},
		{"no ipconfig at all", plainVM, ""},
		{"dhcp carries no address", map[string]string{"ipconfig0": "ip=dhcp"}, ""},
		{"skips dhcp for a later static NIC", map[string]string{
			"ipconfig0": "ip=dhcp",
			"ipconfig1": "ip=10.0.0.9/24,gw=10.0.0.1",
		}, "10.0.0.9"},
		{"lowest index wins", map[string]string{
			"ipconfig1": "ip=10.0.0.9/24",
			"ipconfig0": "ip=10.0.0.8/24",
		}, "10.0.0.8"},
		{"ipv6 only is not an ipv4 answer", map[string]string{"ipconfig0": "ip6=2001:db8::5/64"}, ""},
		{"garbage address rejected", map[string]string{"ipconfig0": "ip=not-an-ip/24"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := StaticIPv4(tc.cfg); got != tc.want {
				t.Errorf("StaticIPv4 = %q, want %q", got, tc.want)
			}
		})
	}
}
