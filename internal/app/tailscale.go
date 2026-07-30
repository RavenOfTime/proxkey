package app

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/keychain"
	"github.com/RavenOfTime/proxkey/internal/logging"
)

// Tailscale enrolment.
//
// The same job as nebula.go — give every node a second address that does not
// change — with the work of running an overlay handed to a control plane instead
// of to you. There is no CA to keep, no certificate to sign, and no allocator:
// the control plane assigns every address, so proxkey's job is reduced to
// installing tailscaled, running `tailscale up` with an auth key, and asking the
// node what address it was given.
//
// The auth key is the whole security story here. It is a live credential that
// can add machines to your tailnet, so it is treated like the Proxmox API token:
// stored in the macOS Keychain rather than config.json, never printed, never put
// in a progress message, redacted from the log by shape AND by flag name, and
// handed to the node through a root-owned file rather than a command line where
// every process on the box could read it out of `ps`.

const (
	// tailscaleTunDev is the interface tailscaled creates on Linux.
	tailscaleTunDev = "tailscale0"

	// tailscaleTunMTU is the MTU Tailscale sets on that interface. It is lower
	// than Nebula's, so the CNI has to be squeezed further still.
	tailscaleTunMTU = 1280

	// tailscaleCNIMTU is the pod MTU that still fits inside the tunnel once
	// Calico's VXLAN header is added. See overlay_k8s.go.
	tailscaleCNIMTU = tailscaleTunMTU - calicoVXLANOverhead

	// tailscalePkgBase is the apt repository root, one directory per release
	// codename.
	tailscalePkgBase = "https://pkgs.tailscale.com/stable/ubuntu"

	// tailscaleFallbackCodename is used when the guest's own release has no
	// repository yet. A very new Ubuntu can ship before Tailscale publishes for
	// it, and the packages from the most recent LTS install and run fine — which
	// is better than the upstream installer's behaviour of giving up.
	tailscaleFallbackCodename = "noble"

	// tailscaleUpTimeout bounds `tailscale up` itself. Without it the command
	// blocks forever waiting to reach Running, so a failed enrolment would hang
	// the SSH session rather than fail the step.
	tailscaleUpTimeout = "90s"

	// tailscaleKeyFile is where the auth key is staged on the node: a root-owned
	// 0600 file under /run, which is tmpfs, so it never touches the disk and does
	// not survive a reboot. It is removed as soon as `tailscale up` returns.
	tailscaleKeyFile = "/run/proxkey-tailscale.key"

	// tailscaleEnrollTimeout bounds one node's enrolment (a package install and a
	// control-plane round trip).
	tailscaleEnrollTimeout = 6 * time.Minute
)

// tailscaleBackend enrols nodes in a tailnet.
type tailscaleBackend struct {
	cfg config.Tailscale

	// authKey is held in memory only for the duration of a create. It is never
	// written to a proxkey file and never included in a message.
	authKey string
}

func newTailscaleBackend(tc config.Tailscale) (*tailscaleBackend, error) {
	if err := tc.Validate(); err != nil {
		return nil, err
	}
	return &tailscaleBackend{cfg: tc}, nil
}

func (b *tailscaleBackend) Mode() NetMode { return NetTailscale }

// Describe deliberately mentions the control server and the tags but never the
// key: this string reaches the terminal, the extension's progress stream and the
// result record.
func (b *tailscaleBackend) Describe() string {
	server := "the Tailscale coordination server"
	if s := strings.TrimSpace(b.cfg.LoginServer); s != "" {
		server = s
	}
	desc := "tailnet via " + server
	if len(b.cfg.Tags) > 0 {
		desc += " (tags " + strings.Join(b.cfg.Tags, ",") + ")"
	}
	return desc
}

func (b *tailscaleBackend) Overlay() *overlayTuning {
	return &overlayTuning{TunDev: tailscaleTunDev, CNIMTU: tailscaleCNIMTU}
}

// SpawnNet is empty: a tailnet address is additional to the guest's DHCP lease,
// not a replacement for it.
func (b *tailscaleBackend) SpawnNet(string) (spawnNet, bool) { return spawnNet{}, false }

// Plan fetches the auth key. There is nothing to allocate — the control plane
// assigns addresses — but the key is resolved here, before any VM exists, so a
// missing or unreadable key fails immediately rather than after the first spawn.
func (b *tailscaleBackend) Plan([]string) error {
	key, err := TailscaleAuthKey()
	if err != nil {
		return err
	}
	b.authKey = key
	return nil
}

// Enroll installs Tailscale on a node and returns the address it was assigned.
func (b *tailscaleBackend) Enroll(run guestScriptRunner, name string) (string, error) {
	if b.authKey == "" {
		return "", fmt.Errorf("no tailscale auth key is loaded; this is a bug — Plan must run before Enroll")
	}
	if _, err := run(tailscaleEnrollScript(b.authKey, name, b.cfg), tailscaleEnrollTimeout); err != nil {
		return "", fmt.Errorf("install and connect tailscale on %s: %w", name, err)
	}
	out, err := run(tailscaleAddressScript, nebulaProbeTimeout)
	if err != nil {
		return "", fmt.Errorf("read %s's tailnet address: %w", name, err)
	}
	addr, err := parseTailscaleIP(out)
	if err != nil {
		return "", fmt.Errorf("read %s's tailnet address: %w", name, err)
	}
	return addr, nil
}

// TailscaleAuthKey resolves the tailnet auth key.
//
// The environment variable wins so a machine without a login Keychain (CI, a
// Linux contributor) or an operator with their own secret store can inject it,
// falling back to the Keychain, which is where `proxkey net tailscale setup`
// puts it and where every other proxkey secret lives.
func TailscaleAuthKey() (string, error) {
	if v := strings.TrimSpace(os.Getenv(config.TailscaleAuthKeyEnv)); v != "" {
		return v, nil
	}
	key, err := keychain.Get(config.TailscaleKeychainAccount)
	if err == nil && strings.TrimSpace(key) != "" {
		return strings.TrimSpace(key), nil
	}
	return "", fmt.Errorf("no tailnet auth key is stored.\n\n"+
		"proxkey keeps it in the macOS Keychain rather than in config.json, because it is a live\n"+
		"credential that can add machines to your tailnet. Store it with:\n\n"+
		"    proxkey net tailscale setup\n\n"+
		"or set %s in the environment. Generate a REUSABLE, pre-authorized, tagged\n"+
		"auth key in the Tailscale admin console — an ephemeral key is the wrong kind here, because\n"+
		"it removes a node from the tailnet shortly after it goes offline, which is exactly what a\n"+
		"rebooting cluster node does", config.TailscaleAuthKeyEnv)
}

// tailscaleEnrollScript installs Tailscale and brings the node onto the tailnet.
//
// Notable choices, each of which is a trap avoided:
//
//   - The auth key is passed as `--auth-key=file:<path>`, which tailscale reads
//     from the file rather than the command line. That is the ONLY form that
//     keeps the key out of the node's process list; the shell-variable form
//     Tailscale's own CLI-hygiene guidance shows solves a shell-history problem,
//     not a `ps` problem, because the shell expands it into argv before exec.
//     The file lives on tmpfs, is 0600 root-owned, and is removed however this
//     script exits.
//   - `--timeout` is set, because `tailscale up` otherwise blocks forever
//     waiting to reach Running — which on a failed enrolment means a hung SSH
//     session rather than a failed step.
//   - `--accept-dns=false`, because the default is true and would have Tailscale
//     rewrite the node's resolv.conf for MagicDNS. On a Kubernetes node the
//     resolver is the cluster's business.
//   - `--ssh` is deliberately NOT passed: it makes tailscaled intercept port 22
//     for tailnet traffic and gates it on ACL grants, which would silently break
//     proxkey's own access to a node it just built.
//   - `--reset` makes a re-run idempotent. `tailscale up` refuses to change
//     settings unless every non-default flag is restated, and --reset is the
//     documented way to say "these flags are the complete desired state".
//   - The install uses the apt repository directly rather than piping a remote
//     script into a shell. When the release's codename has no repository yet the
//     script falls back to the most recent LTS that does, because Tailscale's
//     own installer simply exits in that case.
//   - Tags are advertised only when talking to Tailscale's own control server.
//     A self-hosted control server (Headscale) takes a node's tags from the
//     pre-auth key itself and does not want them on the command line.
func tailscaleEnrollScript(authKey, hostname string, tc config.Tailscale) string {
	var up strings.Builder
	up.WriteString("sudo tailscale up --reset")
	fmt.Fprintf(&up, " --timeout=%s", tailscaleUpTimeout)
	up.WriteString(" --accept-dns=false")
	up.WriteString(" --hostname=" + shellSingleQuote(hostname))
	if s := strings.TrimSpace(tc.LoginServer); s != "" {
		up.WriteString(" --login-server=" + shellSingleQuote(s))
	} else if tags := trimAll(tc.Tags); len(tags) > 0 {
		up.WriteString(" --advertise-tags=" + shellSingleQuote(strings.Join(tags, ",")))
	}
	if tc.AcceptRoutes {
		up.WriteString(" --accept-routes")
	}

	return fmt.Sprintf(`set -e
umask 077
if ! command -v tailscale >/dev/null 2>&1; then
  . /etc/os-release
  codename="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
  # Tailscale publishes one repository per release codename and its installer
  # simply gives up when there is not one yet, so check before committing to it.
  if [ -z "$codename" ] || ! curl -fsSL %[1]q/"$codename"/installer-supported 2>/dev/null | grep -q OK; then
    codename=%[2]q
  fi
  curl -fsSL %[1]q/"$codename".noarmor.gpg | sudo tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null
  sudo chmod 0644 /usr/share/keyrings/tailscale-archive-keyring.gpg
  curl -fsSL %[1]q/"$codename".tailscale-keyring.list | sudo tee /etc/apt/sources.list.d/tailscale.list >/dev/null
  sudo chmod 0644 /etc/apt/sources.list.d/tailscale.list
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tailscale tailscale-archive-keyring
fi
sudo systemctl enable --now tailscaled

# A node that is already connected is left alone: re-authenticating would be
# pointless work and would fail outright against a single-use key.
if [ "$(sudo tailscale status --json 2>/dev/null | tr -d ' "' | grep -m1 '^BackendState:' | cut -d: -f2)" = "Running" ]; then
  echo "already connected to the tailnet"
  exit 0
fi

# Stage the auth key in a root-only file on tmpfs so it never reaches the disk
# and never appears in the node's process list. Removed however this exits.
cleanup() { sudo rm -f %[3]s; }
trap cleanup EXIT
sudo install -m 0600 /dev/null %[3]s
printf '%%s' %[4]q | sudo tee %[3]s >/dev/null

%[5]s --auth-key="file:%[3]s"
`, tailscalePkgBase, tailscaleFallbackCodename, tailscaleKeyFile, authKey, up.String())
}

// tailscaleAddressScript prints the node's tailnet IPv4, retrying briefly: the
// address is assigned by the control plane and is occasionally not yet readable
// the instant `tailscale up` returns.
const tailscaleAddressScript = `for i in $(seq 1 15); do
  ip=$(tailscale ip -4 2>/dev/null | head -1)
  if [ -n "$ip" ]; then
    echo "$ip"
    exit 0
  fi
  sleep 2
done
echo "--- tailscale status ---" >&2
tailscale status >&2 2>&1 || true
exit 1
`

// parseTailscaleIP reads the address out of `tailscale ip -4` output, which
// prints one bare address per line.
//
// It is validated rather than trusted: this string becomes the node's kubelet
// address, its API server SAN and its dqlite peer address, so anything that is
// not an IPv4 address must fail here rather than be baked into a cluster.
func parseTailscaleIP(out string) (string, error) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		addr, err := netip.ParseAddr(line)
		if err != nil || !addr.Is4() {
			continue
		}
		return addr.String(), nil
	}
	return "", fmt.Errorf("no IPv4 address in `tailscale ip -4` output: %q", strings.TrimSpace(out))
}

// SetTailscaleAuthKey stores the auth key in the Keychain.
func SetTailscaleAuthKey(key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("the auth key is empty")
	}
	if err := keychain.Set(config.TailscaleKeychainAccount, key); err != nil {
		return fmt.Errorf("store the tailnet auth key in the Keychain: %w", err)
	}
	logging.Info("tailnet auth key stored in the keychain", "account", config.TailscaleKeychainAccount)
	return nil
}

// TailscaleNotConfiguredError is what --net tailscale fails with when the
// section is absent.
func TailscaleNotConfiguredError() error {
	return fmt.Errorf(`--net tailscale needs a tailscale section in the proxkey config, and there is none.

Configure it with:

  proxkey net tailscale setup \
      --tags          tag:k8s          (optional, but recommended) \
      --login-server  https://...      (optional; for Headscale or another self-hosted control server) \
      --accept-routes                  (optional; off by default)

It will prompt for the auth key without echoing it, and store it in the macOS
Keychain — never in config.json.

Generate a REUSABLE, pre-authorized, tagged auth key in the admin console. Do not
use an ephemeral key: it removes a node from the tailnet shortly after it goes
offline, which is exactly what a rebooting cluster node does`)
}
