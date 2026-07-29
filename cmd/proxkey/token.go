package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
)

// This command exists because the hardest part of adopting proxkey is not
// installing it — it is producing a Proxmox API token with exactly the right
// permissions. Get it wrong in the generous direction and you have handed a
// cluster-wide credential to a laptop. Get it wrong in the strict direction and
// proxkey fails in ways Proxmox reports as an empty list rather than an error.
//
// So rather than describing the token in prose and hoping, `proxkey token`
// emits the exact commands, scoped to exactly the privileges the tool calls,
// each one traceable to the API endpoint that needs it.

// privilege is one Proxmox privilege proxkey requires, with the reason.
type privilege struct {
	Name     string
	Path     string // ACL path where it must be granted
	Endpoint string // the API call that needs it
	Why      string
	Optional bool
}

// requiredPrivileges is derived from the permission declarations in the Proxmox
// source: qemu-server's PVE/API2/Qemu/Agent.pm and Qemu.pm, pve-container's
// PVE/LXC.pm, and pve-cluster's PVE/API2/ClusterConfig.pm.
var requiredPrivileges = []privilege{
	{
		Name: "Sys.Audit", Path: "/",
		Endpoint: "GET /cluster/tasks",
		Why:      "spot newly created guests (wizard auto-keyify)",
	},
	{
		Name: "Sys.Audit", Path: "/",
		Endpoint: "GET /cluster/config/nodes",
		Why:      "resolve which node a container runs on, in a cluster",
	},
	{
		Name: "VM.Audit", Path: "/vms",
		Endpoint: "GET /cluster/resources, GET /nodes/{n}/lxc/{id}/interfaces",
		Why:      "list guests and read container IP addresses",
	},
	{
		Name: "VM.Config.Cloudinit", Path: "/vms",
		Endpoint: "PUT /nodes/{n}/qemu/{id}/config",
		Why:      "set the cloud-init sshkeys field on stopped VMs and templates",
	},
	{
		Name: "VM.Config.Options", Path: "/vms",
		Endpoint: "PUT /nodes/{n}/lxc/{id}/config",
		Why:      "set ssh-public-keys on stopped containers",
	},
	{
		Name: "VM.GuestAgent.Audit", Path: "/vms",
		Endpoint: "GET /nodes/{n}/qemu/{id}/agent/network-get-interfaces",
		Why:      "discover a running VM's IP address",
	},
	{
		Name: "VM.GuestAgent.FileRead", Path: "/vms",
		Endpoint: "GET /nodes/{n}/qemu/{id}/agent/file-read",
		Why:      "read authorized_keys to stay idempotent",
	},
	{
		Name: "VM.GuestAgent.FileWrite", Path: "/vms",
		Endpoint: "POST /nodes/{n}/qemu/{id}/agent/file-write",
		Why:      "append your key to a running VM's authorized_keys",
	},
	{
		Name: "VM.GuestAgent.Unrestricted", Path: "/vms",
		Endpoint: "POST /nodes/{n}/qemu/{id}/agent/exec",
		Why:      "create /root/.ssh when it does not already exist",
		Optional: true,
	},
}

func cmdToken(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	user := fs.String("user", "proxkey@pve", "Proxmox user to own the token")
	tokenName := fs.String("token", "provision", "token name (the part after '!')")
	scope := fs.String("scope", "/vms", "ACL path for guest privileges (e.g. /vms or /pool/lab)")
	rolePrefix := fs.String("role", "Proxkey", "prefix for the created roles")
	privsep := fs.Bool("privsep", true, "create the token with privilege separation")
	unrestricted := fs.Bool("unrestricted", false,
		"include VM.GuestAgent.Unrestricted (allows arbitrary commands in guests)")
	explainOnly := fs.Bool("explain", false, "only print the privilege table, no commands")
	if err := fs.Parse(args); err != nil {
		return err
	}

	guestRole := *rolePrefix + "Provision"
	clusterRole := *rolePrefix + "ClusterRead"
	tokenRef := *user + "!" + *tokenName

	printTokenIntro()
	printPrivilegeTable(*unrestricted)
	if *explainOnly {
		return nil
	}
	printTokenCommands(tokenCommandArgs{
		User:         *user,
		TokenName:    *tokenName,
		TokenRef:     tokenRef,
		Scope:        *scope,
		GuestRole:    guestRole,
		ClusterRole:  clusterRole,
		Privsep:      *privsep,
		Unrestricted: *unrestricted,
	})
	printTokenAftercare(tokenRef, *scope, *privsep)
	return nil
}

func printTokenIntro() {
	fmt.Println(`
Proxmox API token for proxkey
=============================

proxkey authenticates to Proxmox with an API token, never a password. A token is
a separate credential attached to a user, it can be revoked on its own, and it
can be granted far less access than the user who owns it.

Two things make this worth doing carefully:

  * The token is stored on your Mac. Anything it can do, a stolen laptop can do.
  * The default answer people reach for is a root@pam token, which can delete
    every VM in the cluster. proxkey needs nothing close to that.

The privileges below are the complete set proxkey actually uses. Each one is
listed with the API call that requires it, so you can verify the claim rather
than take it on trust.`)
}

func printPrivilegeTable(includeUnrestricted bool) {
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  PRIVILEGE\tPATH\tWHY PROXKEY NEEDS IT")
	fmt.Fprintln(w, "  ---------\t----\t--------------------")

	// One privilege can be required by several endpoints (Sys.Audit covers both
	// the task log and the cluster member list). Collapse those into one row so
	// the table reads as the list of grants to make, not the list of calls made.
	type row struct {
		name, path string
		reasons    []string
		optional   bool
	}
	var rows []*row
	index := map[string]*row{}
	for _, p := range requiredPrivileges {
		if p.Optional && !includeUnrestricted {
			continue
		}
		key := p.Name + "\x00" + p.Path
		r, ok := index[key]
		if !ok {
			r = &row{name: p.Name, path: p.Path, optional: p.Optional}
			index[key] = r
			rows = append(rows, r)
		}
		r.reasons = append(r.reasons, p.Why)
	}
	for _, r := range rows {
		name := r.name
		if r.optional {
			name += " *"
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\n", name, r.path, strings.Join(r.reasons, "; "))
	}
	w.Flush()

	if includeUnrestricted {
		fmt.Println(`
  * VM.GuestAgent.Unrestricted permits running arbitrary commands inside any
    guest — it is root in the guest, in practice. proxkey uses it only to run
    "mkdir -p /root/.ssh" when that directory is missing. Leaving it out is the
    safer default: the call fails, proxkey carries on, and the key is still
    written as long as /root/.ssh already exists.`)
	} else {
		fmt.Println(`
  Deliberately excluded: VM.GuestAgent.Unrestricted, which allows arbitrary
  command execution inside guests. proxkey only wants it to create /root/.ssh on
  guests that lack it; without the privilege that one call fails harmlessly and
  provisioning continues. Add --unrestricted if you need it.`)
	}
}

type tokenCommandArgs struct {
	User         string
	TokenName    string
	TokenRef     string
	Scope        string
	GuestRole    string
	ClusterRole  string
	Privsep      bool
	Unrestricted bool
}

func printTokenCommands(a tokenCommandArgs) {
	var guestPrivs []string
	for _, p := range requiredPrivileges {
		if p.Path == "/" {
			continue
		}
		if p.Optional && !a.Unrestricted {
			continue
		}
		guestPrivs = appendUnique(guestPrivs, p.Name)
	}

	privsepFlag := "0"
	if a.Privsep {
		privsepFlag = "1"
	}

	fmt.Printf(`
Run these on any Proxmox node, as root
--------------------------------------

  # 1. Two roles: cluster-wide read, and guest provisioning.
  pveum role add %s --privs "Sys.Audit"
  pveum role add %s --privs "%s"

  # 2. A dedicated user. No password is set, so it cannot log in to the web UI.
  pveum user add %s --comment "proxkey SSH key provisioning"

  # 3. Grant the user the roles.
  pveum acl modify / --users '%s' --roles %s
  pveum acl modify %s --users '%s' --roles %s

  # 4. Create the token. Print it once and store it immediately — Proxmox will
  #    never show the secret again.
  pveum user token add %s %s --privsep %s
`,
		a.ClusterRole,
		a.GuestRole, strings.Join(guestPrivs, ","),
		a.User,
		a.User, a.ClusterRole,
		a.Scope, a.User, a.GuestRole,
		a.User, a.TokenName, privsepFlag,
	)

	if a.Privsep {
		fmt.Printf(`
  # 5. With privilege separation on, the token starts with NO permissions of its
  #    own, and its effective access is the intersection of the user's rights and
  #    its own. Step 3 covered the user; these two cover the token. Skipping them
  #    is the single most common way to end up with a token that authenticates
  #    successfully and then reports an empty list of guests.
  pveum acl modify / --tokens '%s' --roles %s
  pveum acl modify %s --tokens '%s' --roles %s
`,
			a.TokenRef, a.ClusterRole,
			a.Scope, a.TokenRef, a.GuestRole,
		)
	} else {
		fmt.Printf(`
  # Note: --privsep 0 means the token inherits the user's permissions in full.
  # That is simpler, but the token can then do anything the user can, so the
  # user's ACLs above are the only thing bounding it.
`)
	}
}

func printTokenAftercare(tokenRef, scope string, privsep bool) {
	fmt.Printf(`
Then, on your Mac
-----------------

  proxkey setup            # paste the token ID and secret when prompted
  proxkey doctor           # confirms each privilege actually works

  Token ID for the prompt:  %s

Scoping it down further
-----------------------

  %s covers every guest. To restrict proxkey to one pool, put the guests in a
  pool and re-run the guest ACL against it:

      pveum pool add lab
      pveum acl modify /pool/lab --tokens '%s' --roles <guest role>

  Proxmox has no privilege that means "read the task log for one pool", so
  Sys.Audit on / stays cluster-wide. It is read-only.

Rotation and revocation
-----------------------

  Rotate:  pveum user token remove %s
           pveum user token add %s --privsep %s
           proxkey setup          # re-enter the new secret

  Revoke:  pveum user token remove %s

  Revoking the token stops proxkey from provisioning, but does NOT remove keys
  already installed in guests. Use 'proxkey revoke <name|vmid>' first, or
  'proxkey rekey-all' to see what is currently managed.
`,
		tokenRef,
		scope,
		tokenRef,
		strings.Replace(tokenRef, "!", " ", 1),
		strings.Replace(tokenRef, "!", " ", 1), boolFlag(privsep),
		strings.Replace(tokenRef, "!", " ", 1),
	)
}

func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func appendUnique(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}
