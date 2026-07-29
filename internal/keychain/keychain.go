// Package keychain stores and retrieves Proxmox API token secrets in the macOS
// login Keychain. Secrets are keyed by service "proxkey" and account = endpoint
// name.
//
// # Why not shell out to /usr/bin/security
//
// The obvious implementation runs `security add-generic-password -w <secret>`.
// That has two defects that matter for a tool holding a cluster-wide API token:
//
//  1. The secret appears in the process argument vector. On macOS any process
//     running as the same user can read another process's arguments, so the
//     token is briefly world-readable within the user session.
//
//  2. The resulting keychain item lists /usr/bin/security in its access control
//     list. Once the operator clicks "Always Allow", *every* program on the
//     machine can read the token silently just by invoking that same binary.
//
// Calling the Security framework directly fixes both: the secret is passed
// in-process, and the item's ACL names the proxkey binary itself, so anything
// else must prompt the user.
//
// Rebuilding proxkey changes its code identity, so macOS will prompt once more
// after an upgrade. That is the mechanism working as intended, not a bug.
package keychain

import "errors"

// Service is the Keychain service name used for all proxkey secrets.
const Service = "proxkey"

// ErrNotFound is returned when no secret exists for the given account.
var ErrNotFound = errors.New("secret not found in Keychain")
