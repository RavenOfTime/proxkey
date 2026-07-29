//go:build !darwin

package keychain

import "errors"

// proxkey depends on the macOS Keychain for secret storage and on Secretive
// (Secure Enclave) for the SSH key itself, so it is macOS-only by design. These
// stubs exist so the package still compiles on other platforms — which keeps
// `go vet ./...` and editor tooling usable for contributors on Linux.

var errUnsupported = errors.New("keychain: only supported on macOS")

func Get(account string) (string, error) { return "", errUnsupported }
func Set(account, secret string) error   { return errUnsupported }
func Delete(account string) error        { return errUnsupported }
