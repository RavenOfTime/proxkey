//go:build darwin

package keychain

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

// cgo renders CoreFoundation's opaque reference types as uintptr, so inserting
// into a dictionary from Go would require a uintptr -> unsafe.Pointer
// conversion that `go vet` flags (correctly in general: the garbage collector
// cannot see through it). These objects are CoreFoundation-allocated rather
// than Go-allocated, so the conversion is harmless here — but doing the insert
// in C keeps the unsafe conversion out of the Go code entirely and leaves vet
// clean for contributors.
static void pkDictSet(CFMutableDictionaryRef d, CFTypeRef k, CFTypeRef v) {
	CFDictionaryAddValue(d, k, v);
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// errSecItemNotFound is the OSStatus returned when a query matches nothing.
const errSecItemNotFound = C.OSStatus(-25300)

// cfString converts a Go string to a CFStringRef. The caller must CFRelease it.
func cfString(s string) C.CFStringRef {
	b := []byte(s)
	var p *C.UInt8
	if len(b) > 0 {
		p = (*C.UInt8)(unsafe.Pointer(&b[0]))
	}
	return C.CFStringCreateWithBytes(
		C.kCFAllocatorDefault, p, C.CFIndex(len(b)), C.kCFStringEncodingUTF8, C.false)
}

// cfData converts a Go byte slice to a CFDataRef. The caller must CFRelease it.
func cfData(b []byte) C.CFDataRef {
	var p *C.UInt8
	if len(b) > 0 {
		p = (*C.UInt8)(unsafe.Pointer(&b[0]))
	}
	return C.CFDataCreate(C.kCFAllocatorDefault, p, C.CFIndex(len(b)))
}

// newQuery builds the base query dictionary identifying one proxkey secret.
// The returned release func frees the dictionary and every value in it.
func newQuery(account string) (C.CFMutableDictionaryRef, func()) {
	dict := C.CFDictionaryCreateMutable(
		C.kCFAllocatorDefault, 0,
		&C.kCFTypeDictionaryKeyCallBacks, &C.kCFTypeDictionaryValueCallBacks)

	service := cfString(Service)
	acct := cfString(account)

	C.pkDictSet(dict, C.CFTypeRef(C.kSecClass), C.CFTypeRef(C.kSecClassGenericPassword))
	C.pkDictSet(dict, C.CFTypeRef(C.kSecAttrService), C.CFTypeRef(service))
	C.pkDictSet(dict, C.CFTypeRef(C.kSecAttrAccount), C.CFTypeRef(acct))

	return dict, func() {
		C.CFRelease(C.CFTypeRef(service))
		C.CFRelease(C.CFTypeRef(acct))
		C.CFRelease(C.CFTypeRef(dict))
	}
}

// osStatusError turns a non-success OSStatus into a readable error, using the
// system's own description where one exists.
func osStatusError(op string, status C.OSStatus) error {
	msg := C.SecCopyErrorMessageString(status, nil)
	if msg != 0 {
		defer C.CFRelease(C.CFTypeRef(msg))
		if s := cfStringToGo(msg); s != "" {
			return fmt.Errorf("keychain %s: %s (OSStatus %d)", op, s, int(status))
		}
	}
	return fmt.Errorf("keychain %s: OSStatus %d", op, int(status))
}

// cfStringToGo copies a CFStringRef into a Go string.
func cfStringToGo(ref C.CFStringRef) string {
	if ref == 0 {
		return ""
	}
	n := C.CFStringGetLength(ref)
	maxLen := C.CFStringGetMaximumSizeForEncoding(n, C.kCFStringEncodingUTF8) + 1
	buf := make([]byte, int(maxLen))
	ok := C.CFStringGetCString(
		ref, (*C.char)(unsafe.Pointer(&buf[0])), maxLen, C.kCFStringEncodingUTF8)
	if ok == C.false {
		return ""
	}
	// Trim at the NUL terminator the C API wrote.
	for i, c := range buf {
		if c == 0 {
			return string(buf[:i])
		}
	}
	return string(buf)
}

// Get returns the secret for account, or ErrNotFound if none is stored.
func Get(account string) (string, error) {
	query, release := newQuery(account)
	defer release()

	C.pkDictSet(query, C.CFTypeRef(C.kSecReturnData), C.CFTypeRef(C.kCFBooleanTrue))
	C.pkDictSet(query, C.CFTypeRef(C.kSecMatchLimit), C.CFTypeRef(C.kSecMatchLimitOne))

	var result C.CFTypeRef
	status := C.SecItemCopyMatching(C.CFDictionaryRef(query), &result)
	if status == errSecItemNotFound {
		return "", ErrNotFound
	}
	if status != C.errSecSuccess {
		return "", osStatusError("read", status)
	}
	defer C.CFRelease(result)

	data := C.CFDataRef(result)
	length := C.CFDataGetLength(data)
	if length == 0 {
		return "", nil
	}
	ptr := C.CFDataGetBytePtr(data)
	return string(C.GoBytes(unsafe.Pointer(ptr), C.int(length))), nil
}

// Set stores the secret for account, replacing any existing value.
func Set(account, secret string) error {
	// Try an in-place update first so we keep the existing item's ACL rather
	// than recreating it (which would re-prompt the operator unnecessarily).
	query, release := newQuery(account)
	defer release()

	attrs := C.CFDictionaryCreateMutable(
		C.kCFAllocatorDefault, 0,
		&C.kCFTypeDictionaryKeyCallBacks, &C.kCFTypeDictionaryValueCallBacks)
	defer C.CFRelease(C.CFTypeRef(attrs))

	secretData := cfData([]byte(secret))
	defer C.CFRelease(C.CFTypeRef(secretData))
	C.pkDictSet(attrs, C.CFTypeRef(C.kSecValueData), C.CFTypeRef(secretData))

	status := C.SecItemUpdate(C.CFDictionaryRef(query), C.CFDictionaryRef(attrs))
	if status == C.errSecSuccess {
		return nil
	}
	if status != errSecItemNotFound {
		return osStatusError("update", status)
	}

	// No existing item: create one. The new item's access control list names
	// this binary, so other programs must prompt the user to read it.
	addQuery, addRelease := newQuery(account)
	defer addRelease()

	label := cfString("proxkey: Proxmox API token (" + account + ")")
	defer C.CFRelease(C.CFTypeRef(label))
	C.pkDictSet(addQuery, C.CFTypeRef(C.kSecAttrLabel), C.CFTypeRef(label))

	desc := cfString("Proxmox API token secret")
	defer C.CFRelease(C.CFTypeRef(desc))
	C.pkDictSet(addQuery, C.CFTypeRef(C.kSecAttrDescription), C.CFTypeRef(desc))

	C.pkDictSet(addQuery, C.CFTypeRef(C.kSecValueData), C.CFTypeRef(secretData))

	if status := C.SecItemAdd(C.CFDictionaryRef(addQuery), nil); status != C.errSecSuccess {
		return osStatusError("write", status)
	}
	return nil
}

// Delete removes the secret for account. A missing item is not an error.
func Delete(account string) error {
	query, release := newQuery(account)
	defer release()

	status := C.SecItemDelete(C.CFDictionaryRef(query))
	if status == C.errSecSuccess || status == errSecItemNotFound {
		return nil
	}
	return osStatusError("delete", status)
}
