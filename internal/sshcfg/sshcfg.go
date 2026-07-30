// Package sshcfg manages idempotent, marker-delimited SSH Host blocks in
// ~/.ssh/config.d/proxkey.conf, and ensures ~/.ssh/config includes it.
package sshcfg

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// IdentityAgent is the Secretive agent socket used for every generated block.
const IdentityAgent = "~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"

// includeLine is placed at the top of ~/.ssh/config.
const includeLine = "Include config.d/proxkey.conf"

// Block describes one managed Host entry.
type Block struct {
	Endpoint string
	VMID     int
	Name     string // ssh Host alias
	HostName string // IP or hostname
	User     string
}

func (b Block) markerKey() string { return b.Endpoint + "/" + strconv.Itoa(b.VMID) }

// SSHDir returns ~/.ssh.
func SSHDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh"), nil
}

// ConfPath returns ~/.ssh/config.d/proxkey.conf.
func ConfPath() (string, error) {
	dir, err := SSHDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.d", "proxkey.conf"), nil
}

// Render returns the marker-delimited text for a block.
func Render(b Block) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# proxkey:begin %s\n", b.markerKey())
	fmt.Fprintf(&sb, "Host %s\n", b.Name)
	fmt.Fprintf(&sb, "  HostName %s\n", b.HostName)
	fmt.Fprintf(&sb, "  User %s\n", b.User)
	fmt.Fprintf(&sb, "  IdentityAgent \"%s\"\n", IdentityAgent)
	fmt.Fprintf(&sb, "# proxkey:end %s\n", b.markerKey())
	return sb.String()
}

// Upsert adds or replaces the block for b's endpoint/vmid within content and
// returns the new content. Split out from file I/O for testability.
func Upsert(content string, b Block) string {
	rendered := strings.TrimRight(Render(b), "\n")
	out, replaced := replaceBlock(content, b.markerKey(), rendered)
	if replaced {
		return out
	}
	// Append, ensuring a separating newline.
	trimmed := strings.TrimRight(content, "\n")
	if trimmed == "" {
		return rendered + "\n"
	}
	return trimmed + "\n\n" + rendered + "\n"
}

// RemoveKey removes the block identified by "endpoint/vmid" from content,
// returning the new content and whether anything was removed.
func RemoveKey(content, key string) (string, bool) {
	out, _, removed := extractBlock(content, key)
	return out, removed
}

// replaceBlock replaces the body of an existing marker block, returning the new
// content and whether a replacement occurred.
func replaceBlock(content, key, rendered string) (string, bool) {
	if !hasBlockKey(content, key) {
		return content, false
	}
	return inlineReplace(content, key, rendered), true
}

// hasBlockKey reports whether content contains a begin marker for key.
func hasBlockKey(content, key string) bool {
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == beginPrefix+key {
			return true
		}
	}
	return false
}

// begin/end marker prefixes.
const (
	beginPrefix = "# proxkey:begin "
	endPrefix   = "# proxkey:end "
)

// extractBlock removes the block for key, returning (contentWithout, blockText,
// found).
func extractBlock(content, key string) (string, string, bool) {
	lines := strings.Split(content, "\n")
	var out []string
	var block []string
	inBlock := false
	found := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case !inBlock && trimmed == beginPrefix+key:
			inBlock = true
			found = true
			block = append(block, line)
		case inBlock:
			block = append(block, line)
			if trimmed == endPrefix+key {
				inBlock = false
			}
		default:
			out = append(out, line)
		}
	}
	joined := strings.Join(out, "\n")
	// Collapse the blank-line hole left behind.
	joined = collapseBlankRuns(joined)
	return joined, strings.Join(block, "\n"), found
}

// inlineReplace swaps the body of an existing block with rendered, preserving
// position.
func inlineReplace(content, key, rendered string) string {
	lines := strings.Split(content, "\n")
	renderedLines := strings.Split(rendered, "\n")
	var out []string
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case !inBlock && trimmed == beginPrefix+key:
			inBlock = true
			out = append(out, renderedLines...)
		case inBlock:
			if trimmed == endPrefix+key {
				inBlock = false
			}
			// drop old body lines
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// collapseBlankRuns reduces runs of 3+ newlines to at most two and trims a
// leading blank line.
func collapseBlankRuns(s string) string {
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	return strings.TrimLeft(s, "\n")
}

// ParseKeys returns the set of "endpoint/vmid" keys currently present in
// content.
func ParseKeys(content string) []string {
	var keys []string
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, beginPrefix) {
			keys = append(keys, strings.TrimSpace(strings.TrimPrefix(line, beginPrefix)))
		}
	}
	return keys
}

// ParseBlocks returns all managed blocks parsed from content.
func ParseBlocks(content string) []Block {
	var blocks []Block
	lines := strings.Split(content, "\n")
	var cur *Block
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, beginPrefix):
			key := strings.TrimSpace(strings.TrimPrefix(trimmed, beginPrefix))
			b := Block{}
			if ep, vmid, ok := splitKey(key); ok {
				b.Endpoint = ep
				b.VMID = vmid
			}
			cur = &b
		case strings.HasPrefix(trimmed, endPrefix):
			if cur != nil {
				blocks = append(blocks, *cur)
				cur = nil
			}
		case cur != nil && strings.HasPrefix(trimmed, "Host "):
			cur.Name = strings.TrimSpace(strings.TrimPrefix(trimmed, "Host "))
		case cur != nil && strings.HasPrefix(trimmed, "HostName "):
			cur.HostName = strings.TrimSpace(strings.TrimPrefix(trimmed, "HostName "))
		case cur != nil && strings.HasPrefix(trimmed, "User "):
			cur.User = strings.TrimSpace(strings.TrimPrefix(trimmed, "User "))
		}
	}
	return blocks
}

func splitKey(key string) (string, int, bool) {
	i := strings.LastIndexByte(key, '/')
	if i < 0 {
		return "", 0, false
	}
	vmid, err := strconv.Atoi(key[i+1:])
	if err != nil {
		return "", 0, false
	}
	return key[:i], vmid, true
}

// --- File-level operations --------------------------------------------------

// readConf returns the current proxkey.conf content ("" if missing).
func readConf() (string, error) {
	path, err := ConfPath()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return string(data), nil
}

// writeConf writes content to proxkey.conf, ensuring dirs and permissions.
func writeConf(content string) error {
	dir, err := SSHDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	confDir := filepath.Join(dir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(confDir, "proxkey.conf")
	if !strings.HasSuffix(content, "\n") && content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

// fileMu serializes the read-modify-write cycles below.
//
// Every mutation here is read the whole file, edit it in memory, write it back.
// That is a lost-update race the moment two goroutines do it at once — which is
// exactly what a parallel cluster create does, with N nodes each writing their
// own Host block. The lock is process-local and the critical sections are a few
// milliseconds of file I/O, so it costs nothing and removes the whole class of
// bug. (It does not defend against two proxkey PROCESSES racing; that has always
// been true and is not what parallelism introduced.)
var fileMu sync.Mutex

// WriteBlock upserts a block into proxkey.conf on disk.
func WriteBlock(b Block) error {
	fileMu.Lock()
	defer fileMu.Unlock()
	content, err := readConf()
	if err != nil {
		return err
	}
	return writeConf(Upsert(content, b))
}

// RemoveBlock removes the block for endpoint/vmid from proxkey.conf. Returns
// whether a block was removed.
func RemoveBlock(endpoint string, vmid int) (bool, error) {
	fileMu.Lock()
	defer fileMu.Unlock()
	content, err := readConf()
	if err != nil {
		return false, err
	}
	key := endpoint + "/" + strconv.Itoa(vmid)
	out, removed := RemoveKey(content, key)
	if !removed {
		return false, nil
	}
	return true, writeConf(out)
}

// HasBlock reports whether a block for endpoint/vmid exists on disk.
func HasBlock(endpoint string, vmid int) (bool, error) {
	content, err := readConf()
	if err != nil {
		return false, err
	}
	key := endpoint + "/" + strconv.Itoa(vmid)
	for _, k := range ParseKeys(content) {
		if k == key {
			return true, nil
		}
	}
	return false, nil
}

// AllBlocks returns every managed block currently on disk.
func AllBlocks() ([]Block, error) {
	content, err := readConf()
	if err != nil {
		return nil, err
	}
	return ParseBlocks(content), nil
}

// FindBlockAlias returns the ssh alias for endpoint/vmid, if present.
func FindBlockAlias(endpoint string, vmid int) (string, bool, error) {
	blocks, err := AllBlocks()
	if err != nil {
		return "", false, err
	}
	for _, b := range blocks {
		if b.Endpoint == endpoint && b.VMID == vmid {
			return b.Name, true, nil
		}
	}
	return "", false, nil
}

// EnsureInclude makes sure ~/.ssh/config exists and has the Include line at the
// very top. It is idempotent and never duplicates the line.
func EnsureInclude() error {
	dir, err := SSHDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "config")

	existing := ""
	if data, err := os.ReadFile(path); err == nil {
		existing = string(data)
	} else if !os.IsNotExist(err) {
		return err
	}

	if hasIncludeLine(existing) {
		if isIncludeFirst(existing) {
			return nil // already correct
		}
		existing = stripIncludeLine(existing)
	}

	var sb strings.Builder
	sb.WriteString(includeLine)
	sb.WriteString("\n")
	if strings.TrimSpace(existing) != "" {
		sb.WriteString("\n")
		sb.WriteString(strings.TrimLeft(existing, "\n"))
	}
	out := sb.String()
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return os.WriteFile(path, []byte(out), 0o600)
}

func hasIncludeLine(content string) bool {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == includeLine {
			return true
		}
	}
	return false
}

func isIncludeFirst(content string) bool {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		return line == includeLine
	}
	return false
}

func stripIncludeLine(content string) string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == includeLine {
			continue
		}
		out = append(out, line)
	}
	return collapseBlankRuns(strings.Join(out, "\n"))
}
