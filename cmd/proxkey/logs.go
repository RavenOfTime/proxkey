package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"

	"github.com/RavenOfTime/proxkey/internal/logging"
)

const logsUsage = `proxkey logs - show the proxkey diagnostic log

Usage:
  proxkey logs                 Print the log file path
  proxkey logs --tail [N]      Print the last N lines (default 50)

The log lives at ~/Library/Logs/proxkey/proxkey.log and is written with
sensitive values (API token secrets, ssh keys, join tokens, kubeconfig
material) redacted. Raise verbosity with --verbose or PROXKEY_DEBUG=1.
`

// cmdLogs implements `proxkey logs`. With no arguments it prints the log path;
// with --tail [N] it dumps the last N lines (default 50).
func cmdLogs(args []string) error {
	path, err := logging.Path()
	if err != nil {
		return fmt.Errorf("cannot determine log path: %w", err)
	}

	// Manual parse: --tail may be bare (default 50) or followed by a count.
	tail := false
	n := 50
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--tail", "-tail", "-n":
			tail = true
			if i+1 < len(args) {
				if v, convErr := strconv.Atoi(args[i+1]); convErr == nil {
					if v < 0 {
						v = 0
					}
					n = v
					i++
				}
			}
		case "-h", "--help", "help":
			fmt.Print(logsUsage)
			return nil
		default:
			return fmt.Errorf("unknown argument %q\n\n%s", args[i], logsUsage)
		}
	}

	if !tail {
		fmt.Println(path)
		return nil
	}

	lines, err := tailLines(path, n)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "no log file yet at %s\n", path)
			return nil
		}
		return err
	}
	for _, line := range lines {
		fmt.Println(line)
	}
	return nil
}

// tailLines returns the last n lines of the file at path. It reads the whole
// file with a scanner and keeps a sliding window; the log is size-capped (~5MB)
// so this stays cheap without seeking tricks.
func tailLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if n == 0 {
		return nil, nil
	}
	ring := make([]string, 0, n)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		if len(ring) == n {
			ring = ring[1:]
		}
		ring = append(ring, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return ring, nil
}
