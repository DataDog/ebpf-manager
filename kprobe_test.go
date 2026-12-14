package manager

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestShouldRetryAsModuleSymbol(t *testing.T) {
	const (
		bare      = "__nf_conntrack_hash_insert"
		qualified = "nf_conntrack:__nf_conntrack_hash_insert"
	)
	pmuErr := func(errno syscall.Errno) error {
		return fmt.Errorf("opening perf event: %w", errno)
	}
	tracefsErr := func(errno syscall.Errno) error {
		return fmt.Errorf("couldn't enable kprobe: %w", &os.PathError{Op: "write", Path: "kprobe_events", Err: errno})
	}

	entries := []struct {
		desc     string
		err      error
		name     string
		expected bool
	}{
		{"PMU EADDRNOTAVAIL", pmuErr(unix.EADDRNOTAVAIL), bare, true},
		{"tracefs EADDRNOTAVAIL", tracefsErr(unix.EADDRNOTAVAIL), bare, true},
		{"joined tracefs and PMU EADDRNOTAVAIL", errors.Join(tracefsErr(unix.EADDRNOTAVAIL), pmuErr(unix.EADDRNOTAVAIL)), bare, true},
		{"tracefs ENOENT", tracefsErr(unix.ENOENT), bare, false},
		{"PMU EINVAL", pmuErr(syscall.EINVAL), bare, false},
		{"qualified name", pmuErr(unix.EADDRNOTAVAIL), qualified, false},
	}

	for _, entry := range entries {
		t.Run(entry.desc, func(t *testing.T) {
			if res := shouldRetryAsModuleSymbol(entry.err, entry.name); res != entry.expected {
				t.Errorf("expected %v, got %v", entry.expected, res)
			}
		})
	}
}

func TestIsLinux54(t *testing.T) {
	entries := []struct {
		desc        string
		versionCode uint32
		expected    bool
	}{
		{"5.4.0", 5<<16 | 4<<8, true},
		{"5.4.17", 5<<16 | 4<<8 | 17, true},
		// 5.4.302, the sublevel is clamped to 255
		{"5.4.255", 5<<16 | 4<<8 | 255, true},
		{"5.3.0", 5<<16 | 3<<8, false},
		{"5.5.0", 5<<16 | 5<<8, false},
		{"5.10.0", 5<<16 | 10<<8, false},
		{"4.19.0", 4<<16 | 19<<8, false},
		{"6.4.0", 6<<16 | 4<<8, false},
	}

	for _, entry := range entries {
		t.Run(entry.desc, func(t *testing.T) {
			if res := isLinux54(entry.versionCode); res != entry.expected {
				t.Errorf("expected %v, got %v", entry.expected, res)
			}
		})
	}
}
