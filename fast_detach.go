package manager

// Experimental: attach perf-event based programs (kprobe, uprobe, tracepoint,
// perf_event) with a bpf_perf_link, and optionally detach them asynchronously.
//
// Closing the last FD of a bpf_link runs the detach synchronously in the caller
// (bpf_link_release -> bpf_link_put_direct), which waits for RCU Tasks Trace and
// RCU grace periods. Dropping the last reference through a bpffs inode instead
// goes through bpf_link_put, which queues the detach on a kernel worker. So the
// fast path pins the link, closes its FDs (not the last reference), then unlinks
// the pin.
//
//   EBPF_MANAGER_PERF_LINK=1            attach with BPF_LINK_CREATE when supported
//   EBPF_MANAGER_FAST_DETACH_DIR=<dir>  pin/close/unlink on detach; a bpffs is
//                                       mounted at <dir> if it is not one already

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

var (
	perfLinkOnce     sync.Once
	perfLinkEnabled  atomic.Bool
	fastDetachOnce   sync.Once
	fastDetachDir    string
	fastDetachSeq    atomic.Uint64
	fastDetachFailed atomic.Bool
)

func usePerfLink() bool {
	perfLinkOnce.Do(func() {
		perfLinkEnabled.Store(os.Getenv("EBPF_MANAGER_PERF_LINK") == "1")
	})
	return perfLinkEnabled.Load()
}

// perfLinkUnsupported disables the bpf_perf_link path for the rest of the
// process when the kernel rejects it (< 5.15).
func perfLinkUnsupported(err error) {
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM) {
		perfLinkEnabled.Store(false)
	}
}

func fastDetachPinDir() string {
	fastDetachOnce.Do(func() {
		dir := os.Getenv("EBPF_MANAGER_FAST_DETACH_DIR")
		if dir == "" {
			return
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
		var st unix.Statfs_t
		if err := unix.Statfs(dir, &st); err != nil {
			return
		}
		if st.Type != unix.BPF_FS_MAGIC {
			if err := unix.Mount("bpf", dir, "bpf", 0, "mode=0700"); err != nil {
				return
			}
		}
		fastDetachDir = dir
	})
	return fastDetachDir
}

// closeProgLink closes a probe's link, using the fast path for bpf_links
// created by cilium/ebpf (tracing, raw_tp, cgroup, LSM, XDP).
func closeProgLink(l interface{ Close() error }) error {
	if pl, ok := l.(pinnableLink); ok && fastDetachPinDir() != "" {
		return closeBPFLink(pl)
	}
	return l.Close()
}

// closeBPFLink releases the caller's references on l. With fast detach enabled
// the final reference is dropped through a bpffs pin so that the kernel detaches
// the program on a worker instead of in this thread.
type pinnableLink interface {
	Pin(string) error
	Close() error
}

func closeBPFLink(l pinnableLink) error {
	dir := fastDetachPinDir()
	if dir == "" || fastDetachFailed.Load() {
		return l.Close()
	}
	path := filepath.Join(dir, fmt.Sprintf("l_%d_%d", os.Getpid(), fastDetachSeq.Add(1)))
	if err := l.Pin(path); err != nil {
		fastDetachFailed.Store(true)
		return l.Close()
	}
	// Close the FD while the pin still holds a reference, then drop the pin.
	err := l.Close()
	if rmErr := os.Remove(path); rmErr != nil {
		err = errors.Join(err, rmErr)
	}
	return err
}
