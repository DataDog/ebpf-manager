package manager

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/DataDog/ebpf-manager/tracefs"
)

// deadPID is above PID_MAX_LIMIT, so no process can have it
const deadPID = 4194399

const testKprobeEvents = `r128:kprobes/r_security_capable_security_294 security_capable
p:kprobes/p_tcp_sendmsg_net_1234 tcp_sendmsg
p:kprobes/p_vfs_open__42 vfs_open
p:uprobes/p_SSL_write_ssl_certs_77 /usr/lib/libssl.so.3:0x0000000000001234
p:kprobes/p_ext4_file_write_iter_0 ext4_file_write_iter
p:kprobes/myprobe do_sys_open
`

func TestTracefsRegexMatches(t *testing.T) {
	tests := []struct {
		name     string
		uids     []string
		expected []string
	}{
		{
			name:     "own UIDs only",
			uids:     []string{"net", "ssl-certs"},
			expected: []string{"p_tcp_sendmsg_net_1234", "p_vfs_open__42", "p_SSL_write_ssl_certs_77"},
		},
		{
			name:     "same UID as another agent",
			uids:     []string{"security"},
			expected: []string{"r_security_capable_security_294", "p_vfs_open__42"},
		},
		{
			name:     "no UID",
			uids:     []string{""},
			expected: []string{"r_security_capable_security_294", "p_tcp_sendmsg_net_1234", "p_vfs_open__42", "p_SSL_write_ssl_certs_77", "p_ext4_file_write_iter_0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manager{}
			for _, uid := range tt.uids {
				m.Probes = append(m.Probes, &Probe{ProbeIdentificationPair: ProbeIdentificationPair{UID: uid}})
			}
			re, err := m.getTracefsRegex()
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, match := range re.FindAllStringSubmatch(testKprobeEvents, -1) {
				names = append(names, match[3])
			}
			if !slices.Equal(names, tt.expected) {
				t.Fatalf("expected %v, got %v", tt.expected, names)
			}
		})
	}
}

func TestCleanupStaleEvents(t *testing.T) {
	m := &Manager{Probes: []*Probe{{ProbeIdentificationPair: ProbeIdentificationPair{UID: "security"}}}}
	pattern, err := m.getTracefsRegex()
	if err != nil {
		t.Fatal(err)
	}
	busy := fmt.Sprintf("r_security_capable_security_%d", deadPID)
	stale := fmt.Sprintf("p_vfs_open_security_%d", deadPID+1)
	running := fmt.Sprintf("p_vfs_read_security_%d", os.Getpid())
	events := fmt.Sprintf("r128:kprobes/%s security_capable\np:kprobes/%s vfs_open\np:kprobes/%s vfs_read\n", busy, stale, running)

	writeErr := func(errno syscall.Errno) error {
		return fmt.Errorf("write %q to kprobe_events: %w", "-:"+busy, &os.PathError{Op: "write", Path: "kprobe_events", Err: errno})
	}
	tests := []struct {
		name        string
		busyErr     error
		expectedErr error
	}{
		{name: "busy event is skipped", busyErr: writeErr(syscall.EBUSY)},
		{name: "other errors are reported", busyErr: writeErr(syscall.EACCES), expectedErr: syscall.EACCES},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var removed []string
			unregister := func(eventsFile string, name string) error {
				removed = append(removed, name)
				if name == busy {
					return tt.busyErr
				}
				return nil
			}
			err := cleanupStaleEvents(pattern, kprobe.eventsFilename(), events, map[int]bool{os.Getpid(): true}, unregister)
			if tt.expectedErr == nil && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.expectedErr != nil && !errors.Is(err, tt.expectedErr) {
				t.Fatalf("expected %v, got %v", tt.expectedErr, err)
			}
			if expected := []string{busy, stale}; !slices.Equal(removed, expected) {
				t.Fatalf("expected removal attempts %v, got %v", expected, removed)
			}
		})
	}
}

// TestCleanupTraceFSBusyEvent reproduces a kprobe registered by a process that is not visible from this PID
// namespace and that is still in use, which the kernel refuses to remove with EBUSY.
func TestCleanupTraceFSBusyEvent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := tracefs.Root(); err != nil {
		t.Skip(err)
	}
	const uid = "ebpfmgrtest"
	probeID, eventName, err := registerTraceFSEvent(traceFsEventArgs{Type: kprobe, Symbol: "vfs_open", UID: uid, AttachingPID: deadPID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unregisterTraceFSEvent(kprobe.eventsFilename(), eventName) })
	pfd, err := perfEventOpenTracingEvent(probeID, -1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pfd.Close() })

	m := &Manager{Probes: []*Probe{{ProbeIdentificationPair: ProbeIdentificationPair{UID: uid}}}}
	if err = m.cleanupTraceFS(); err != nil {
		t.Fatalf("cleanup failed with a busy event: %v", err)
	}
	if !kprobeEventExists(t, eventName) {
		t.Fatalf("busy event %s was removed", eventName)
	}

	if err = pfd.Close(); err != nil {
		t.Fatal(err)
	}
	if err = m.cleanupTraceFS(); err != nil {
		t.Fatal(err)
	}
	if kprobeEventExists(t, eventName) {
		t.Fatalf("stale event %s was not removed", eventName)
	}
}

func kprobeEventExists(t *testing.T, eventName string) bool {
	t.Helper()
	events, err := tracefs.ReadFile(kprobe.eventsFilename())
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(events), "/"+eventName+" ")
}

func BenchmarkFindFilterFunction(b *testing.B) {
	var needle string
	switch runtime.GOARCH {
	case "arm64":
		needle = "__arm64_sys_open"
	default:
		needle = "__x64_sys_open"
	}

	for i := 0; i < b.N; i++ {
		_, err := FindFilterFunction(needle)
		if err != nil {
			b.Error(err)
		}
	}
}

func TestGenerateEventName(t *testing.T) {
	probeType := "p"
	funcName := "func"
	UID := "UID"
	kprobeAttachPID := 1234

	eventName, err := generateEventName(probeType, funcName, UID, kprobeAttachPID)
	if err != nil {
		t.Error(err)
	}
	if len(eventName) > maxEventNameLen {
		t.Errorf("Event name too long, kernel limit is %d : maxEventNameLen", maxEventNameLen)
	}

	// should be truncated
	funcName = "01234567890123456790123456789012345678901234567890123456789"
	eventName, err = generateEventName(probeType, funcName, UID, kprobeAttachPID)
	if (err != nil) || (len(eventName) != maxEventNameLen) || (eventName != "p_01234567890123456790123456789012345678901234567890123_UID_1234") {
		t.Errorf("Should not failed and truncate the function name (len %d)", len(eventName))
	}

	UID = "12345678901234567890123456789012345678901234567890"
	_, err = generateEventName(probeType, funcName, UID, kprobeAttachPID)
	if err == nil {
		t.Errorf("Test should failed as event name length is too big for the kernel and free space for function Name is < %d", minFunctionNameLen)
	}
}
