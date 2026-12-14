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

// registerBusyKprobeEvent registers a kprobe event owned by a PID that cannot exist and keeps it in use with an open
// perf event, like the probe of another agent running in a PID namespace that is not visible from this one.
func registerBusyKprobeEvent(t *testing.T) (eventName string, release func() error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := tracefs.Root(); err != nil {
		t.Skip(err)
	}
	probeID, eventName, err := registerTraceFSEvent(traceFsEventArgs{Type: kprobe, Symbol: "vfs_open", UID: "ebpfmgrtest", AttachingPID: deadPID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unregisterTraceFSEvent(kprobe.eventsFilename(), eventName) })
	pfd, err := perfEventOpenTracingEvent(probeID, -1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pfd.Close() })
	return eventName, pfd.Close
}

func TestCleanupStaleEventsBusyKprobe(t *testing.T) {
	eventName, release := registerBusyKprobeEvent(t)
	pattern, err := (&Manager{}).getTracefsRegex()
	if err != nil {
		t.Fatal(err)
	}
	// only pass our own event, so that the events of other processes on the host are left alone
	events := kprobeEventLine(t, eventName)
	if err = cleanupStaleEvents(pattern, kprobe.eventsFilename(), events, map[int]bool{}, unregisterTraceFSEvent); err != nil {
		t.Fatalf("cleanup failed with a busy event: %v", err)
	}
	if kprobeEventLine(t, eventName) == "" {
		t.Fatalf("busy event %s was removed", eventName)
	}

	if err = release(); err != nil {
		t.Fatal(err)
	}
	if err = cleanupStaleEvents(pattern, kprobe.eventsFilename(), events, map[int]bool{}, unregisterTraceFSEvent); err != nil {
		t.Fatal(err)
	}
	if kprobeEventLine(t, eventName) != "" {
		t.Fatalf("stale event %s was not removed", eventName)
	}
}

func TestStartWithBusyKprobe(t *testing.T) {
	eventName, _ := registerBusyKprobeEvent(t)
	for _, eventFile := range []string{kprobe.eventsFilename(), uprobe.eventsFilename()} {
		events, err := tracefs.ReadFile(eventFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(events)), "\n") {
			if line != "" && !strings.Contains(line, "/"+eventName+" ") {
				t.Skipf("Start would try to remove events registered by other processes: %s", line)
			}
		}
	}

	f, err := os.Open("testdata/exclude.elf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	m := &Manager{}
	if err = m.InitWithOptions(f, Options{RemoveRlimit: true, ExcludedFunctions: []string{"access_map_two"}}); err != nil {
		t.Fatal(err)
	}
	if err = m.Start(); err != nil {
		t.Fatalf("start failed with a busy event: %v", err)
	}
	t.Cleanup(func() { _ = m.Stop(CleanAll) })
	if kprobeEventLine(t, eventName) == "" {
		t.Fatalf("busy event %s was removed", eventName)
	}
}

func kprobeEventLine(t *testing.T, eventName string) string {
	t.Helper()
	events, err := tracefs.ReadFile(kprobe.eventsFilename())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(events), "\n") {
		if strings.Contains(line, "/"+eventName+" ") {
			return line + "\n"
		}
	}
	return ""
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
