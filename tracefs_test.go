package manager

import (
	"runtime"
	"strings"
	"testing"
)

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

func TestTraceFSEventCommand(t *testing.T) {
	tests := []struct {
		name      string
		args      traceFsEventArgs
		eventName string
		want      string
	}{
		{
			name:      "kprobe",
			args:      traceFsEventArgs{Type: kprobe, Symbol: "do_sys_open"},
			eventName: "p_do_sys_open_ebpfmgrtest_1234",
			want:      "p:p_do_sys_open_ebpfmgrtest_1234 do_sys_open\n",
		},
		{
			name:      "kretprobe with MaxActive",
			args:      traceFsEventArgs{Type: kprobe, ReturnProbe: true, Symbol: "do_sys_open", MaxActive: 16},
			eventName: "r_do_sys_open_ebpfmgrtest_1234",
			want:      "r16:r_do_sys_open_ebpfmgrtest_1234 do_sys_open\n",
		},
		{
			name:      "kprobe with Offset",
			args:      traceFsEventArgs{Type: kprobe, Symbol: "do_sys_open", Offset: 0x10},
			eventName: "p_do_sys_open_ebpfmgrtest_1234",
			want:      "p:p_do_sys_open_ebpfmgrtest_1234 do_sys_open+0x10\n",
		},
		{
			name:      "uprobe",
			args:      traceFsEventArgs{Type: uprobe, Symbol: "main", Path: "/bin/true", Offset: 0x1234},
			eventName: "p_main_ebpfmgrtest_1234",
			want:      "p:p_main_ebpfmgrtest_1234 /bin/true:0x1234\n",
		},
		{
			name:      "kprobe with Target",
			args:      traceFsEventArgs{Type: kprobe, Symbol: "__nf_conntrack_hash_insert", Target: "nf_conntrack:__nf_conntrack_hash_insert"},
			eventName: "p___nf_conntrack_hash_insert_ebpfmgrtest_1234",
			want:      "p:p___nf_conntrack_hash_insert_ebpfmgrtest_1234 nf_conntrack:__nf_conntrack_hash_insert\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := traceFSEventCommand(tt.args, tt.eventName); got != tt.want {
				t.Errorf("traceFSEventCommand() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseFilterFunctionModules(t *testing.T) {
	const functions = `do_sys_open
__nf_conntrack_hash_insert [nf_conntrack]
__nf_conntrack_hash_insert.isra.0 [nf_conntrack]
nf_nat_packet	[nf_nat]
twice_in_modules [mod_a]
twice_in_modules [mod_b]
in_vmlinux_and_module
in_vmlinux_and_module [mod_a]
in_module_and_vmlinux [mod_a]
in_module_and_vmlinux
`
	entries := []struct {
		name     string
		expected string
	}{
		{"do_sys_open", ""},
		{"__nf_conntrack_hash_insert", "nf_conntrack"},
		{"nf_nat_packet", "nf_nat"},
		{"twice_in_modules", ""},
		{"in_vmlinux_and_module", ""},
		{"in_module_and_vmlinux", ""},
		{"absent", ""},
	}

	modules, err := parseFilterFunctionModules(strings.NewReader(functions))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			if res := modules[entry.name]; res != entry.expected {
				t.Errorf("expected %q, got %q", entry.expected, res)
			}
		})
	}
}
