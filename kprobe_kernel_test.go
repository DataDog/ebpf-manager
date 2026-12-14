package manager

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/DataDog/ebpf-manager/tracefs"
)

const (
	kprobeTestFunc    = "kprobe_test"
	kretprobeTestFunc = "kretprobe_test"
)

// kprobeTestProgramSpec returns a program that does nothing, whose section prefix (kprobe or kretprobe) sets the probe type
func kprobeTestProgramSpec(name, sectionName string) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name:        name,
		Type:        ebpf.Kprobe,
		SectionName: sectionName,
		License:     "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
}

func requireKprobes(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := tracefs.Root(); err != nil {
		t.Skipf("tracefs is unavailable: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	prog, err := ebpf.NewProgram(kprobeTestProgramSpec(kprobeTestFunc, "kprobe/"+kprobeTestFunc))
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("can't load a kprobe program: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = prog.Close()
}

// newKprobeTestManager returns a running manager with a kprobe and a kretprobe program on symbol
func newKprobeTestManager(t *testing.T, symbol, symFile string) *Manager {
	t.Helper()
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		kprobeTestFunc:    kprobeTestProgramSpec(kprobeTestFunc, "kprobe/"+symbol),
		kretprobeTestFunc: kprobeTestProgramSpec(kretprobeTestFunc, "kretprobe/"+symbol),
	}}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		collectionSpec:     spec,
		collection:         coll,
		netlinkSocketCache: newNetlinkSocketCache(),
		options:            Options{KeepUnmappedProgramSpecs: true, SymFile: symFile},
		state:              running,
	}
	t.Cleanup(func() { _ = m.Stop(CleanAll) })
	return m
}

// kprobeTestUIDSuffix returns 4 random lowercase hex characters, for the probe UIDs of a test run not to match the
// kprobe_events lines left by an aborted earlier run
func kprobeTestUIDSuffix() string {
	return fmt.Sprintf("%04x", rand.IntN(0x10000))
}

// kprobeEventsWithUID returns the kprobe_events lines whose event name, the group/name token after "p:" or "rN:",
// contains _uid_
func kprobeEventsWithUID(t *testing.T, uid string) []string {
	t.Helper()
	content, err := tracefs.ReadFile(kprobe.eventsFilename())
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if _, eventName, ok := strings.Cut(fields[0], ":"); ok && strings.Contains(eventName, "_"+uid+"_") {
			lines = append(lines, line)
		}
	}
	return lines
}

// attachTestKprobe adds p, with the UID uid, on symbol to a new running manager whose Options.SymFile is symFile,
// detaches it, checks that no kprobe_events line is left, and returns the kprobe_events lines of p while it was attached
func attachTestKprobe(t *testing.T, symbol, symFile, uid string, p *Probe) []string {
	t.Helper()
	m := newKprobeTestManager(t, symbol, symFile)
	p.UID = uid
	p.HookFuncName = symbol
	if err := m.AddHook("", p); err != nil {
		t.Fatal(err)
	}
	// Attach ignores the errors of unavailable hook points, so AddHook can succeed without attaching
	if !p.IsRunning() {
		t.Fatalf("probe %s isn't running: %v", p.ProbeIdentificationPair, p.GetLastError())
	}
	lines := kprobeEventsWithUID(t, uid)

	if err := m.DetachHook(p.ProbeIdentificationPair); err != nil {
		t.Fatal(err)
	}
	if left := kprobeEventsWithUID(t, uid); len(left) != 0 {
		t.Errorf("kprobe_events lines left after DetachHook: %q", left)
	}
	return lines
}

func TestKprobeAttachBuiltin(t *testing.T) {
	requireKprobes(t)
	// the openat syscall function isn't in a module
	symbol, err := GetSyscallFnName("openat")
	if err != nil {
		t.Fatal(err)
	}
	uidSuffix := kprobeTestUIDSuffix()

	tests := []struct {
		name string
		uid  string
		// wantEventPrefix is the prefix of the kprobe_events line while the probe is attached, empty if the probe
		// must attach through the PMU, with no kprobe_events line
		wantEventPrefix string
		probe           *Probe
	}{
		{
			name:  "default PMU kprobe",
			uid:   "ebpfmgrtestpmu",
			probe: &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}},
		},
		{
			name:            "kretprobe with KProbeMaxActive",
			uid:             "ebpfmgrtestmaxactive",
			wantEventPrefix: "r16:",
			probe:           &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kretprobeTestFunc}, KProbeMaxActive: 16},
		},
		{
			name:            "AttachKprobeWithKprobeEvents",
			uid:             "ebpfmgrtestevents",
			wantEventPrefix: "p:",
			probe:           &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}, KprobeAttachMethod: AttachKprobeWithKprobeEvents},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := attachTestKprobe(t, symbol, "", tt.uid+uidSuffix, tt.probe)
			switch {
			case tt.wantEventPrefix == "" && len(lines) != 0:
				t.Errorf("a PMU kprobe shouldn't have kprobe_events lines, got %q", lines)
			case tt.wantEventPrefix != "" && (len(lines) != 1 || !strings.HasPrefix(lines[0], tt.wantEventPrefix)):
				t.Errorf("got kprobe_events lines %q, want one line starting with %q", lines, tt.wantEventPrefix)
			}
		})
	}

	t.Run("Options.SymFile sets the probe symbol file", func(t *testing.T) {
		custom := filepath.Join(t.TempDir(), "kallsyms")
		for symFile, want := range map[string]string{"": defaultSymFile, custom: custom} {
			p := &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}}
			attachTestKprobe(t, symbol, symFile, "ebpfmgrtestsymfile"+uidSuffix, p)
			if p.symFile != want {
				t.Errorf("Options.SymFile %q: probe symFile %q, want %q", symFile, p.symFile, want)
			}
		}
	})
}

// requireUniqueModuleSymbol checks, without findUniqueModuleSymbol, that the kernel symbol file lists exactly one
// symbol called name, in module. Otherwise it fails the test if affected, as the module retry then needs that symbol,
// else it skips the test.
func requireUniqueModuleSymbol(t *testing.T, name, module string, affected bool) {
	t.Helper()
	content, err := os.ReadFile(defaultSymFile)
	if err != nil {
		t.Fatal(err)
	}
	var count, inModule int
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[2] != name {
			continue
		}
		count++
		if len(fields) >= 4 && fields[3] == "["+module+"]" {
			inModule++
		}
	}
	if count == 1 && inModule == 1 {
		return
	}
	msg := fmt.Sprintf("%s lists %d %s, %d in [%s], want exactly one, in [%s]", defaultSymFile, count, name, inModule, module, module)
	if affected {
		t.Fatal(msg)
	}
	t.Skip(msg + " (is " + module + " loaded?)")
}

const (
	moduleKprobeTestSymbol = "__nf_conntrack_hash_insert"
	moduleKprobeTestModule = "nf_conntrack"
)

// rejectsBareModuleSymbol reports whether the kernel rejects a kprobe on the module symbol name given by its bare name
// with EADDRNOTAVAIL (see shouldRetryAsModuleSymbol).
func rejectsBareModuleSymbol(name string) bool {
	pfd, err := perfEventOpenPMU(name, 0, -1, kprobe, false, 0)
	if err == nil {
		_ = pfd.Close()
	}
	return errors.Is(err, unix.EADDRNOTAVAIL)
}

// TestKprobeModuleRetryKernel attaches kprobes on the nf_conntrack module symbol __nf_conntrack_hash_insert by its
// bare name. On kernels that reject the bare name, only the module:symbol retry can attach them.
func TestKprobeModuleRetryKernel(t *testing.T) {
	requireKprobes(t)
	versionCode, err := features.LinuxVersionCode()
	if err != nil {
		t.Fatal(err)
	}
	// the kprobe_events target is qualified only if the retry runs: on a 5.4.y kernel that rejects the bare name
	affected := isLinux54(versionCode) && rejectsBareModuleSymbol(moduleKprobeTestSymbol)
	requireUniqueModuleSymbol(t, moduleKprobeTestSymbol, moduleKprobeTestModule, affected)
	wantTarget := moduleKprobeTestSymbol
	if affected {
		wantTarget = moduleKprobeTestModule + ":" + moduleKprobeTestSymbol
	}
	t.Logf("kernel version code %#x, rejects the bare name: %v, kprobe_events target %s", versionCode, affected, wantTarget)
	pid := strconv.Itoa(Getpid())
	uidSuffix := kprobeTestUIDSuffix()

	tests := []struct {
		name string
		uid  string
		// wantEventPrefix is the prefix of the kprobe_events line while the probe is attached, before
		// moduleKprobeTestSymbol
		wantEventPrefix string
		// allowPMU accepts no kprobe_events line, for a probe attached through the PMU
		allowPMU bool
		probe    *Probe
	}{
		{
			name:            "default PMU",
			uid:             "ebpfmgrretrypmu",
			wantEventPrefix: "p:kprobes/p_",
			allowPMU:        true,
			probe:           &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}},
		},
		{
			name:            "AttachKprobeWithKprobeEvents",
			uid:             "ebpfmgrretryevents",
			wantEventPrefix: "p:kprobes/p_",
			probe:           &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}, KprobeAttachMethod: AttachKprobeWithKprobeEvents},
		},
		{
			name:            "kretprobe with KProbeMaxActive",
			uid:             "ebpfmgrretrymaxactive",
			wantEventPrefix: "r16:kprobes/r_",
			probe:           &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kretprobeTestFunc}, KProbeMaxActive: 16},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uid := tt.uid + uidSuffix
			lines := attachTestKprobe(t, moduleKprobeTestSymbol, "", uid, tt.probe)
			if tt.allowPMU && len(lines) == 0 {
				return
			}
			want := tt.wantEventPrefix + moduleKprobeTestSymbol + "_" + uid + "_" + pid + " " + wantTarget
			if len(lines) != 1 || lines[0] != want {
				t.Errorf("got kprobe_events lines %q, want [%q]", lines, want)
			}
		})
	}
}
