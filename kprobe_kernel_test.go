package manager

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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

// builtinKprobeSymbol returns a kernel function that isn't in a module: do_sys_openat2 if the kernel has it, else the
// openat syscall function
func builtinKprobeSymbol(t *testing.T) string {
	t.Helper()
	f, err := os.Open(defaultSymFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		// built-in symbols have no [module] field
		if fields := strings.Fields(scanner.Text()); len(fields) == 3 && fields[2] == "do_sys_openat2" {
			return fields[2]
		}
	}
	if err = scanner.Err(); err != nil {
		t.Fatal(err)
	}
	symbol, err := GetSyscallFnName("openat")
	if err != nil {
		t.Fatal(err)
	}
	return symbol
}

// newKprobeTestManager returns a running manager with a kprobe and a kretprobe program on symbol
func newKprobeTestManager(t *testing.T, symbol string) *Manager {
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
		options:            Options{KeepUnmappedProgramSpecs: true},
		state:              running,
	}
	t.Cleanup(func() { _ = m.Stop(CleanAll) })
	return m
}

// kprobeEventsWithUID returns the kprobe_events lines that contain uid
func kprobeEventsWithUID(t *testing.T, uid string) []string {
	t.Helper()
	content, err := tracefs.ReadFile(kprobe.eventsFilename())
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(content), "\n") {
		if strings.Contains(line, uid) {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestKprobeAttachBuiltin(t *testing.T) {
	requireKprobes(t)
	symbol := builtinKprobeSymbol(t)
	t.Logf("hook point: %s", symbol)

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
			m := newKprobeTestManager(t, symbol)
			p := tt.probe
			p.UID = tt.uid
			p.HookFuncName = symbol
			if err := m.AddHook("", p); err != nil {
				t.Fatal(err)
			}
			// Attach ignores the errors of unavailable hook points, so AddHook can succeed without attaching
			if !p.IsRunning() {
				t.Fatalf("probe %s isn't running: %v", p.ProbeIdentificationPair, p.GetLastError())
			}

			lines := kprobeEventsWithUID(t, tt.uid)
			switch {
			case tt.wantEventPrefix == "" && len(lines) != 0:
				t.Errorf("a PMU kprobe shouldn't have kprobe_events lines, got %q", lines)
			case tt.wantEventPrefix != "" && (len(lines) != 1 || !strings.HasPrefix(lines[0], tt.wantEventPrefix)):
				t.Errorf("got kprobe_events lines %q, want one line starting with %q", lines, tt.wantEventPrefix)
			}

			if err := m.DetachHook(p.ProbeIdentificationPair); err != nil {
				t.Fatal(err)
			}
			if lines = kprobeEventsWithUID(t, tt.uid); len(lines) != 0 {
				t.Errorf("kprobe_events lines left after DetachHook: %q", lines)
			}
		})
	}
	t.Run("symfile", func(t *testing.T) {
		tempSymFile := filepath.Join(t.TempDir(), "kallsyms")
		for _, entry := range []struct {
			desc    string
			uid     string
			symFile string
			want    string
		}{
			{desc: "Options.SymFile set", uid: "ebpfmgrtestsymfile", symFile: tempSymFile, want: tempSymFile},
			{desc: "Options.SymFile unset", uid: "ebpfmgrtestdefaultsymfile", want: defaultSymFile},
		} {
			t.Run(entry.desc, func(t *testing.T) {
				m := newKprobeTestManager(t, symbol)
				m.options.SymFile = entry.symFile
				p := &Probe{ProbeIdentificationPair: ProbeIdentificationPair{UID: entry.uid, EBPFFuncName: kprobeTestFunc}, HookFuncName: symbol}
				if err := m.AddHook("", p); err != nil {
					t.Fatal(err)
				}
				if p.symFile != entry.want {
					t.Errorf("probe symFile %q, want %q", p.symFile, entry.want)
				}
				if err := m.DetachHook(p.ProbeIdentificationPair); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
}

// requireUniqueModuleSymbol skips the test unless the kernel symbol file lists exactly one symbol called name, in
// module
func requireUniqueModuleSymbol(t *testing.T, name, module string) {
	t.Helper()
	f, err := os.Open(defaultSymFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, ok, err := findUniqueModuleSymbol(f, name)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || got != module {
		t.Skipf("%s doesn't list exactly one %s in [%s] (is %s loaded?)", defaultSymFile, name, module, module)
	}
}

// forceBareNameAddrNotAvail makes kprobeOpenPMU and kprobeRegisterTraceFS fail with EADDRNOTAVAIL on a bare symbol
// name, like Linux 5.4.y does for module symbols, and pass a module:symbol target to the real functions. It returns
// the log of the calls passed to the real functions: "pmu" or "tracefs".
func forceBareNameAddrNotAvail(t *testing.T) *[]string {
	t.Helper()
	realOpenPMU, realRegisterTraceFS := kprobeOpenPMU, kprobeRegisterTraceFS
	t.Cleanup(func() { kprobeOpenPMU, kprobeRegisterTraceFS = realOpenPMU, realRegisterTraceFS })

	var qualifiedCalls []string
	kprobeOpenPMU = func(name string, offset, pid int, eventType probeType, retProbe bool, referenceCounterOffset uint64) (*fd, error) {
		if !strings.Contains(name, ":") {
			return nil, pmuAddrNotAvailErr()
		}
		qualifiedCalls = append(qualifiedCalls, "pmu")
		return realOpenPMU(name, offset, pid, eventType, retProbe, referenceCounterOffset)
	}
	kprobeRegisterTraceFS = func(args traceFsEventArgs) (int, string, error) {
		if args.Target == "" {
			return -1, "", tracefsErr(unix.EADDRNOTAVAIL)
		}
		qualifiedCalls = append(qualifiedCalls, "tracefs")
		return realRegisterTraceFS(args)
	}
	return &qualifiedCalls
}

// setKernelVersionCode makes kernelVersionCode return the version code v until the end of the test
func setKernelVersionCode(t *testing.T, v uint32) {
	t.Helper()
	realKernelVersionCode := kernelVersionCode
	t.Cleanup(func() { kernelVersionCode = realKernelVersionCode })
	kernelVersionCode = func() (uint32, error) { return v, nil }
}

// TestKprobeModuleRetryKernel attaches kprobes on the nf_conntrack module symbol __nf_conntrack_hash_insert with the
// 5.4.y gate forced and the bare-name attach forced to fail with EADDRNOTAVAIL, so that only the module:symbol retry
// can attach them, through the real PMU and kprobe_events.
func TestKprobeModuleRetryKernel(t *testing.T) {
	requireKprobes(t)
	requireUniqueModuleSymbol(t, retryTestSymbol, "nf_conntrack")
	pid := strconv.Itoa(Getpid())

	t.Run("control on 5.10", func(t *testing.T) {
		qualifiedCalls := forceBareNameAddrNotAvail(t)
		setKernelVersionCode(t, kv(5, 10, 0))
		uid := "ebpfmgrretrycontrol"
		m := newKprobeTestManager(t, retryTestSymbol)
		p := &Probe{ProbeIdentificationPair: ProbeIdentificationPair{UID: uid, EBPFFuncName: kprobeTestFunc}, HookFuncName: retryTestSymbol}

		err := m.AddHook("", p)
		if !errors.Is(err, unix.EADDRNOTAVAIL) {
			t.Fatalf("AddHook error %v, want the forced EADDRNOTAVAIL", err)
		}
		if strings.Contains(err.Error(), "retry as") {
			t.Errorf("AddHook error %q mentions a retry", err)
		}
		if p.IsRunning() {
			t.Errorf("probe %s is running", p.ProbeIdentificationPair)
		}
		if len(*qualifiedCalls) != 0 {
			t.Errorf("got attach calls on the qualified target %q, want none", *qualifiedCalls)
		}
		// the failed AddHook doesn't add the probe to the manager, so there's nothing to detach
		if lines := kprobeEventsWithUID(t, uid); len(lines) != 0 {
			t.Errorf("kprobe_events lines left after the failed AddHook: %q", lines)
		}
	})

	tests := []struct {
		name string
		uid  string
		// wantCalls is the log of the attach calls on the qualified target
		wantCalls []string
		// wantEventLine is the kprobe_events line while the probe is attached, empty if the probe must attach
		// through the PMU, with no kprobe_events line
		wantEventLine string
		probe         *Probe
	}{
		{
			name:      "default PMU retry",
			uid:       "ebpfmgrretrypmu",
			wantCalls: []string{"pmu"},
			probe:     &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}},
		},
		{
			name:          "AttachKprobeWithKprobeEvents retry",
			uid:           "ebpfmgrretryevents",
			wantCalls:     []string{"tracefs"},
			wantEventLine: "p:kprobes/p_" + retryTestSymbol + "_ebpfmgrretryevents_" + pid + " " + retryTestQualified,
			probe:         &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kprobeTestFunc}, KprobeAttachMethod: AttachKprobeWithKprobeEvents},
		},
		{
			name:          "kretprobe with KProbeMaxActive retry",
			uid:           "ebpfmgrretrymaxactive",
			wantCalls:     []string{"tracefs"},
			wantEventLine: "r16:kprobes/r_" + retryTestSymbol + "_ebpfmgrretrymaxactive_" + pid + " " + retryTestQualified,
			probe:         &Probe{ProbeIdentificationPair: ProbeIdentificationPair{EBPFFuncName: kretprobeTestFunc}, KProbeMaxActive: 16},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			qualifiedCalls := forceBareNameAddrNotAvail(t)
			setKernelVersionCode(t, kv(5, 4, 255))
			m := newKprobeTestManager(t, retryTestSymbol)
			p := tt.probe
			p.UID = tt.uid
			p.HookFuncName = retryTestSymbol
			if err := m.AddHook("", p); err != nil {
				t.Fatal(err)
			}
			// Attach ignores the errors of unavailable hook points, so AddHook can succeed without attaching
			if !p.IsRunning() {
				t.Fatalf("probe %s isn't running: %v", p.ProbeIdentificationPair, p.GetLastError())
			}
			if !slices.Equal(*qualifiedCalls, tt.wantCalls) {
				t.Errorf("got attach calls on the qualified target %q, want %q", *qualifiedCalls, tt.wantCalls)
			}

			lines := kprobeEventsWithUID(t, tt.uid)
			switch {
			case tt.wantEventLine == "" && len(lines) != 0:
				t.Errorf("a PMU kprobe shouldn't have kprobe_events lines, got %q", lines)
			case tt.wantEventLine != "" && (len(lines) != 1 || lines[0] != tt.wantEventLine):
				t.Errorf("got kprobe_events lines %q, want %q", lines, tt.wantEventLine)
			}

			if err := m.DetachHook(p.ProbeIdentificationPair); err != nil {
				t.Fatal(err)
			}
			if lines = kprobeEventsWithUID(t, tt.uid); len(lines) != 0 {
				t.Errorf("kprobe_events lines left after DetachHook: %q", lines)
			}
		})
	}
}
