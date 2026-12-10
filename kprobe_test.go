package manager

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"golang.org/x/sys/unix"
)

const (
	retryTestSymbol    = "__nf_conntrack_hash_insert"
	retryTestQualified = "nf_conntrack:__nf_conntrack_hash_insert"
	retryTestSymFile   = "/fake/kallsyms"
	retryTestUID       = "ebpfmgrtest"
	retryTestProbeID   = 42
	// retryTestEventName is the name the register fake gives to the event: the bare symbol, as generateEventName does
	retryTestEventName = "p___nf_conntrack_hash_insert_ebpfmgrtest_1234"

	kallsymsUniqueModule = "ffff800008a10000 T do_sys_openat2\n" +
		"ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n"
	kallsymsDuplicate = "ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n" +
		"ffff800002345670 t __nf_conntrack_hash_insert\t[other_mod]\n"
	kallsymsBuiltin = "ffff800008a10000 T __nf_conntrack_hash_insert\n"
)

// kv returns the version code of the kernel version major.minor.patch, like KERNEL_VERSION
func kv(major, minor, patch uint32) uint32 {
	return major<<16 | minor<<8 | patch
}

// pmuAddrNotAvailErr returns an EADDRNOTAVAIL error shaped like the one of perfEventOpenPMU
func pmuAddrNotAvailErr() error {
	return fmt.Errorf("opening perf event: %w", unix.EADDRNOTAVAIL)
}

// tracefsErr returns an errno error shaped like the write error of registerTraceFSEvent
func tracefsErr(errno syscall.Errno) error {
	return fmt.Errorf("cannot write %q to %s: %w", "p:event symbol\n", kprobe.eventsFilename(),
		&os.PathError{Op: "write", Path: "/sys/kernel/tracing/kprobe_events", Err: errno})
}

// pmuSymbolNotFoundErr returns the error of perfEventOpenPMU for a missing symbol
func pmuSymbolNotFoundErr(name string) error {
	return fmt.Errorf("symbol '%s' not found: %w", name, syscall.EINVAL)
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestModuleRetryTarget(t *testing.T) {
	errVersion := errors.New("no version")
	errOpen := errors.New("open failed")
	errRead := errors.New("read failed")
	joinedErr := errors.Join(
		fmt.Errorf("couldn't enable kprobe %s: %w", ProbeIdentificationPair{UID: retryTestUID}, tracefsErr(unix.EADDRNOTAVAIL)),
		pmuAddrNotAvailErr())

	entries := []struct {
		desc       string
		err        error
		name       string
		version    uint32
		versionErr error
		// symFile is the content of the symbol file, reader replaces it when set
		symFile          string
		reader           io.Reader
		openErr          error
		want             string
		wantOK           bool
		wantVersionCalls int
		wantOpenCalls    int
	}{
		{
			desc: "PMU EADDRNOTAVAIL on 5.4.17", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 17), symFile: kallsymsUniqueModule,
			want: retryTestQualified, wantOK: true, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "PMU EADDRNOTAVAIL on clamped 5.4.255", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
			want: retryTestQualified, wantOK: true, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "tracefs EADDRNOTAVAIL", err: tracefsErr(unix.EADDRNOTAVAIL), name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
			want: retryTestQualified, wantOK: true, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "joined tracefs and PMU EADDRNOTAVAIL", err: joinedErr, name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
			want: retryTestQualified, wantOK: true, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "ENOENT", err: tracefsErr(unix.ENOENT), name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
		},
		{
			desc: "EINVAL", err: pmuSymbolNotFoundErr(retryTestSymbol), name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
		},
		{
			desc: "qualified name", err: pmuAddrNotAvailErr(), name: retryTestQualified,
			version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
		},
		{
			desc: "5.10", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 10, 0), symFile: kallsymsUniqueModule, wantVersionCalls: 1,
		},
		{
			desc: "4.19", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(4, 19, 0), symFile: kallsymsUniqueModule, wantVersionCalls: 1,
		},
		{
			desc: "version error", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 255), versionErr: errVersion, symFile: kallsymsUniqueModule, wantVersionCalls: 1,
		},
		{
			desc: "duplicate symbol", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsDuplicate, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "built-in symbol", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 255), symFile: kallsymsBuiltin, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "opener error", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 255), openErr: errOpen, wantVersionCalls: 1, wantOpenCalls: 1,
		},
		{
			desc: "read error", err: pmuAddrNotAvailErr(), name: retryTestSymbol,
			version: kv(5, 4, 255), reader: iotest.ErrReader(errRead), wantVersionCalls: 1, wantOpenCalls: 1,
		},
	}
	for _, entry := range entries {
		t.Run(entry.desc, func(t *testing.T) {
			var versionCalls, openCalls int
			var file *closeRecorder
			versionCode := func() (uint32, error) {
				versionCalls++
				return entry.version, entry.versionErr
			}
			open := func() (io.ReadCloser, error) {
				openCalls++
				if entry.openErr != nil {
					return nil, entry.openErr
				}
				file = &closeRecorder{Reader: strings.NewReader(entry.symFile)}
				if entry.reader != nil {
					file.Reader = entry.reader
				}
				return file, nil
			}

			got, ok := moduleRetryTarget(entry.err, entry.name, versionCode, open)
			if got != entry.want || ok != entry.wantOK {
				t.Errorf("got (%q, %v), want (%q, %v)", got, ok, entry.want, entry.wantOK)
			}
			if versionCalls != entry.wantVersionCalls {
				t.Errorf("version func called %d times, want %d", versionCalls, entry.wantVersionCalls)
			}
			if openCalls != entry.wantOpenCalls {
				t.Errorf("opener called %d times, want %d", openCalls, entry.wantOpenCalls)
			}
			if file != nil && !file.closed {
				t.Error("symbol file not closed")
			}
		})
	}
}

// kprobeSeamFakes replaces the seams of the kprobe attach path. Every fake records its call in calls. Fakes that a
// test doesn't set fail the test when called.
type kprobeSeamFakes struct {
	calls            []string
	openPMU          func(name string) (*fd, error)
	registerTraceFS  func(args traceFsEventArgs) (int, string, error)
	unregister       func(eventsFile, name string) error
	openTracingEvent func(probeID int) (*fd, error)
	versionCode      func() (uint32, error)
	// symFile is the content returned by the openSymFile fake, which also checks it gets retryTestSymFile
	symFile string
}

var errUnexpectedSeamCall = errors.New("unexpected seam call")

func stubKprobeSeams(t *testing.T) *kprobeSeamFakes {
	t.Helper()
	savedVersion, savedOpen := kernelVersionCode, openSymFile
	savedPMU, savedRegister, savedUnregister, savedTracing := kprobeOpenPMU, kprobeRegisterTraceFS, kprobeUnregisterTraceFS, kprobeOpenTracingEvent
	t.Cleanup(func() {
		kernelVersionCode, openSymFile = savedVersion, savedOpen
		kprobeOpenPMU, kprobeRegisterTraceFS, kprobeUnregisterTraceFS, kprobeOpenTracingEvent = savedPMU, savedRegister, savedUnregister, savedTracing
	})

	f := &kprobeSeamFakes{}
	unexpected := func(call string) error {
		t.Errorf("%s: %v", call, errUnexpectedSeamCall)
		return fmt.Errorf("%s: %w", call, errUnexpectedSeamCall)
	}
	kprobeOpenPMU = func(name string, offset, pid int, eventType probeType, retProbe bool, referenceCounterOffset uint64) (*fd, error) {
		call := fmt.Sprintf("pmu(%s, ret=%v)", name, retProbe)
		f.calls = append(f.calls, call)
		if f.openPMU == nil {
			return nil, unexpected(call)
		}
		return f.openPMU(name)
	}
	kprobeRegisterTraceFS = func(args traceFsEventArgs) (int, string, error) {
		call := fmt.Sprintf("register(symbol=%s, target=%s, ret=%v, maxActive=%d)", args.Symbol, args.Target, args.ReturnProbe, args.MaxActive)
		f.calls = append(f.calls, call)
		if f.registerTraceFS == nil {
			return -1, "", unexpected(call)
		}
		return f.registerTraceFS(args)
	}
	kprobeUnregisterTraceFS = func(eventsFile, name string) error {
		call := fmt.Sprintf("unregister(%s, %s)", eventsFile, name)
		f.calls = append(f.calls, call)
		if f.unregister == nil {
			return unexpected(call)
		}
		return f.unregister(eventsFile, name)
	}
	kprobeOpenTracingEvent = func(probeID int, pid int) (*fd, error) {
		call := fmt.Sprintf("openTracingEvent(%d)", probeID)
		f.calls = append(f.calls, call)
		if f.openTracingEvent == nil {
			return nil, unexpected(call)
		}
		return f.openTracingEvent(probeID)
	}
	kernelVersionCode = func() (uint32, error) {
		f.calls = append(f.calls, "version()")
		if f.versionCode == nil {
			return 0, unexpected("version()")
		}
		return f.versionCode()
	}
	openSymFile = func(path string) (io.ReadCloser, error) {
		call := fmt.Sprintf("openSymFile(%s)", path)
		f.calls = append(f.calls, call)
		if path != retryTestSymFile {
			t.Errorf("openSymFile got %q, want the probe's symFile %q", path, retryTestSymFile)
		}
		if f.symFile == "" {
			return nil, unexpected(call)
		}
		return io.NopCloser(strings.NewReader(f.symFile)), nil
	}
	return f
}

// retryOn54 sets the fakes of a 5.4.y kernel where retryTestSymbol is a unique module symbol
func (f *kprobeSeamFakes) retryOn54() {
	f.versionCode = func() (uint32, error) { return kv(5, 4, 255), nil }
	f.symFile = kallsymsUniqueModule
}

// newTestFD returns a valid fd, a duplicate of /dev/null
func newTestFD(t *testing.T) *fd {
	t.Helper()
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	dup, err := unix.Dup(int(devNull.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return newFD(uint32(dup))
}

// closeTestLink closes the perf event of tl only: tracefsLink.Close would unregister its event from the real tracefs
func closeTestLink(t *testing.T, tl *tracefsLink) {
	t.Helper()
	if tl == nil {
		return
	}
	if err := tl.perfEventLink.Close(); err != nil {
		t.Error(err)
	}
}

type retryTestProbeKind int

const (
	retryTestDefaultKprobe retryTestProbeKind = iota
	retryTestKprobeEvents
	retryTestKretprobeMaxActive
)

func (k retryTestProbeKind) String() string {
	switch k {
	case retryTestKprobeEvents:
		return "AttachKprobeWithKprobeEvents"
	case retryTestKretprobeMaxActive:
		return "kretprobe with KProbeMaxActive"
	default:
		return "default kprobe"
	}
}

// newRetryTestProbe returns a probe on hookFuncName of the given kind, with retryTestSymFile as its symbol file
func newRetryTestProbe(kind retryTestProbeKind, hookFuncName string) *Probe {
	p := &Probe{
		ProbeIdentificationPair: ProbeIdentificationPair{UID: retryTestUID, EBPFFuncName: "kprobe_test"},
		HookFuncName:            hookFuncName,
		symFile:                 retryTestSymFile,
		attachPID:               1234,
	}
	switch kind {
	case retryTestKprobeEvents:
		p.KprobeAttachMethod = AttachKprobeWithKprobeEvents
	case retryTestKretprobeMaxActive:
		p.isReturnProbe = true
		p.KProbeMaxActive = 16
	}
	return p
}

func pmuCall(name string, ret bool) string {
	return fmt.Sprintf("pmu(%s, ret=%v)", name, ret)
}

func registerCall(target string, ret bool, maxActive int) string {
	return fmt.Sprintf("register(symbol=%s, target=%s, ret=%v, maxActive=%d)", retryTestSymbol, target, ret, maxActive)
}

const (
	versionCall = "version()"
	openerCall  = "openSymFile(" + retryTestSymFile + ")"
)

var tracingEventCall = fmt.Sprintf("openTracingEvent(%d)", retryTestProbeID)

func checkCalls(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("seam calls:\n  got  %q\n  want %q", got, want)
	}
}

func TestKprobeModuleRetryFailedRetry(t *testing.T) {
	for _, kind := range []retryTestProbeKind{retryTestDefaultKprobe, retryTestKprobeEvents} {
		t.Run(kind.String(), func(t *testing.T) {
			f := stubKprobeSeams(t)
			f.retryOn54()
			f.openPMU = func(name string) (*fd, error) {
				if name == retryTestQualified {
					return nil, pmuSymbolNotFoundErr(name)
				}
				return nil, pmuAddrNotAvailErr()
			}
			f.registerTraceFS = func(args traceFsEventArgs) (int, string, error) {
				if args.Target != "" {
					return -1, "", tracefsErr(unix.ENOENT)
				}
				return -1, "", tracefsErr(unix.EADDRNOTAVAIL)
			}
			p := newRetryTestProbe(kind, retryTestSymbol)

			tl, err := p.openKprobeLink()
			closeTestLink(t, tl)
			if err == nil {
				t.Fatal("openKprobeLink succeeded")
			}
			if !errors.Is(err, unix.EADDRNOTAVAIL) {
				t.Errorf("errors.Is(%v, EADDRNOTAVAIL) is false", err)
			}
			if isHookUnavailable(err) {
				t.Errorf("isHookUnavailable(%v) is true", err)
			}
			if wrapped := fmt.Errorf("couldn't start probe %s: %w", p.ProbeIdentificationPair, err); isHookUnavailable(wrapped) {
				t.Errorf("isHookUnavailable(%v) is true", wrapped)
			}
			if !strings.Contains(err.Error(), "retry as nf_conntrack:") {
				t.Errorf("error %q doesn't contain %q", err, "retry as nf_conntrack:")
			}
		})
	}
}

func TestKprobeModuleRetryCallOrder(t *testing.T) {
	entries := []struct {
		kind retryTestProbeKind
		// retrySucceeds makes the last attach call of the retry succeed
		retrySucceeds bool
		wantCalls     []string
	}{
		{
			kind: retryTestDefaultKprobe,
			wantCalls: []string{pmuCall(retryTestSymbol, false), versionCall, openerCall,
				pmuCall(retryTestQualified, false), registerCall(retryTestQualified, false, 0)},
		},
		{
			kind: retryTestDefaultKprobe, retrySucceeds: true,
			wantCalls: []string{pmuCall(retryTestSymbol, false), versionCall, openerCall,
				pmuCall(retryTestQualified, false), registerCall(retryTestQualified, false, 0), tracingEventCall},
		},
		{
			kind: retryTestKprobeEvents,
			wantCalls: []string{registerCall("", false, 0), pmuCall(retryTestSymbol, false), versionCall, openerCall,
				registerCall(retryTestQualified, false, 0), pmuCall(retryTestQualified, false)},
		},
		{
			kind: retryTestKprobeEvents, retrySucceeds: true,
			wantCalls: []string{registerCall("", false, 0), pmuCall(retryTestSymbol, false), versionCall, openerCall,
				registerCall(retryTestQualified, false, 0), pmuCall(retryTestQualified, false)},
		},
		{
			kind: retryTestKretprobeMaxActive,
			wantCalls: []string{registerCall("", true, 16), pmuCall(retryTestSymbol, true), versionCall, openerCall,
				registerCall(retryTestQualified, true, 16), pmuCall(retryTestQualified, true)},
		},
		{
			kind: retryTestKretprobeMaxActive, retrySucceeds: true,
			wantCalls: []string{registerCall("", true, 16), pmuCall(retryTestSymbol, true), versionCall, openerCall,
				registerCall(retryTestQualified, true, 16), pmuCall(retryTestQualified, true)},
		},
	}
	for _, entry := range entries {
		t.Run(fmt.Sprintf("%s retrySucceeds=%v", entry.kind, entry.retrySucceeds), func(t *testing.T) {
			f := stubKprobeSeams(t)
			f.retryOn54()
			pmuFirst := entry.kind == retryTestDefaultKprobe
			f.openPMU = func(name string) (*fd, error) {
				if name == retryTestQualified && entry.retrySucceeds && !pmuFirst {
					return newTestFD(t), nil
				}
				return nil, pmuAddrNotAvailErr()
			}
			f.registerTraceFS = func(args traceFsEventArgs) (int, string, error) {
				if args.Target == retryTestQualified && entry.retrySucceeds && pmuFirst {
					return retryTestProbeID, retryTestEventName, nil
				}
				return -1, "", tracefsErr(unix.EADDRNOTAVAIL)
			}
			f.openTracingEvent = func(int) (*fd, error) { return newTestFD(t), nil }
			p := newRetryTestProbe(entry.kind, retryTestSymbol)

			tl, err := p.openKprobeLink()
			closeTestLink(t, tl)
			checkCalls(t, f.calls, entry.wantCalls)
			if !entry.retrySucceeds {
				if err == nil {
					t.Error("openKprobeLink succeeded")
				}
				return
			}
			if err != nil {
				t.Fatalf("openKprobeLink: %v", err)
			}
			if tl == nil {
				t.Fatal("openKprobeLink returned a nil link")
			}
			wantEventName := ""
			if pmuFirst {
				wantEventName = retryTestEventName
			}
			if tl.EventName != wantEventName {
				t.Errorf("link event name %q, want %q", tl.EventName, wantEventName)
			}
		})
	}
}

func TestKprobeModuleRetryHookPointNotExist(t *testing.T) {
	for _, kind := range []retryTestProbeKind{retryTestDefaultKprobe, retryTestKprobeEvents} {
		for _, flagSet := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s kprobeHookPointNotExist=%v", kind, flagSet), func(t *testing.T) {
				f := stubKprobeSeams(t)
				f.retryOn54()
				f.openPMU = func(name string) (*fd, error) {
					if name == retryTestQualified {
						return nil, pmuSymbolNotFoundErr(name)
					}
					return nil, pmuAddrNotAvailErr()
				}
				f.registerTraceFS = func(args traceFsEventArgs) (int, string, error) {
					if args.Target != "" {
						return -1, "", tracefsErr(unix.ENOENT)
					}
					return -1, "", tracefsErr(unix.EADDRNOTAVAIL)
				}
				p := newRetryTestProbe(kind, retryTestSymbol)
				p.kprobeHookPointNotExist = flagSet

				tl, err := p.openKprobeLink()
				closeTestLink(t, tl)
				if err == nil {
					t.Fatal("openKprobeLink succeeded")
				}
				if !slices.Contains(f.calls, registerCall(retryTestQualified, false, 0)) {
					t.Errorf("no register call with the qualified target in %q", f.calls)
				}
				if p.kprobeHookPointNotExist != flagSet {
					t.Errorf("kprobeHookPointNotExist is %v, want %v", p.kprobeHookPointNotExist, flagSet)
				}
			})
		}
	}
}

func TestKprobeModuleRetryTraceFSTarget(t *testing.T) {
	f := stubKprobeSeams(t)
	f.retryOn54()
	f.openPMU = func(string) (*fd, error) { return nil, pmuAddrNotAvailErr() }
	var retryArgs []traceFsEventArgs
	f.registerTraceFS = func(args traceFsEventArgs) (int, string, error) {
		if args.Target != "" {
			retryArgs = append(retryArgs, args)
			return retryTestProbeID, retryTestEventName, nil
		}
		return -1, "", tracefsErr(unix.EADDRNOTAVAIL)
	}
	f.openTracingEvent = func(int) (*fd, error) { return newTestFD(t), nil }
	p := newRetryTestProbe(retryTestDefaultKprobe, retryTestSymbol)

	tl, err := p.openKprobeLink()
	closeTestLink(t, tl)
	if err != nil {
		t.Fatalf("openKprobeLink: %v", err)
	}
	if len(retryArgs) != 1 {
		t.Fatalf("got %d register calls with a target, want 1", len(retryArgs))
	}
	args := retryArgs[0]
	if args.Target != retryTestQualified || args.Symbol != retryTestSymbol {
		t.Errorf("register got Target %q and Symbol %q, want %q and %q", args.Target, args.Symbol, retryTestQualified, retryTestSymbol)
	}
	if args.Type != kprobe || args.UID != retryTestUID || args.AttachingPID != p.attachPID {
		t.Errorf("register got %+v, want the probe's type, UID and attach PID", args)
	}
}

func TestKprobeModuleRetryProbeIDNotExistCleanup(t *testing.T) {
	entries := []struct {
		desc string
		// retry makes the bare-name attempt fail with EADDRNOTAVAIL, so that ErrProbeIDNotExist comes from the retry
		retry       bool
		wantCleanup string
	}{
		{desc: "bare name", wantCleanup: "p___nf_conntrack_hash_insert_0"},
		{desc: "retry", retry: true, wantCleanup: "p_nf_conntrack___nf_conntrack_hash_insert_0"},
	}
	for _, entry := range entries {
		t.Run(entry.desc, func(t *testing.T) {
			f := stubKprobeSeams(t)
			f.retryOn54()
			f.openPMU = func(string) (*fd, error) { return nil, pmuAddrNotAvailErr() }
			registerCalls := 0
			f.registerTraceFS = func(args traceFsEventArgs) (int, string, error) {
				if entry.retry && args.Target == "" {
					return -1, "", tracefsErr(unix.EADDRNOTAVAIL)
				}
				registerCalls++
				if registerCalls == 1 {
					return -1, "", ErrProbeIDNotExist
				}
				return retryTestProbeID, retryTestEventName, nil
			}
			var cleanups []string
			f.unregister = func(eventsFile, name string) error {
				if eventsFile != kprobe.eventsFilename() {
					t.Errorf("unregister got events file %q, want %q", eventsFile, kprobe.eventsFilename())
				}
				cleanups = append(cleanups, name)
				return nil
			}
			f.openTracingEvent = func(int) (*fd, error) { return newTestFD(t), nil }
			p := newRetryTestProbe(retryTestKprobeEvents, retryTestSymbol)

			tl, err := p.openKprobeLink()
			closeTestLink(t, tl)
			if err != nil {
				t.Fatalf("openKprobeLink: %v", err)
			}
			if !slices.Equal(cleanups, []string{entry.wantCleanup}) {
				t.Errorf("cleanups %q, want %q", cleanups, []string{entry.wantCleanup})
			}
		})
	}
}

func TestKprobeModuleRetryFirstAttemptSuccess(t *testing.T) {
	t.Run("PMU first", func(t *testing.T) {
		f := stubKprobeSeams(t)
		f.openPMU = func(string) (*fd, error) { return newTestFD(t), nil }
		p := newRetryTestProbe(retryTestDefaultKprobe, retryTestSymbol)

		tl, err := p.openKprobeLink()
		closeTestLink(t, tl)
		if err != nil || tl == nil {
			t.Fatalf("openKprobeLink: (%v, %v)", tl, err)
		}
		checkCalls(t, f.calls, []string{pmuCall(retryTestSymbol, false)})
	})
	t.Run("tracefs first", func(t *testing.T) {
		f := stubKprobeSeams(t)
		f.registerTraceFS = func(traceFsEventArgs) (int, string, error) {
			return retryTestProbeID, retryTestEventName, nil
		}
		f.openTracingEvent = func(int) (*fd, error) { return newTestFD(t), nil }
		p := newRetryTestProbe(retryTestKprobeEvents, retryTestSymbol)

		tl, err := p.openKprobeLink()
		closeTestLink(t, tl)
		if err != nil || tl == nil {
			t.Fatalf("openKprobeLink: (%v, %v)", tl, err)
		}
		if tl.EventName != retryTestEventName {
			t.Errorf("link event name %q, want %q", tl.EventName, retryTestEventName)
		}
		checkCalls(t, f.calls, []string{registerCall("", false, 0), tracingEventCall})
	})
}

func TestKprobeModuleRetryNoRetry(t *testing.T) {
	entries := []struct {
		desc         string
		hookFuncName string
		version      uint32
		symFile      string
		// wantGateCalls are the version and opener calls after the first attempt
		wantGateCalls []string
	}{
		{
			desc: "5.10", hookFuncName: retryTestSymbol, version: kv(5, 10, 0), symFile: kallsymsUniqueModule,
			wantGateCalls: []string{versionCall},
		},
		{
			desc: "built-in symbol", hookFuncName: retryTestSymbol, version: kv(5, 4, 255), symFile: kallsymsBuiltin,
			wantGateCalls: []string{versionCall, openerCall},
		},
		{
			desc: "qualified name", hookFuncName: retryTestQualified, version: kv(5, 4, 255), symFile: kallsymsUniqueModule,
		},
	}
	for _, entry := range entries {
		for _, kind := range []retryTestProbeKind{retryTestDefaultKprobe, retryTestKprobeEvents} {
			t.Run(fmt.Sprintf("%s %s", entry.desc, kind), func(t *testing.T) {
				f := stubKprobeSeams(t)
				f.versionCode = func() (uint32, error) { return entry.version, nil }
				f.symFile = entry.symFile
				pmuSentinel := fmt.Errorf("pmu: %w", unix.EADDRNOTAVAIL)
				tracefsSentinel := fmt.Errorf("tracefs: %w", unix.EADDRNOTAVAIL)
				f.openPMU = func(string) (*fd, error) { return nil, pmuSentinel }
				f.registerTraceFS = func(traceFsEventArgs) (int, string, error) { return -1, "", tracefsSentinel }
				p := newRetryTestProbe(kind, entry.hookFuncName)

				tl, err := p.openKprobeLink()
				closeTestLink(t, tl)
				pmuAttempt := pmuCall(entry.hookFuncName, false)
				registerAttempt := fmt.Sprintf("register(symbol=%s, target=, ret=false, maxActive=0)", entry.hookFuncName)
				var wantCalls []string
				if kind == retryTestDefaultKprobe {
					if err != pmuSentinel {
						t.Errorf("got error %v, want the PMU error %v", err, pmuSentinel)
					}
					wantCalls = append([]string{pmuAttempt}, entry.wantGateCalls...)
				} else {
					want := errors.Join(fmt.Errorf("couldn't enable kprobe %s: %w", p.ProbeIdentificationPair, tracefsSentinel), pmuSentinel)
					if err == nil || err.Error() != want.Error() {
						t.Errorf("got error %v, want %v", err, want)
					}
					if !errors.Is(err, pmuSentinel) || !errors.Is(err, tracefsSentinel) {
						t.Errorf("error %v doesn't wrap both first-attempt errors", err)
					}
					wantCalls = append([]string{registerAttempt, pmuAttempt}, entry.wantGateCalls...)
				}
				checkCalls(t, f.calls, wantCalls)
			})
		}
	}
}
