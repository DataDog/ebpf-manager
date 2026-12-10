package manager

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

type KprobeAttachMethod = AttachMethod

const (
	AttachKprobeMethodNotSet      = AttachMethodNotSet
	AttachKprobeWithPerfEventOpen = AttachWithPerfEventOpen
	AttachKprobeWithKprobeEvents  = AttachWithProbeEvents
)

func (p *Probe) prefix() string {
	return tracefsPrefix(p.isReturnProbe)
}

type attachFunc func() (*tracefsLink, error)

// Seams of the kprobe attach path, only reassigned by tests
var (
	kernelVersionCode       = features.LinuxVersionCode
	openSymFile             = func(path string) (io.ReadCloser, error) { return os.Open(path) }
	kprobeOpenPMU           = perfEventOpenPMU
	kprobeRegisterTraceFS   = registerTraceFSEvent
	kprobeUnregisterTraceFS = unregisterTraceFSEvent
	kprobeOpenTracingEvent  = perfEventOpenTracingEvent
)

// attachKprobe - Attaches the probe to its kprobe
func (p *Probe) attachKprobe() error {
	if len(p.HookFuncName) == 0 {
		return fmt.Errorf("HookFuncName, MatchFuncName or SyscallFuncName is required")
	}

	tl, err := p.openKprobeLink()
	if err != nil {
		return err
	}

	if err := attachPerfEvent(tl.perfEventLink, p.program); err != nil {
		_ = tl.Close()
		return fmt.Errorf("attach %s: %w", p.ProbeIdentificationPair, err)
	}
	p.progLink = tl
	return nil
}

// openKprobeLink opens the perf event of the kprobe on HookFuncName. If that fails and moduleRetryTarget allows it,
// it retries once on module:HookFuncName. A failed retry returns the error of the first attempt, with the retry
// error in the message only.
func (p *Probe) openKprobeLink() (*tracefsLink, error) {
	tl, err := p.attachKprobeTarget(p.HookFuncName, false)
	if err == nil {
		return tl, nil
	}

	qualified, ok := moduleRetryTarget(err, p.HookFuncName, kernelVersionCode, func() (io.ReadCloser, error) {
		return openSymFile(p.symFile)
	})
	if !ok {
		return nil, err
	}
	tl, retryErr := p.attachKprobeTarget(qualified, true)
	if retryErr != nil {
		return nil, fmt.Errorf("%w (retry as %s: %v)", err, qualified, retryErr)
	}
	return tl, nil
}

// attachKprobeTarget opens the perf event of the kprobe on target, through the PMU or kprobe_events. retry is set
// for the module retry of openKprobeLink: it always falls back to the other attach method.
func (p *Probe) attachKprobeTarget(target string, retry bool) (*tracefsLink, error) {
	var eventsFunc attachFunc = func() (*tracefsLink, error) {
		return p.attachWithKprobeEvents(target, retry)
	}
	var pmuFunc attachFunc = func() (*tracefsLink, error) {
		pfd, err := kprobeOpenPMU(target, 0, -1, kprobe, p.isReturnProbe, 0)
		if err != nil {
			return nil, err
		}
		return &tracefsLink{perfEventLink: newPerfEventLink(pfd), Type: kprobe}, nil
	}

	pmuFirst := true
	startFunc, fallbackFunc := pmuFunc, eventsFunc
	// currently the perf event open ABI doesn't allow to specify the max active parameter
	if (p.KProbeMaxActive > 0 && p.isReturnProbe) || p.KprobeAttachMethod == AttachKprobeWithKprobeEvents {
		pmuFirst = false
		startFunc, fallbackFunc = eventsFunc, pmuFunc
	}

	var startErr, fallbackErr error
	var tl *tracefsLink
	if tl, startErr = startFunc(); startErr != nil {
		// on an actual PMU error, fall back to tracefs events only on the module retry: some 5.4 kernels
		// (5.4.285-5.4.287) accept module:symbol through tracefs but reject it through the PMU
		if pmuFirst && !retry && !errors.Is(startErr, ErrNotSupported) {
			return nil, startErr
		}

		if tl, fallbackErr = fallbackFunc(); fallbackErr != nil {
			return nil, errors.Join(startErr, fallbackErr)
		}
	}
	return tl, nil
}

// moduleRetryTarget returns module:name, and true, if a kprobe attach on name that failed with err should be retried
// on that target. Linux 5.4.y kernels with the 5.4.285 kallsyms backport return EADDRNOTAVAIL for a module symbol
// given by its bare name. The retry is allowed only if err is EADDRNOTAVAIL, name isn't already qualified, the kernel
// is 5.4.y, and the symbol file lists exactly one symbol called name, in a module. The version and the symbol file are
// only read once the previous checks have passed.
func moduleRetryTarget(err error, name string, versionCode func() (uint32, error), openSymFile func() (io.ReadCloser, error)) (string, bool) {
	if !errors.Is(err, unix.EADDRNOTAVAIL) {
		return "", false
	}
	if strings.Contains(name, ":") {
		return "", false
	}
	// the sublevel is ignored: UEK R6 reports 5.4.17, and the version code clamps sublevels above 255
	v, err := versionCode()
	if err != nil || v>>16 != 5 || (v>>8)&0xff != 4 {
		return "", false
	}

	f, err := openSymFile()
	if err != nil {
		return "", false
	}
	defer f.Close()
	module, ok, err := findUniqueModuleSymbol(f, name)
	if err != nil || !ok {
		return "", false
	}
	return module + ":" + name, true
}

// PerfEventFD returns the associated perf event's fd for this Probe
func (p *Probe) PerfEventFD() (uint32, error) {
	v, ok := p.progLink.(*tracefsLink)
	if !ok {
		return 0, fmt.Errorf("Probe %q does not have a perf event link", p.programSpec.Name)
	}

	return v.fd.Value()
}

// attachWithKprobeEvents attaches the kprobe on target using the kprobes_events ABI. The event is named after
// HookFuncName. On the module retry (retry set), kprobeHookPointNotExist is neither read nor set.
func (p *Probe) attachWithKprobeEvents(target string, retry bool) (*tracefsLink, error) {
	if !retry && p.kprobeHookPointNotExist {
		return nil, ErrKProbeHookPointNotExist
	}

	args := traceFsEventArgs{
		Type:         kprobe,
		ReturnProbe:  p.isReturnProbe,
		Symbol:       p.HookFuncName,
		UID:          p.UID,
		MaxActive:    p.KProbeMaxActive,
		AttachingPID: p.attachPID,
	}
	if target != p.HookFuncName {
		args.Target = target
	}

	var kprobeID int
	var eventName string
	kprobeID, eventName, err := kprobeRegisterTraceFS(args)
	if errors.Is(err, ErrProbeIDNotExist) {
		// The probe might have been loaded under a kernel generated event name. Clean up just in case.
		// The kernel replaces the ':' of a module:symbol target to generate the name.
		generatedFuncName := target
		if retry {
			generatedFuncName = safeEventRegexp.ReplaceAllString(target, "_")
		}
		_ = kprobeUnregisterTraceFS(kprobe.eventsFilename(), getKernelGeneratedEventName(p.prefix(), generatedFuncName))
		// fallback without KProbeMaxActive
		args.MaxActive = 0
		kprobeID, eventName, err = kprobeRegisterTraceFS(args)
	}

	if err != nil {
		if !retry && errors.Is(err, os.ErrNotExist) {
			p.kprobeHookPointNotExist = true
		}
		return nil, fmt.Errorf("couldn't enable kprobe %s: %w", p.ProbeIdentificationPair, err)
	}

	// create perf event fd
	pfd, err := kprobeOpenTracingEvent(kprobeID, -1)
	if err != nil {
		return nil, fmt.Errorf("couldn't open perf event fd for %s: %w", p.ProbeIdentificationPair, err)
	}
	return &tracefsLink{perfEventLink: newPerfEventLink(pfd), Type: kprobe, EventName: eventName}, nil
}
