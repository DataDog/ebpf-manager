package manager

import (
	"errors"
	"fmt"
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

// openKprobeLink opens the perf event of the kprobe on HookFuncName, and retries once on the target of
// moduleRetryTarget. Errors wrap the error of the first attempt only.
func (p *Probe) openKprobeLink() (*tracefsLink, error) {
	tl, err := p.attachKprobeTarget(p.HookFuncName)
	if err == nil {
		return tl, nil
	}

	target, targetErr := p.moduleRetryTarget(err)
	if targetErr != nil {
		return nil, fmt.Errorf("%w (%v)", err, targetErr)
	}
	if target == "" {
		return nil, err
	}
	tl, retryErr := p.attachKprobeTarget(target)
	if retryErr != nil {
		return nil, fmt.Errorf("%w (retry as %s: %v)", err, target, retryErr)
	}
	return tl, nil
}

// moduleRetryTarget returns module:HookFuncName, never HookFuncName itself, if the kprobe on HookFuncName, that failed
// with attachErr, should be retried there: on 5.4.y kernels, if the symbol file lists exactly one HookFuncName, in a
// module. Otherwise it returns "".
func (p *Probe) moduleRetryTarget(attachErr error) (string, error) {
	if !shouldRetryAsModuleSymbol(attachErr, p.HookFuncName) {
		return "", nil
	}
	versionCode, err := features.LinuxVersionCode()
	if err != nil {
		return "", fmt.Errorf("kernel version: %w", err)
	}
	if !isLinux54(versionCode) {
		return "", nil
	}
	module, err := findModuleOfSymbol(p.HookFuncName, p.symFile)
	if err != nil {
		return "", fmt.Errorf("find module of %s: %w", p.HookFuncName, err)
	}
	if module == "" {
		return "", nil
	}
	return module + ":" + p.HookFuncName, nil
}

// attachKprobeTarget opens the perf event of the kprobe on target, through the PMU or kprobe_events. target is either
// HookFuncName or its module retry target.
func (p *Probe) attachKprobeTarget(target string) (*tracefsLink, error) {
	var eventsFunc attachFunc = func() (*tracefsLink, error) {
		return p.attachWithKprobeEvents(target)
	}
	var pmuFunc attachFunc = func() (*tracefsLink, error) {
		pfd, err := perfEventOpenPMU(target, 0, -1, kprobe, p.isReturnProbe, 0)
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
		// on an actual PMU error, fall back to tracefs events only on the module retry target: some 5.4 kernels
		// (5.4.285-5.4.287) accept module:symbol through tracefs but reject it through the PMU
		if pmuFirst && target == p.HookFuncName && !errors.Is(startErr, ErrNotSupported) {
			return nil, startErr
		}

		if tl, fallbackErr = fallbackFunc(); fallbackErr != nil {
			return nil, errors.Join(startErr, fallbackErr)
		}
	}
	return tl, nil
}

// shouldRetryAsModuleSymbol reports whether a kprobe attach on name that failed with err should be retried on
// module:name. Linux 5.4.y kernels with the 5.4.285 kallsyms backport return EADDRNOTAVAIL for a module symbol given
// by its bare name.
func shouldRetryAsModuleSymbol(err error, name string) bool {
	return errors.Is(err, unix.EADDRNOTAVAIL) && !strings.Contains(name, ":")
}

// isLinux54 reports whether versionCode is a 5.4.y kernel. The sublevel is ignored: UEK R6 reports 5.4.17, and the
// version code clamps sublevels above 255.
func isLinux54(versionCode uint32) bool {
	return versionCode>>16 == 5 && (versionCode>>8)&0xff == 4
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
// HookFuncName. kprobeHookPointNotExist is about HookFuncName, so a module retry target doesn't use it.
func (p *Probe) attachWithKprobeEvents(target string) (*tracefsLink, error) {
	moduleRetry := target != p.HookFuncName
	if !moduleRetry && p.kprobeHookPointNotExist {
		return nil, ErrKProbeHookPointNotExist
	}

	args := traceFsEventArgs{
		Type:         kprobe,
		ReturnProbe:  p.isReturnProbe,
		Symbol:       p.HookFuncName,
		Target:       target,
		UID:          p.UID,
		MaxActive:    p.KProbeMaxActive,
		AttachingPID: p.attachPID,
	}

	var kprobeID int
	var eventName string
	kprobeID, eventName, err := registerTraceFSEvent(args)
	if errors.Is(err, ErrProbeIDNotExist) {
		// The probe might have been loaded under a kernel generated event name. Clean up just in case.
		// The kernel replaces the characters of a module:symbol target that aren't allowed in event names.
		generatedFuncName := target
		if moduleRetry {
			generatedFuncName = safeEventRegexp.ReplaceAllString(target, "_")
		}
		_ = unregisterTraceFSEvent(kprobe.eventsFilename(), getKernelGeneratedEventName(p.prefix(), generatedFuncName))
		// fallback without KProbeMaxActive
		args.MaxActive = 0
		kprobeID, eventName, err = registerTraceFSEvent(args)
	}

	if err != nil {
		if !moduleRetry && errors.Is(err, os.ErrNotExist) {
			p.kprobeHookPointNotExist = true
		}
		return nil, fmt.Errorf("couldn't enable kprobe %s: %w", p.ProbeIdentificationPair, err)
	}

	// create perf event fd
	pfd, err := perfEventOpenTracingEvent(kprobeID, -1)
	if err != nil {
		return nil, fmt.Errorf("couldn't open perf event fd for %s: %w", p.ProbeIdentificationPair, err)
	}
	return &tracefsLink{perfEventLink: newPerfEventLink(pfd), Type: kprobe, EventName: eventName}, nil
}
