package manager

import (
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf/features"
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

// kprobeTarget returns the symbol the kprobe attaches to: module:HookFuncName if kprobeModule is set, else HookFuncName
func (p *Probe) kprobeTarget() string {
	if p.kprobeModule == "" {
		return p.HookFuncName
	}
	return p.kprobeModule + ":" + p.HookFuncName
}

// openKprobeLink opens the perf event of the kprobe, through the PMU or kprobe_events
func (p *Probe) openKprobeLink() (*tracefsLink, error) {
	var eventsFunc attachFunc = p.attachWithKprobeEvents
	var pmuFunc attachFunc = func() (*tracefsLink, error) {
		pfd, err := perfEventOpenPMU(p.kprobeTarget(), 0, -1, kprobe, p.isReturnProbe, 0)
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
		// do not fallback on tracefs events if PMU attach method is supported and we got an actual error from it,
		// except for a module:symbol target: 5.4.285-5.4.287 accept it through tracefs but reject it through the PMU
		if pmuFirst && p.kprobeModule == "" && !errors.Is(startErr, ErrNotSupported) {
			return nil, startErr
		}

		if tl, fallbackErr = fallbackFunc(); fallbackErr != nil {
			return nil, errors.Join(startErr, fallbackErr)
		}
	}
	return tl, nil
}

// findKprobeModule returns the module of name if, on a 5.4.y kernel, available_filter_functions lists exactly one name,
// in a module. 5.4.285 and later count the symbols of modules twice, and reject a kprobe on such a name with
// EADDRNOTAVAIL unless it is given as module:name. During Init and UpdateActivatedProbes, the probes share one read of
// available_filter_functions.
func (m *Manager) findKprobeModule(name string) string {
	versionCode, err := features.LinuxVersionCode()
	if err != nil || !isLinux54(versionCode) {
		return ""
	}
	readModules := m.filterFunctionModules
	if readModules == nil {
		readModules = readFilterFunctionModules
	}
	return readModules()[name]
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

// attachWithKprobeEvents attaches the kprobe using the kprobes_events ABI. The event is named after HookFuncName.
func (p *Probe) attachWithKprobeEvents() (*tracefsLink, error) {
	if p.kprobeHookPointNotExist {
		return nil, ErrKProbeHookPointNotExist
	}

	args := traceFsEventArgs{
		Type:         kprobe,
		ReturnProbe:  p.isReturnProbe,
		Symbol:       p.HookFuncName,
		Target:       p.kprobeTarget(),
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
		generatedFuncName := p.HookFuncName
		if p.kprobeModule != "" {
			generatedFuncName = safeEventRegexp.ReplaceAllString(p.kprobeTarget(), "_")
		}
		_ = unregisterTraceFSEvent(kprobe.eventsFilename(), getKernelGeneratedEventName(p.prefix(), generatedFuncName))
		// fallback without KProbeMaxActive
		args.MaxActive = 0
		kprobeID, eventName, err = registerTraceFSEvent(args)
	}

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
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
