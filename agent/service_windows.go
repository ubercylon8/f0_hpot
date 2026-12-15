//go:build windows

package main

import (
	"context"
	"log"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/f0rt1ka/f0-deception-agent/internal/config"
)

// serviceName is shared by the installer, the dispatcher and the event log.
const serviceName = "f0-deception-agent"

// isWindowsService reports whether the process was started by the Service
// Control Manager rather than from a console.
func isWindowsService() bool {
	is, err := svc.IsWindowsService()
	if err != nil {
		return false
	}
	return is
}

type agentService struct {
	state config.State
}

// Execute is the SCM callback. It starts the agent loop in a goroutine and
// translates Stop/Shutdown into context cancellation, so sensors get the same
// orderly shutdown they get from SIGTERM on unix.
func (s *agentService) Execute(
	_ []string,
	req <-chan svc.ChangeRequest,
	status chan<- svc.Status,
) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown

	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runAgent(ctx, s.state)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}
	// Once the SCM has the running state: nothing delays the dispatcher.
	ensureRecoveryActions()
	ensureEnrolledMarker(s.state.Enrolled())

	for {
		select {
		case <-done:
			// The loop exited on its own (unrecoverable state).
			status <- svc.Status{State: svc.StopPending}
			return false, 1
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			default:
				log.Printf("unexpected service control request: %d", c.Cmd)
			}
		}
	}
}

func runAsService(state config.State) error {
	return svc.Run(serviceName, &agentService{state: state})
}

// ensureRecoveryActions gives a package-managed agent's service the
// recovery actions the one-line installer's has (service_recovery.go):
// the MSI cannot write them. It runs at every start, so it also replaces
// actions an administrator or a policy set on the service. It logs what it
// changed, or why it could not, and never stops the agent.
func ensureRecoveryActions() {
	if !shouldSyncRecoveryActions(packageManaged, isWindowsService()) {
		return
	}
	m, err := mgr.Connect()
	if err != nil {
		log.Printf("warning: recovery actions: connect to the service manager: %v", err)
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		log.Printf("warning: recovery actions: open the service: %v", err)
		return
	}
	defer s.Close()
	changed, err := syncRecoveryActions(scmRecovery{s})
	switch {
	case err != nil:
		log.Printf("warning: %v; the service is not restarted after a crash", err)
	case changed:
		log.Printf("set the service's recovery actions: restart after %v", serviceRestartDelays)
	}
}

// toMgrRecoveryActions are actions as the SCM takes them.
func toMgrRecoveryActions(actions []recoveryAction) []mgr.RecoveryAction {
	out := make([]mgr.RecoveryAction, 0, len(actions))
	for _, a := range actions {
		t := mgr.NoAction
		if a.restart {
			t = mgr.ServiceRestart
		}
		out = append(out, mgr.RecoveryAction{Type: t, Delay: a.delay})
	}
	return out
}

// scmRecovery is a service's recovery settings in the SCM.
type scmRecovery struct{ s *mgr.Service }

func (r scmRecovery) recoveryActions() ([]recoveryAction, uint32, error) {
	actions, err := r.s.RecoveryActions()
	if err != nil {
		return nil, 0, err
	}
	reset, err := r.s.ResetPeriod()
	if err != nil {
		return nil, 0, err
	}
	out := make([]recoveryAction, 0, len(actions))
	for _, a := range actions {
		out = append(out, recoveryAction{restart: a.Type == mgr.ServiceRestart, delay: a.Delay})
	}
	return out, reset, nil
}

func (r scmRecovery) setRecoveryActions(actions []recoveryAction, resetSeconds uint32) error {
	return r.s.SetRecoveryActions(toMgrRecoveryActions(actions), resetSeconds)
}
