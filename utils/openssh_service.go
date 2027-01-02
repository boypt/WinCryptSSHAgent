package utils

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// OpenSSHServiceName is the Windows service name of the bundled OpenSSH
// authentication agent (ssh-agent.exe, owner of \\.\pipe\openssh-ssh-agent
// and, through ssh-sk-helper.exe, of FIDO security-key signing).
const OpenSSHServiceName = "ssh-agent"

type OpenSSHServiceState struct {
	Installed bool
	StartType uint32
	Running   bool
}

func openOpenSSHService() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(OpenSSHServiceName)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

// openOpenSSHServiceForQuery opens the SCM and the service with read-only
// rights so the unprivileged tray process can poll state (mgr.Connect and
// mgr.OpenService request ALL_ACCESS, which non-admins are denied).
func openOpenSSHServiceForQuery() (*mgr.Mgr, *mgr.Service, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, err
	}
	m := &mgr.Mgr{Handle: scm}
	namePtr, err := windows.UTF16PtrFromString(OpenSSHServiceName)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	h, err := windows.OpenService(m.Handle, namePtr, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	return m, &mgr.Service{Name: OpenSSHServiceName, Handle: h}, nil
}

// QueryOpenSSHService reports whether the service exists, its start type,
// and whether it is running. A missing service is not an error.
func QueryOpenSSHService() (OpenSSHServiceState, error) {
	m, s, err := openOpenSSHServiceForQuery()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return OpenSSHServiceState{}, nil
		}
		return OpenSSHServiceState{}, err
	}
	defer m.Disconnect()
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return OpenSSHServiceState{}, err
	}
	status, err := s.Query()
	if err != nil {
		return OpenSSHServiceState{}, err
	}
	return OpenSSHServiceState{
		Installed: true,
		StartType: cfg.StartType,
		Running:   status.State == svc.Running,
	}, nil
}

// EnsureOpenSSHServiceDefaultAndStart resets the service to the Windows
// default start type (manual, trigger-started) and starts it. Changing the
// start type needs elevation, so this runs in the elevated child; afterwards
// the service starts on demand without ever needing elevation again.
func EnsureOpenSSHServiceDefaultAndStart() error {
	m, s, err := openOpenSSHService()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("the Windows OpenSSH authentication agent service (ssh-agent) is not installed")
		}
		return err
	}
	defer m.Disconnect()
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return err
	}
	if cfg.StartType != mgr.StartManual {
		cfg.StartType = mgr.StartManual
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("set ssh-agent start type to default (manual): %w", err)
		}
	}
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running {
		if err := s.Start(); err != nil {
			// Lost a race with a concurrent trigger start; re-check below.
			if status, qerr := s.Query(); qerr != nil || status.State != svc.Running {
				return fmt.Errorf("start ssh-agent service: %w", err)
			}
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := s.Query()
		if err == nil && status.State == svc.Running {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ssh-agent service did not reach the running state")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// StopOpenSSHService stops the service if running. Needs elevation (call via
// the elevated helper); the start type is left at the Windows default so a
// later trigger start needs no elevation again.
func StopOpenSSHService() error {
	m, s, err := openOpenSSHService()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer m.Disconnect()
	defer s.Close()

	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.Running && status.State != svc.StartPending {
		return fmt.Errorf("ssh-agent service is in state %v, cannot stop it now", status.State)
	}
	if _, err := s.Control(svc.Stop); err != nil {
		status, qerr := s.Query()
		if qerr != nil || status.State == svc.Running {
			return fmt.Errorf("stop ssh-agent service: %w", err)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := s.Query()
		if err == nil && status.State == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ssh-agent service did not reach the stopped state")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// StopOpenSSHServiceElevated stops the service, re-launching this executable
// elevated (-openssh-service-stop) when needed. A service that is not
// running needs no elevation.
func StopOpenSSHServiceElevated() error {
	state, err := QueryOpenSSHService()
	if err != nil {
		return err
	}
	if !state.Installed || !state.Running {
		return nil
	}
	if IsAdmin() {
		return StopOpenSSHService()
	}
	if err := RunMeElevatedWithArgs("-openssh-service-stop"); err != nil {
		return fmt.Errorf("request elevation: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		state, err := QueryOpenSSHService()
		if err == nil && (!state.Installed || !state.Running) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for the ssh-agent service to stop (elevation declined?)")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// EnsureOpenSSHServiceElevated makes the service default-started and running,
// re-launching this executable elevated (hidden -openssh-service mode) when
// the current process lacks admin rights, then polling until ready.
func EnsureOpenSSHServiceElevated() error {
	if IsAdmin() {
		return EnsureOpenSSHServiceDefaultAndStart()
	}
	if err := RunMeElevatedWithArgs("-openssh-service"); err != nil {
		return fmt.Errorf("request elevation: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		state, err := QueryOpenSSHService()
		if err == nil {
			if !state.Installed {
				return fmt.Errorf("the Windows OpenSSH authentication agent service (ssh-agent) is not installed")
			}
			if state.Running && state.StartType == mgr.StartManual {
				return nil
			}
			if state.Running {
				// Running but start type not yet reported updated; the
				// elevated child updates it before starting, so keep
				// polling briefly for the config to settle.
				if time.Now().After(deadline) {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for the ssh-agent service to start (elevation declined?)")
		}
		time.Sleep(300 * time.Millisecond)
	}
}
