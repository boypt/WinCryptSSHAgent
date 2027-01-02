package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/Microsoft/go-winio"
	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
)

type NamedPipe struct {
	mu       sync.RWMutex
	primary  pipeStatus
	compat   pipeStatus
	Upstream *sshagent.MultiUpstreamAgent
	// DisableCompat skips listening on the compatibility pipe entirely;
	// set from config before Run when the system OpenSSH agent owns it.
	DisableCompat bool

	compatListener net.Listener

	// Runtime state captured by Run so the compatibility listener can be
	// dropped and re-created at runtime (system-agent toggle).
	ctx         context.Context
	handler     func(conn io.ReadWriteCloser)
	handlerWG   *sync.WaitGroup
	listenerWG  *sync.WaitGroup
	shuttingDown bool
}

type pipeStatus struct {
	attempted bool
	listening bool
}

type namedPipeListener struct {
	name     string
	listener net.Listener
}

func (s *NamedPipe) Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	listeners := make([]namedPipeListener, 0, 2)

	primaryListener, primaryErr := winio.ListenPipe(NAMED_PIPE, &winio.PipeConfig{})
	if primaryErr == nil {
		listeners = append(listeners, namedPipeListener{name: NAMED_PIPE, listener: primaryListener})
	}
	s.setEndpointStatus(NAMED_PIPE, primaryListener != nil)

	var compatListener net.Listener
	if !s.DisableCompat {
		compatListener, _ = winio.ListenPipe(COMPAT_NAMED_PIPE, &winio.PipeConfig{})
	}
	if compatListener != nil {
		listeners = append(listeners, namedPipeListener{name: COMPAT_NAMED_PIPE, listener: compatListener})
		s.mu.Lock()
		s.compatListener = compatListener
		s.mu.Unlock()
	}
	s.setEndpointStatus(COMPAT_NAMED_PIPE, compatListener != nil)
	if s.Upstream != nil {
		s.Upstream.SetOwnedPipes(s.OwnedPipes())
	}

	if primaryErr != nil && len(listeners) == 0 {
		return fmt.Errorf("%s: %w", NAMED_PIPE, primaryErr)
	}

	handlerWG := new(sync.WaitGroup)
	listenerWG := new(sync.WaitGroup)
	s.mu.Lock()
	s.ctx = ctx
	s.handler = handler
	s.handlerWG = handlerWG
	s.listenerWG = listenerWG
	s.mu.Unlock()
	for _, pipe := range listeners {
		listenerWG.Add(1)
		go func(pipe namedPipeListener) {
			defer listenerWG.Done()
			s.serve(ctx, pipe, handler, handlerWG)
		}(pipe)
	}

	if primaryErr != nil {
		utils.MessageBox(
			"Named Pipe Warning:",
			fmt.Sprintf("Could not listen on the primary endpoint %s:\n%s\n\nOther agent transports will continue running.", NAMED_PIPE, primaryErr),
			utils.MB_ICONWARNING,
		)
	}

	<-ctx.Done()
	s.mu.Lock()
	s.shuttingDown = true
	dynamicCompat := s.compatListener
	s.mu.Unlock()
	for _, pipe := range listeners {
		_ = pipe.listener.Close()
	}
	if dynamicCompat != nil {
		// Compatibility listener (re)created at runtime is not in the
		// original slice; close it so its serve goroutine exits.
		alreadyClosed := false
		for _, pipe := range listeners {
			if pipe.listener == dynamicCompat {
				alreadyClosed = true
				break
			}
		}
		if !alreadyClosed {
			_ = dynamicCompat.Close()
		}
	}
	listenerWG.Wait()
	handlerWG.Wait()
	return nil
}

func (s *NamedPipe) serve(
	ctx context.Context,
	pipe namedPipeListener,
	handler func(conn io.ReadWriteCloser),
	handlerWG *sync.WaitGroup,
) {
	defer pipe.listener.Close()
	defer s.setEndpointRunning(pipe.name, false)

	for {
		conn, err := pipe.listener.Accept()
		if err != nil {
			s.setEndpointStatus(pipe.name, false)
			if pipe.name == NAMED_PIPE && ctx.Err() == nil {
				message := fmt.Sprintf("The primary endpoint %s stopped unexpectedly:\n%s", NAMED_PIPE, err)
				if s.activeEndpoint() == COMPAT_NAMED_PIPE {
					message += "\n\nThe compatibility endpoint remains available."
				} else {
					message += "\n\nThe named pipe agent is unavailable."
				}
				utils.MessageBox("Named Pipe Warning:", message, utils.MB_ICONWARNING)
			}
			return
		}

		handlerWG.Add(1)
		go func(conn io.ReadWriteCloser) {
			defer handlerWG.Done()
			handler(conn)
		}(conn)
	}
}

func (s *NamedPipe) setEndpointRunning(endpoint string, running bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch endpoint {
	case NAMED_PIPE:
		s.primary.attempted = true
		s.primary.listening = running
	case COMPAT_NAMED_PIPE:
		s.compat.attempted = true
		s.compat.listening = running
	}
}

func (s *NamedPipe) setEndpointStatus(endpoint string, listening bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var status *pipeStatus
	switch endpoint {
	case NAMED_PIPE:
		status = &s.primary
	case COMPAT_NAMED_PIPE:
		status = &s.compat
	default:
		return
	}
	status.attempted = true
	status.listening = listening
}

func (s *NamedPipe) activeEndpoint() string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.primary.listening {
		return NAMED_PIPE
	}
	if s.compat.listening {
		return COMPAT_NAMED_PIPE
	}
	return ""
}

// OwnedPipes lists the pipes this process currently listens on.
func (s *NamedPipe) OwnedPipes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	if s.primary.listening {
		out = append(out, NAMED_PIPE)
	}
	if s.compatListener != nil {
		out = append(out, COMPAT_NAMED_PIPE)
	}
	return out
}

// StopCompatListener closes the compatibility listener (if any) so the
// system OpenSSH agent can bind the pipe natively. The serve goroutine
// exits on Accept error and updates the endpoint status.
func (s *NamedPipe) StopCompatListener() bool {
	s.mu.Lock()
	listener := s.compatListener
	s.compatListener = nil
	s.mu.Unlock()
	if listener == nil {
		return false
	}
	_ = listener.Close()
	return true
}

// ListenCompat (re)creates the compatibility listener at runtime, restoring
// the pre-toggle state once the system agent no longer owns the pipe. It
// reports false when already listening, shutting down, or the pipe is taken.
func (s *NamedPipe) ListenCompat() bool {
	s.mu.Lock()
	if s.compatListener != nil {
		s.mu.Unlock()
		return true
	}
	if s.shuttingDown || s.ctx == nil || s.ctx.Err() != nil || s.handler == nil {
		s.mu.Unlock()
		return false
	}
	listener, err := winio.ListenPipe(COMPAT_NAMED_PIPE, &winio.PipeConfig{})
	if err != nil {
		s.mu.Unlock()
		return false
	}
	s.compatListener = listener
	s.listenerWG.Add(1)
	ctx, handler, handlerWG := s.ctx, s.handler, s.handlerWG
	s.mu.Unlock()

	s.setEndpointStatus(COMPAT_NAMED_PIPE, true)
	if s.Upstream != nil {
		s.Upstream.SetOwnedPipes(s.OwnedPipes())
	}
	go func() {
		defer s.listenerWG.Done()
		s.serve(ctx, namedPipeListener{name: COMPAT_NAMED_PIPE, listener: listener}, handler, handlerWG)
	}()
	return true
}

func (s *NamedPipe) EndpointStatus(endpoint string) string {
	s.mu.RLock()
	var status pipeStatus
	switch endpoint {
	case NAMED_PIPE:
		status = s.primary
	case COMPAT_NAMED_PIPE:
		status = s.compat
	}
	s.mu.RUnlock()

	if status.listening {
		return "Listening"
	}
	if endpoint == COMPAT_NAMED_PIPE && s.Upstream != nil && s.Upstream.SystemEnabled() {
		if s.Upstream.SystemAvailable() {
			return "System · Available"
		}
		return "System · Unavailable"
	}
	if !status.attempted {
		return "Starting"
	}
	return "Unavailable"
}

func (*NamedPipe) AppId() AppId {
	return APP_WINSSH
}

func (s *NamedPipe) Menu(register func(id AppId, name string, handler func())) {
	register(s.AppId(), "Configure SSH Clients", s.onSetup)
}

func (s *NamedPipe) onSetup() {
	if pipe := s.activeEndpoint(); pipe != "" {
		message := fmt.Sprintf(
			"Set both variables for the current Windows user to:\n\nSSH_AUTH_SOCK=%s\nVANDYKE_SSH_AUTH_SOCK=%s\n\nClick OK to apply both settings.",
			pipe,
			pipe,
		)
		if pipe == COMPAT_NAMED_PIPE {
			message = "The primary endpoint is unavailable; using the compatibility endpoint.\n\n" + message
		}
		if utils.MessageBoxForeground("Pipe Setup", message, utils.MB_OKCANCEL|utils.MB_ICONQUESTION) == utils.IDOK {
			if err := utils.SetUserEnvironmentVariables(map[string]string{
				"SSH_AUTH_SOCK":         pipe,
				"VANDYKE_SSH_AUTH_SOCK": pipe,
			}); err != nil {
				utils.MessageBoxForeground("Environment Error:", err.Error(), utils.MB_ICONERROR)
				return
			}
			utils.MessageBoxForeground(
				"Environment Updated:",
				"SSH_AUTH_SOCK and VANDYKE_SSH_AUTH_SOCK were saved for the current Windows user. Restart already-open terminals and SSH clients to pick up the new values.",
				utils.MB_ICONINFORMATION,
			)
		}
	} else {
		utils.MessageBoxForeground("Pipe Setup Error:", "The named-pipe agent is unavailable.", utils.MB_ICONWARNING)
	}
}
