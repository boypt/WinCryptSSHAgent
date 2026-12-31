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
	Upstream *sshagent.UpstreamAgent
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

	compatListener, compatErr := winio.ListenPipe(COMPAT_NAMED_PIPE, &winio.PipeConfig{})
	if compatErr == nil {
		listeners = append(listeners, namedPipeListener{name: COMPAT_NAMED_PIPE, listener: compatListener})
	}
	s.setEndpointStatus(COMPAT_NAMED_PIPE, compatListener != nil)
	if s.Upstream != nil {
		ownedPipes := make([]string, 0, len(listeners))
		for _, listener := range listeners {
			ownedPipes = append(ownedPipes, listener.name)
		}
		s.Upstream.ConfigureRuntime(compatErr != nil, ownedPipes)
	}

	if primaryErr != nil && len(listeners) == 0 {
		return fmt.Errorf("%s: %w", NAMED_PIPE, primaryErr)
	}

	handlerWG := new(sync.WaitGroup)
	listenerWG := new(sync.WaitGroup)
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
	for _, pipe := range listeners {
		_ = pipe.listener.Close()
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

	if !status.listening && endpoint == COMPAT_NAMED_PIPE && s.Upstream != nil && s.Upstream.Available() {
		return "Listening"
	}
	if !status.attempted {
		return "Starting"
	}
	if status.listening {
		return "Listening"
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
