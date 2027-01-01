package app

import "sync/atomic"

const (
	listenerStarting uint32 = iota
	listenerActive
	listenerUnavailable
	listenerInactive
)

// ListenerStatus stores the lifecycle state of an agent transport.
type ListenerStatus struct {
	state    atomic.Uint32
	endpoint atomic.Pointer[string]
}

func (s *ListenerStatus) SetListening() {
	s.state.Store(listenerActive)
}

func (s *ListenerStatus) SetUnavailable() {
	s.endpoint.Store(nil)
	s.state.Store(listenerUnavailable)
}

func (s *ListenerStatus) SetInactive() {
	s.endpoint.Store(nil)
	s.state.Store(listenerInactive)
}

// SetEndpoint records the actual client-facing endpoint (pipe path, socket
// file, TCP address, ...) shown in Agent Status. Call it before SetListening.
func (s *ListenerStatus) SetEndpoint(endpoint string) {
	s.endpoint.Store(&endpoint)
}

// Endpoint returns the recorded endpoint, or "" when not listening.
func (s *ListenerStatus) Endpoint() string {
	if p := s.endpoint.Load(); p != nil {
		return *p
	}
	return ""
}

func (s *ListenerStatus) IsListening() bool {
	return s.state.Load() == listenerActive
}

func (s *ListenerStatus) String() string {
	switch s.state.Load() {
	case listenerActive:
		return "Listening"
	case listenerUnavailable:
		return "Unavailable"
	case listenerInactive:
		return "Inactive"
	default:
		return "Starting"
	}
}
