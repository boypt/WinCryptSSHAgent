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
	state atomic.Uint32
}

func (s *ListenerStatus) SetListening() {
	s.state.Store(listenerActive)
}

func (s *ListenerStatus) SetUnavailable() {
	s.state.Store(listenerUnavailable)
}

func (s *ListenerStatus) SetInactive() {
	s.state.Store(listenerInactive)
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
