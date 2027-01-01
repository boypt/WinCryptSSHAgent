package app

import "testing"

func TestListenerStatusEndpoint(t *testing.T) {
	var s ListenerStatus
	if got := s.Endpoint(); got != "" {
		t.Fatalf("initial Endpoint() = %q, want empty", got)
	}

	s.SetEndpoint(`\\.\pipe\wincrypt-ssh-agent`)
	s.SetListening()
	if got := s.Endpoint(); got != `\\.\pipe\wincrypt-ssh-agent` {
		t.Fatalf("Endpoint() = %q, want pipe path", got)
	}

	s.SetUnavailable()
	if got := s.Endpoint(); got != "" {
		t.Fatalf("Endpoint() after SetUnavailable = %q, want empty", got)
	}

	s.SetEndpoint("127.0.0.1:12345")
	s.SetListening()
	s.SetInactive()
	if got := s.Endpoint(); got != "" {
		t.Fatalf("Endpoint() after SetInactive = %q, want empty", got)
	}
}
