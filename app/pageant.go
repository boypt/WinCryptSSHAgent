package app

import (
	"context"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"io"
	"sync"
)

type Pageant struct {
	status ListenerStatus
}

func (s *Pageant) Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	s.status.SetUnavailable()
	debug := utils.DebugLogEnabled
	win, err := utils.NewPageant(debug)
	if err != nil {
		return err
	}
	defer win.Close()
	s.status.SetEndpoint(`"Pageant" window + shared memory`)
	s.status.SetListening()
	defer s.status.SetUnavailable()

	wg := new(sync.WaitGroup)
	for {
		conn, err := win.AcceptCtx(ctx)
		if err != nil {
			if err != io.ErrClosedPipe {
				return err
			}
			return nil
		}
		wg.Add(1)
		go func() {
			handler(conn)
			wg.Done()
		}()
	}
}

func (*Pageant) AppId() AppId {
	return APP_PAGEANT
}

func (s *Pageant) Status() string {
	return s.status.String()
}

func (s *Pageant) Endpoint() string {
	return s.status.Endpoint()
}

func (s *Pageant) Menu(register func(id AppId, name string, handler func())) {
}
