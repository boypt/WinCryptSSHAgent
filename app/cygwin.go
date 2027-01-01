package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

type Cygwin struct {
	status   ListenerStatus
	sockfile string
}

func createCygwinSocket(filename string, port int) ([]byte, error) {
	os.Remove(filename)
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		return nil, err
	}
	var uuid [16]byte
	_, err = rand.Read(uuid[:])
	if err != nil {
		return nil, err
	}
	file.WriteString(fmt.Sprintf("!<socket >%d s %s", port, utils.UUIDToString(uuid)))
	file.Close()
	if err := utils.SetFileAttributes(filename, syscall.FILE_ATTRIBUTE_SYSTEM|syscall.FILE_ATTRIBUTE_READONLY); err != nil {
		return nil, err
	}
	return uuid[:], nil
}

func cygwinHandshake(conn net.Conn, uuid []byte) error {
	var cuuid [16]byte
	_, err := conn.Read(cuuid[:])
	if err != nil {
		return err
	}
	if !bytes.Equal(uuid[:], cuuid[:]) {
		return fmt.Errorf("invalid uuid")
	}
	conn.Write(uuid[:])
	pidsUids := make([]byte, 12)
	_, err = conn.Read(pidsUids[:])
	if err != nil {
		return err
	}
	pid := os.Getpid()
	gid := pid // for cygwin's AF_UNIX -> AF_INET, pid = gid
	binary.LittleEndian.PutUint32(pidsUids, uint32(pid))
	binary.LittleEndian.PutUint32(pidsUids[8:], uint32(gid))
	if _, err = conn.Write(pidsUids); err != nil {
		return err
	}
	return nil
}

func (s *Cygwin) Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	s.status.SetUnavailable()
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	sockfile := filepath.Join(home, CYGWIN_SOCK)
	s.sockfile = sockfile
	// listen tcp socket
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return err
	}
	defer func() {
		l.Close()
		os.Remove(sockfile)
	}()
	// cygwin socket uuid
	port := l.Addr().(*net.TCPAddr).Port
	uuid, err := createCygwinSocket(sockfile, port)
	if err != nil {
		return err
	}
	s.status.SetEndpoint(sockfile)
	s.status.SetListening()
	defer s.status.SetUnavailable()

	wg := new(sync.WaitGroup)
	// context cancelled
	go func() {
		<-ctx.Done()
		l.Close()
		wg.Wait()
	}()

	// loop
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		err = cygwinHandshake(conn, uuid)
		if err != nil {
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			handler(conn)
			wg.Done()
		}()
	}
}

func (*Cygwin) AppId() AppId {
	return APP_CYGWIN
}

func (s *Cygwin) Status() string {
	return s.status.String()
}

func (s *Cygwin) Endpoint() string {
	return s.status.Endpoint()
}

func (s *Cygwin) Menu(register func(id AppId, name string, handler func())) {
	register(s.AppId(), "Show "+s.AppId().String()+" Settings", s.onClick)
}

func (s *Cygwin) onClick() {
	if s.status.IsListening() {
		help := fmt.Sprintf(`export SSH_AUTH_SOCK="%s"`, s.sockfile)
		if utils.MessageBox(s.AppId().FullName()+" (OK to copy):", help, utils.MB_OKCANCEL) == utils.IDOK {
			utils.SetClipBoard(help)
		}
	} else {
		utils.MessageBox("Error:", s.AppId().String()+" agent doesn't work!", utils.MB_ICONWARNING)
	}
}
