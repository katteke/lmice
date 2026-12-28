//go:build !windows

package sshkeys

import (
	"io"
	"net"
	"os"
)

// dialAgent connects to the socket of the agent named in SSH_AUTH_SOCK.
func dialAgent() (io.ReadWriteCloser, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, ErrNoAgent
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		return nil, ErrNoAgent
	}
	return c, nil
}
