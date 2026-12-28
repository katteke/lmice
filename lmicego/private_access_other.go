//go:build !linux

package main

import (
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
)

func privateAccessCommand(cli.Options, io.Writer, string, []string) error {
	return errors.New("private sharing requires Linux")
}
