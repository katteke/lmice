//go:build !windows

package vault

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strings"
)

// readCredential: Windows Credential Manager is Windows' alone.
func readCredential(string) (string, string, error) {
	return "", "", errors.New("--from-credential reads Windows Credential Manager, on Windows only")
}

// ReadHidden reads one line from this terminal without showing it.
func ReadHidden(f *os.File) (string, error) {
	quiet := exec.Command("stty", "-echo")
	quiet.Stdin = f
	_ = quiet.Run()
	defer func() {
		back := exec.Command("stty", "echo")
		back.Stdin = f
		_ = back.Run()
	}()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
