//go:build !windows

package lmiceroot

import (
	"errors"
	"os"
	"strings"
)

// The kernel's binfmt_misc, where WSL registers its handler for Windows
// programs, and the kernel release that says it is WSL's.
var (
	binfmtDir    = "/proc/sys/fs/binfmt_misc"
	osRelease    = "/proc/sys/kernel/osrelease"
	wslInit      = "/init"
	wslInterop   = ":WSLInterop:M::MZ::/init:PF"
	interopNames = []string{"WSLInterop", "WSLInterop-late"}
)

// runWSLInterop registers WSL's handler for Windows programs (what WSL
// itself registers at start) when another distribution's systemd dropped
// it; only on WSL, and only that one fixed line.
func runWSLInterop(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("wsl-interop takes no arguments")
	}
	release, _ := os.ReadFile(osRelease)
	if !strings.Contains(strings.ToLower(string(release)), "microsoft") || !exists(wslInit) {
		return errors.New("this is not WSL: wsl-interop is only for WSL")
	}
	for _, name := range interopNames {
		if exists(binfmtDir + "/" + name) {
			c.say("interop", "present")
			return nil
		}
	}
	if err := os.WriteFile(binfmtDir+"/register", []byte(wslInterop), 0); err != nil {
		return err
	}
	c.say("interop", "registered")
	return nil
}
