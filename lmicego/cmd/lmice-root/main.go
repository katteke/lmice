//go:build !windows

// lmice-root: the one program LinuxMice's own code runs as root for its
// routine steps (ADR 0108). Everything is in package lmiceroot; this main
// links nothing else, so the binary sudo runs holds only its verbs.
package main

import (
	"os"

	"linuxmice/lmicego/lmiceroot"
)

// Version is set at build time.
var Version = "dev"

func main() {
	lmiceroot.Version = Version
	os.Exit(lmiceroot.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
