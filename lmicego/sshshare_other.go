//go:build !linux

package main

import "os/exec"

// endWithParent: only Linux can tie a child's end to its parent's; on
// other systems the run's own cleanup ends the connection.
func endWithParent(cmd *exec.Cmd) {}
