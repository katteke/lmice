//go:build !windows

package main

// Windows Sandbox is Windows': elsewhere there is nothing to read.
func readSandboxKernel() SandboxKernel { return SandboxKernel{} }

func readSandboxPolicies() map[string]uint32 { return map[string]uint32{} }
