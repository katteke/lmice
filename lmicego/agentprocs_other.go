//go:build !windows

package main

// readAgentProcessTable is Windows' alone for now (agentprocs.go).
func readAgentProcessTable() (procTable, error) { return nil, errNoProcessList }
