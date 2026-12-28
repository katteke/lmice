//go:build !unix

package main

// systemLog: a site is Linux; elsewhere the gate does not run.
func systemLog(warning bool, line string) {}
