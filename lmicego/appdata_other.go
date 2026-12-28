//go:build !windows

package main

// currentPackage: packaged apps are Windows'.
func currentPackage() string { return "" }
