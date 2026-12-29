//go:build !unix

package main

import "os"

func deskLockFile(_ *os.File) error { return nil }
