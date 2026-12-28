//go:build !linux && !darwin

package main

import (
	"errors"
	"time"
)

// Elsewhere (Windows) there is no folder in memory lmice makes without an
// administrator, so open refuses; add, list and verify work as on Linux.
var errPrivateNoRAM = errors.New("lmice private open needs a folder in memory: Linux's XDG_RUNTIME_DIR or a macOS RAM disk; lmice has none on this system yet, and never decrypts onto a disk")

func ramFind() (string, bool)                     { return "", false }
func ramMake(int64) (string, string, error)       { return "", "", errPrivateNoRAM }
func ramRelease(string, string) error             { return errPrivateNoRAM }
func scheduleClose(time.Duration) (string, error) { return "", errPrivateNoRAM }
func cancelClose(string)                          {}
