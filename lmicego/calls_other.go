//go:build !windows

package main

import "time"

// micCamInUse: Windows keeps the record lmice reads; elsewhere none is read.
func micCamInUse(time.Time) string { return "" }
