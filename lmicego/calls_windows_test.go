//go:build windows

package main

import (
	"testing"
	"time"
)

func TestCallAppNameIsWhatAPersonKnows(t *testing.T) {
	for key, want := range map[string]string{
		"MicrosoftTeams_8wekyb3d8bbwe":       "MicrosoftTeams",
		`C:#Program Files#Zoom#bin#Zoom.exe`: "Zoom.exe",
		"plain":                              "plain",
	} {
		if got := callAppName(key); got != want {
			t.Errorf("callAppName(%s) = %s, want %s", key, got, want)
		}
	}
}

func TestFiletimeIsWindowsTime(t *testing.T) {
	// 2026-11-27 12:00:00 UTC in 100 ns steps since 1601.
	want := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ft := uint64(want.Unix()+11644473600) * 10000000
	if got := filetimeToTime(ft); !got.Equal(want) {
		t.Errorf("filetime %d is %v, want %v", ft, got.UTC(), want)
	}
}

func TestMicCamInUseReadsWithoutFailing(t *testing.T) {
	// The PC's own record, read only: whatever it says, the read ends and
	// names nothing it could not name.
	_ = micCamInUse(time.Now())
}
