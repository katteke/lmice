//go:build windows

package gui

import "testing"

func TestLmiceCommandHidesConsoleWindowOnWindows(t *testing.T) {
	cmd := lmiceCommand(t.Context(), `C:\lmice.exe`, []string{"health", "--format", "json"}, false)
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.CreationFlags&createNoWindow == 0 {
		t.Fatalf("lmiceCommand did not set CREATE_NO_WINDOW: %+v", cmd.SysProcAttr)
	}
}
