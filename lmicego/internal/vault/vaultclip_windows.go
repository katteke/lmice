//go:build windows

package vault

// lmice vault copy's clipboard on Windows: user32's clipboard, with the
// formats Windows reads to keep a value out of clipboard history (Win+V)
// and out of the cloud clipboard that syncs it to other devices
// (CanIncludeInClipboardHistory = 0, CanUploadToCloudClipboard = 0), and
// the one clipboard monitors are asked to leave alone
// (ExcludeClipboardContentFromMonitorProcessing), as Microsoft's
// "Clipboard Formats" page describes them (its section on cloud clipboard
// and clipboard history formats).
//
// Whether the clipboard still holds the value is read from its sequence
// number (GetClipboardSequenceNumber), which every change to the clipboard
// moves: the value is never read back.

import (
	"errors"
	"fmt"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	clipUser32   = syscall.NewLazyDLL("user32.dll")
	clipKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procOpenClipboard              = clipUser32.NewProc("OpenClipboard")
	procCloseClipboard             = clipUser32.NewProc("CloseClipboard")
	procEmptyClipboard             = clipUser32.NewProc("EmptyClipboard")
	procSetClipboardData           = clipUser32.NewProc("SetClipboardData")
	procRegisterClipboardFormatW   = clipUser32.NewProc("RegisterClipboardFormatW")
	procGetClipboardSequenceNumber = clipUser32.NewProc("GetClipboardSequenceNumber")
	procGlobalAlloc                = clipKernel32.NewProc("GlobalAlloc")
	procGlobalLock                 = clipKernel32.NewProc("GlobalLock")
	procGlobalUnlock               = clipKernel32.NewProc("GlobalUnlock")
	procGlobalFree                 = clipKernel32.NewProc("GlobalFree")
	procRtlMoveMemory              = clipKernel32.NewProc("RtlMoveMemory")
)

const (
	clipUnicodeText = 13     // CF_UNICODETEXT
	clipMoveable    = 0x0042 // GMEM_MOVEABLE | GMEM_ZEROINIT
)

// clipboardReady: Windows always has a clipboard (a variable, as
// clipboardCopy: a test says).
var clipboardReady = func() error { return nil }

// clipboardCopy puts text on the clipboard, kept out of clipboard history
// and the cloud clipboard; clear empties it later if nothing was copied
// since.
var clipboardCopy = func(text []byte) (clear func() (bool, error), err error) {
	var wide []uint16
	for rest := text; len(rest) > 0; {
		r, n := utf8.DecodeRune(rest)
		wide = utf16.AppendRune(wide, r)
		rest = rest[n:]
	}
	wide = append(wide, 0)
	defer func() {
		for i := range wide {
			wide[i] = 0
		}
	}()
	if err := clipOpen(); err != nil {
		return nil, err
	}
	err = clipPut(wide)
	procCloseClipboard.Call()
	if err != nil {
		return nil, err
	}
	seq, _, _ := procGetClipboardSequenceNumber.Call()
	return func() (bool, error) {
		if now, _, _ := procGetClipboardSequenceNumber.Call(); now != seq {
			return false, nil
		}
		if err := clipOpen(); err != nil {
			return false, err
		}
		defer procCloseClipboard.Call()
		// Copied since it was opened: left as it is.
		if now, _, _ := procGetClipboardSequenceNumber.Call(); now != seq {
			return false, nil
		}
		if ok, _, e := procEmptyClipboard.Call(); ok == 0 {
			return false, fmt.Errorf("the clipboard could not be emptied: %v", e)
		}
		return true, nil
	}, nil
}

// clipOpen opens the clipboard, trying again for a moment while another
// program holds it.
func clipOpen() error {
	var last error
	for try := 0; try < 20; try++ {
		ok, _, e := procOpenClipboard.Call(0)
		if ok != 0 {
			return nil
		}
		last = e
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("the clipboard is held by another program (%v); nothing was copied", last)
}

// clipPut empties the open clipboard and puts the text on it, with the
// formats that keep it out of history and the cloud clipboard first.
func clipPut(wide []uint16) error {
	if ok, _, e := procEmptyClipboard.Call(); ok == 0 {
		return fmt.Errorf("the clipboard could not be emptied: %v; nothing was copied", e)
	}
	zero := []byte{0, 0, 0, 0}
	for _, name := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
		format, err := clipFormat(name)
		if err != nil {
			return err
		}
		if err := clipSet(format, unsafe.Pointer(&zero[0]), uintptr(len(zero))); err != nil {
			return fmt.Errorf("%s could not be set (%v), so the value would enter clipboard history: nothing was copied", name, err)
		}
	}
	if err := clipSet(clipUnicodeText, unsafe.Pointer(&wide[0]), uintptr(len(wide)*2)); err != nil {
		procEmptyClipboard.Call()
		return fmt.Errorf("the value could not be put on the clipboard: %v", err)
	}
	return nil
}

// clipFormat is a registered clipboard format's number.
func clipFormat(name string) (uintptr, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	format, _, e := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(p)))
	if format == 0 {
		return 0, fmt.Errorf("the clipboard format %s could not be registered: %v", name, e)
	}
	return format, nil
}

// clipSet copies size bytes at data into global memory and gives it to the
// clipboard as format (the clipboard owns it after; freed here on a
// failure).
func clipSet(format uintptr, data unsafe.Pointer, size uintptr) error {
	h, _, e := procGlobalAlloc.Call(clipMoveable, size)
	if h == 0 {
		return fmt.Errorf("GlobalAlloc: %v", e)
	}
	p, _, e := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return fmt.Errorf("GlobalLock: %v", e)
	}
	procRtlMoveMemory.Call(p, uintptr(data), size)
	procGlobalUnlock.Call(h)
	if r, _, e := procSetClipboardData.Call(format, h); r == 0 {
		procGlobalFree.Call(h)
		if e == nil || errors.Is(e, syscall.Errno(0)) {
			e = errors.New("refused")
		}
		return fmt.Errorf("SetClipboardData: %v", e)
	}
	return nil
}
