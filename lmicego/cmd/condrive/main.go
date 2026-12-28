//go:build windows

// condrive drives a console program as a person at its keyboard would, for
// try-outs in Windows Sandbox only: it starts the program in a console of its
// own (its standard handles that console, as in a terminal), reads that
// console's screen to know when a prompt is there, and types into its input
// buffer. Test values only.
//
//	condrive SCRIPT LOG
//
// SCRIPT, one step per line (# starts a comment):
//
//	start CMDLINE        start a program in a new console and attach to it
//	wait TEXT            wait until TEXT is on the screen once more than at
//	                     the last wait for it on this console (60 s)
//	type TEXT            type TEXT ($NAME is a variable); no Enter
//	enter                press Enter
//	child EXE            attach to the console of a process EXE started by
//	                     the main program (30 s)
//	find EXE             attach to a running EXE another program started (60 s),
//	                     the main program from then on (one found before is skipped)
//	main                 attach to the main program's console again
//	capture NAME REGEX   NAME = REGEX's first group on the screen
//	load NAME FILE       NAME = FILE's text, trimmed
//	save NAME FILE       FILE = NAME
//	exit [SECONDS]       wait for the main program to end; its exit code is
//	                     logged as "exit N" (120 s)
//	expect TEXT          the screen holds TEXT, else the script fails
//	expect-not TEXT      the screen does not hold TEXT
//	dump FILE            the screen's text into FILE
//
// It exits 0 when every step passed, 1 otherwise; LOG says each step.
package main

import (
	"bufio"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	k32                   = syscall.NewLazyDLL("kernel32.dll")
	u32                   = syscall.NewLazyDLL("user32.dll")
	pFreeConsole          = k32.NewProc("FreeConsole")
	pAttachConsole        = k32.NewProc("AttachConsole")
	pWriteConsoleInput    = k32.NewProc("WriteConsoleInputW")
	pReadConsoleOutputChr = k32.NewProc("ReadConsoleOutputCharacterW")
	pGetSBInfo            = k32.NewProc("GetConsoleScreenBufferInfo")
	pSnapshot             = k32.NewProc("CreateToolhelp32Snapshot")
	pProcFirst            = k32.NewProc("Process32FirstW")
	pProcNext             = k32.NewProc("Process32NextW")
	pVkKeyScan            = u32.NewProc("VkKeyScanW")
)

type inputRecord struct {
	EventType uint16
	_         uint16
	KeyDown   int32
	Repeat    uint16
	VK        uint16
	Scan      uint16
	Char      uint16
	Ctrl      uint32
}

type sbInfo struct {
	SizeX, SizeY int16
	CurX, CurY   int16
	Attr         uint16
	L, T, R, B   int16
	MaxX, MaxY   int16
}

type procEntry struct {
	Size         uint32
	Usage        uint32
	PID          uint32
	HeapID       uintptr
	ModuleID     uint32
	Threads      uint32
	ParentPID    uint32
	PriClassBase int32
	Flags        uint32
	ExeFile      [260]uint16
}

var (
	logf     *os.File
	mainPID  uint32
	mainProc syscall.Handle
	attached uint32
	seen     = map[string]int{}
	vars     = map[string]string{}
)

func say(format string, a ...any) {
	fmt.Fprintf(logf, time.Now().Format("15:04:05.000")+" "+format+"\n", a...)
}

func attach(pid uint32) error {
	pFreeConsole.Call()
	var last error
	for i := 0; i < 100; i++ {
		r, _, err := pAttachConsole.Call(uintptr(pid))
		if r != 0 {
			attached = pid
			return nil
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("attach %d: %v", pid, last)
}

func openCon(name string) (syscall.Handle, error) {
	p, _ := syscall.UTF16PtrFromString(name)
	return syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
}

func screen() (string, error) {
	h, err := openCon("CONOUT$")
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var info sbInfo
	if r, _, err := pGetSBInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&info))); r == 0 {
		return "", err
	}
	rows := int(info.CurY) + 1
	width := int(info.SizeX)
	buf := make([]uint16, width*rows)
	var read uint32
	if r, _, err := pReadConsoleOutputChr.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, uintptr(unsafe.Pointer(&read))); r == 0 {
		return "", err
	}
	var b strings.Builder
	for y := 0; y < rows; y++ {
		line := syscall.UTF16ToString(buf[y*width : (y+1)*width])
		b.WriteString(strings.TrimRight(line, " "))
		b.WriteString("\n")
	}
	return b.String(), nil
}

func key(r rune) []inputRecord {
	vk, _, _ := pVkKeyScan.Call(uintptr(r))
	code := uint16(vk & 0xff)
	if r == '\r' {
		code = 0x0D
	}
	down := inputRecord{EventType: 1, KeyDown: 1, Repeat: 1, VK: code, Char: uint16(r)}
	up := down
	up.KeyDown = 0
	return []inputRecord{down, up}
}

func send(text string) error {
	h, err := openCon("CONIN$")
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	var recs []inputRecord
	for _, r := range text {
		recs = append(recs, key(r)...)
	}
	var n uint32
	if r, _, err := pWriteConsoleInput.Call(uintptr(h), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&n))); r == 0 {
		return err
	}
	if int(n) != len(recs) {
		return fmt.Errorf("wrote %d of %d key events", n, len(recs))
	}
	return nil
}

func expand(s string) string {
	if strings.HasPrefix(s, "$") {
		if v, ok := vars[s[1:]]; ok {
			return v
		}
	}
	return s
}

func findChild(exe string) (uint32, error) {
	snap, _, err := pSnapshot.Call(2, 0)
	if syscall.Handle(snap) == syscall.InvalidHandle {
		return 0, err
	}
	defer syscall.CloseHandle(syscall.Handle(snap))
	var e procEntry
	e.Size = uint32(unsafe.Sizeof(e))
	r, _, _ := pProcFirst.Call(snap, uintptr(unsafe.Pointer(&e)))
	for r != 0 {
		if e.ParentPID == mainPID && strings.EqualFold(syscall.UTF16ToString(e.ExeFile[:]), exe) {
			return e.PID, nil
		}
		r, _, _ = pProcNext.Call(snap, uintptr(unsafe.Pointer(&e)))
	}
	return 0, fmt.Errorf("no %s started by %d", exe, mainPID)
}

var found = map[uint32]bool{}

func findAny(exe string) (uint32, error) {
	snap, _, err := pSnapshot.Call(2, 0)
	if syscall.Handle(snap) == syscall.InvalidHandle {
		return 0, err
	}
	defer syscall.CloseHandle(syscall.Handle(snap))
	var e procEntry
	e.Size = uint32(unsafe.Sizeof(e))
	r, _, _ := pProcFirst.Call(snap, uintptr(unsafe.Pointer(&e)))
	for r != 0 {
		if !found[e.PID] && strings.EqualFold(syscall.UTF16ToString(e.ExeFile[:]), exe) {
			return e.PID, nil
		}
		r, _, _ = pProcNext.Call(snap, uintptr(unsafe.Pointer(&e)))
	}
	return 0, fmt.Errorf("no %s running", exe)
}

func step(line string) error {
	verb, rest, _ := strings.Cut(line, " ")
	switch verb {
	case "start":
		cmdline, _ := syscall.UTF16PtrFromString(rest)
		var si syscall.StartupInfo
		si.Cb = uint32(unsafe.Sizeof(si))
		var pi syscall.ProcessInformation
		// A new console of this process's own, the program's standard
		// handles its input and screen, as in a terminal: the console
		// outlives a program that ends at once, so its last words are read.
		pFreeConsole.Call()
		if r, _, err := k32.NewProc("AllocConsole").Call(); r == 0 {
			return fmt.Errorf("AllocConsole: %v", err)
		}
		sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), InheritHandle: 1}
		open := func(name string) (syscall.Handle, error) {
			p, _ := syscall.UTF16PtrFromString(name)
			return syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, &sa, syscall.OPEN_EXISTING, 0, 0)
		}
		in, err := open("CONIN$")
		if err != nil {
			return err
		}
		out, err := open("CONOUT$")
		if err != nil {
			return err
		}
		si.Flags = syscall.STARTF_USESTDHANDLES
		si.StdInput, si.StdOutput, si.StdErr = in, out, out
		if err := syscall.CreateProcess(nil, cmdline, nil, nil, true, syscall.CREATE_UNICODE_ENVIRONMENT, nil, nil, &si, &pi); err != nil {
			return err
		}
		syscall.CloseHandle(in)
		syscall.CloseHandle(out)
		syscall.CloseHandle(pi.Thread)
		mainPID, mainProc = pi.ProcessId, pi.Process
		attached = mainPID
		seen = map[string]int{}
		say("started pid %d", mainPID)
		return nil
	case "wait", "expect", "expect-not":
		want := expand(rest)
		k := fmt.Sprintf("%d|%s", attached, want)
		deadline := time.Now().Add(60 * time.Second)
		for {
			text, err := screen()
			n := strings.Count(text, want)
			if verb == "expect" {
				if n == 0 {
					return fmt.Errorf("the screen does not hold %q", rest)
				}
				return nil
			}
			if verb == "expect-not" {
				if n > 0 {
					return fmt.Errorf("the screen holds %q", rest)
				}
				return nil
			}
			if err == nil && n > seen[k] {
				seen[k] = n
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%q not seen in 60 s (%v); screen:\n%s", rest, err, text)
			}
			time.Sleep(200 * time.Millisecond)
		}
	case "type":
		return send(expand(rest))
	case "enter":
		return send("\r")
	case "child":
		deadline := time.Now().Add(30 * time.Second)
		for {
			pid, err := findChild(rest)
			if err == nil {
				say("child pid %d", pid)
				return attach(pid)
			}
			if time.Now().After(deadline) {
				return err
			}
			time.Sleep(200 * time.Millisecond)
		}
	case "find":
		// A program someone else started (60 s): its console, and it is
		// the main program from here on. One found before is skipped.
		deadline := time.Now().Add(60 * time.Second)
		for {
			pid, err := findAny(rest)
			if err == nil {
				h, err := syscall.OpenProcess(syscall.SYNCHRONIZE|0x1000, false, pid)
				if err != nil {
					return err
				}
				found[pid] = true
				mainPID, mainProc = pid, h
				seen = map[string]int{}
				say("found pid %d", pid)
				return attach(pid)
			}
			if time.Now().After(deadline) {
				return err
			}
			time.Sleep(200 * time.Millisecond)
		}
	case "main":
		return attach(mainPID)
	case "capture":
		name, expr, _ := strings.Cut(rest, " ")
		re, err := regexp.Compile(expr)
		if err != nil {
			return err
		}
		text, err := screen()
		if err != nil {
			return err
		}
		m := re.FindStringSubmatch(text)
		if m == nil {
			return fmt.Errorf("%s: no match on the screen", name)
		}
		vars[name] = m[1]
		say("captured %s (%d characters, %d words)", name, len(m[1]), len(strings.Fields(m[1])))
		return nil
	case "load":
		name, file, _ := strings.Cut(rest, " ")
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		vars[name] = strings.TrimSpace(string(raw))
		return nil
	case "save":
		name, file, _ := strings.Cut(rest, " ")
		return os.WriteFile(file, []byte(vars[name]), 0o600)
	case "exit":
		secs := 120
		if rest != "" {
			secs, _ = strconv.Atoi(rest)
		}
		ev, err := syscall.WaitForSingleObject(mainProc, uint32(secs*1000))
		if err != nil || ev != syscall.WAIT_OBJECT_0 {
			return fmt.Errorf("the program did not end in %d s", secs)
		}
		var code uint32
		syscall.GetExitCodeProcess(mainProc, &code)
		say("exit %d", code)
		return nil
	case "dump":
		text, err := screen()
		if err != nil {
			return err
		}
		return os.WriteFile(rest, []byte(text), 0o644)
	}
	return fmt.Errorf("unknown step %q", verb)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "condrive SCRIPT LOG")
		os.Exit(2)
	}
	// It reads consoles' screens and types into them, a passphrase window's
	// too: on a real machine it could read a person's secret, so it runs in
	// Windows Sandbox only, whose one account is WDAGUtilityAccount.
	if u, err := user.Current(); err != nil || !strings.EqualFold(u.Username[strings.LastIndex(u.Username, `\`)+1:], "WDAGUtilityAccount") {
		fmt.Fprintln(os.Stderr, "condrive runs in Windows Sandbox only (its account WDAGUtilityAccount): it reads and types into consoles, a passphrase window's too")
		os.Exit(2)
	}
	var err error
	logf, err = os.OpenFile(os.Args[2], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		os.Exit(2)
	}
	defer logf.Close()
	f, err := os.Open(os.Args[1])
	if err != nil {
		say("FAIL %v", err)
		os.Exit(1)
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		shown := line
		if strings.HasPrefix(line, "type ") && !strings.HasPrefix(line, "type $") {
			shown = "type (literal, " + strconv.Itoa(len(line)-5) + " characters)"
		}
		say("step: %s", shown)
		if err := step(line); err != nil {
			say("FAIL %s: %v", shown, err)
			os.Exit(1)
		}
	}
	say("all steps passed")
}
