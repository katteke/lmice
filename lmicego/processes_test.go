package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// processPC is a Windows PC with a few processes, its readers stand-ins.
func processPC(t *testing.T) {
	t.Helper()
	wasWindows, wasSample, wasImage, wasFile, wasServices, wasManifest, wasWait, wasAccount := platform.NativeWindows, processSample, processImage, processFile, processServices, processManifest, processWait, processAccount
	t.Cleanup(func() {
		platform.NativeWindows, processSample, processImage, processFile, processServices, processManifest, processWait, processAccount = wasWindows, wasSample, wasImage, wasFile, wasServices, wasManifest, wasWait, wasAccount
	})
	platform.NativeWindows = true
	processWait = time.Millisecond
	// Host.exe 6112 runs in session 0 as a person's account (started over
	// SSH); svchost as SYSTEM; 6200's account may not be read.
	processAccount = func(pid uint32) string {
		switch pid {
		case 6112, 900:
			return `PC\alex`
		case 1516:
			return `NT AUTHORITY\SYSTEM`
		}
		return ""
	}
	host := `C:\Program Files\WindowsApps\Vendor.Host_1.2.3.0_x64__8wekyb3d8bbwe\Host.exe`
	processSample = func(time.Duration) ([]procRow, int, error) {
		return []procRow{
			{PID: 0, Name: "Idle", Busy: 80},
			{PID: 4, Name: "System", Busy: 2},
			{PID: 700, Parent: 4, Name: "services.exe", Busy: 0.1},
			{PID: 1516, Parent: 700, Name: "svchost.exe", Busy: 0.5, PrivateBytes: 30 << 20},
			{PID: 6112, Parent: 1516, Name: "Host.exe", Busy: 12.34, PrivateBytes: 57 << 20},
			{PID: 6200, Parent: 1516, Name: "Host.exe", Busy: 1, PrivateBytes: 8 << 20},
			{PID: 900, Parent: 9999, Session: 1, Name: "Tool.exe", Busy: 5, PrivateBytes: 1 << 20},
			{PID: uint32(os.Getpid()), Name: "lmice.exe", Busy: 50},
		}, 8, nil
	}
	processImage = func(pid uint32) string {
		switch pid {
		case 6112, 6200:
			return host
		case 1516:
			return `C:\Windows\System32\svchost.exe`
		case 900:
			return `C:\Tools\Tool.exe`
		}
		return ""
	}
	processFile = func(path string) ProcessFile {
		switch path {
		case host:
			return ProcessFile{Description: "Host", Company: "Vendor", Version: "1.2.3", Signature: "not signed"}
		case `C:\Tools\Tool.exe`:
			return ProcessFile{Signature: "not valid: the file was changed after it was signed (0x80096010)"}
		}
		return ProcessFile{Company: "Microsoft Corporation", Signer: "Microsoft Windows", Signature: "catalog"}
	}
	processServices = func() map[uint32][]string {
		return map[uint32][]string{1516: {"DcomLaunch", "Power"}, 700: nil}
	}
	processManifest = func(path string) ([]byte, error) {
		if path == `C:\Program Files\WindowsApps\Vendor.Host_1.2.3.0_x64__8wekyb3d8bbwe\AppxManifest.xml` {
			return []byte("<Package><Properties><DisplayName>Vendor Host</DisplayName><PublisherDisplayName>Vendor Inc.</PublisherDisplayName></Properties></Package>"), nil
		}
		return nil, os.ErrNotExist
	}
}

func TestProcessesSaysWhatTheBusiestAre(t *testing.T) {
	processPC(t)
	out := new(bytes.Buffer)
	if err := runProcesses(cli.Options{Rest: []string{"--top", "4"}}, out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"the busiest processes over 1ms (percent of the whole PC, 8 cores)",
		"Host.exe (6112)  12.3%  57 MB",
		`file     C:\Program Files\WindowsApps\Vendor.Host_1.2.3.0_x64__8wekyb3d8bbwe\Host.exe`,
		"what     Host, Vendor, 1.2.3",
		"signed   not the file itself; it came in an app package, which is signed as a whole",
		"package  Vendor.Host 1.2.3.0, of Vendor Inc. (publisher id 8wekyb3d8bbwe)",
		"started  by svchost.exe (1516), which runs DcomLaunch, Power",
		"file     the same program as 6112",
		"signed   not valid: the file was changed after it was signed",
		"session  1, a signed-in person's",
		"file     none to read: a part of Windows' kernel, or it ended",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "what     Host, Vendor") != 1 {
		t.Errorf("a program's facts are said more than once:\n%s", text)
	}
	for _, left := range []string{"Idle", "lmice.exe", "services.exe"} {
		if strings.Contains(text, left) {
			t.Errorf("%s is listed (idle, lmice itself, or past --top 4):\n%s", left, text)
		}
	}
	out.Reset()
	if err := runProcesses(cli.Options{JSON: true, Rest: []string{"900"}}, out); err != nil {
		t.Fatal(err)
	}
	var r ProcessesReport
	if json.Unmarshal(out.Bytes(), &r) != nil || len(r.Processes) != 1 || r.Processes[0].StartedBy != nil {
		t.Errorf("a parent that no longer runs is named: %s", out)
	}
}

// Session 0 says no desktop, not who: a program a person's account started
// over SSH is that account's; only Windows' own accounts are a service's.
func TestProcessesJudgeTheAccountNotTheSession(t *testing.T) {
	processPC(t)
	for pid, want := range map[string][]string{
		"6112": {"session  0, without a desktop: a person's account started it over SSH or by a scheduled task", `account  PC\alex`},
		"1516": {"session  0, Windows' services: it runs as a service account", `account  NT AUTHORITY\SYSTEM`},
		"6200": {"session  0, without a desktop: a service, or a program started over SSH or by a scheduled task", "account  not read"},
	} {
		out := new(bytes.Buffer)
		if err := runProcesses(cli.Options{Rest: []string{pid}}, out); err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s lacks %q:\n%s", pid, w, out)
			}
		}
		if pid == "6112" && strings.Contains(out.String(), "service account") {
			t.Errorf("a person's process called a service's:\n%s", out)
		}
	}
}

func TestProcessesByNameOrPID(t *testing.T) {
	processPC(t)
	out := new(bytes.Buffer)
	if err := runProcesses(cli.Options{JSON: true, Rest: []string{"host"}}, out); err != nil {
		t.Fatal(err)
	}
	var r ProcessesReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Schema != processesSchema || r.Cores != 8 {
		t.Fatalf("%v: %s", err, out)
	}
	if len(r.Processes) != 2 || r.Processes[0].PID != 6112 || r.Processes[0].Package == nil || r.Processes[0].Package.Publisher != "Vendor Inc." || r.Processes[0].StartedBy == nil || r.Processes[0].StartedBy.PID != 1516 {
		t.Fatalf("by name, busiest first: %+v", r.Processes)
	}
	out.Reset()
	if err := runProcesses(cli.Options{JSON: true, Rest: []string{"1516"}}, out); err != nil {
		t.Fatal(err)
	}
	r = ProcessesReport{}
	if json.Unmarshal(out.Bytes(), &r) != nil || len(r.Processes) != 1 || strings.Join(r.Processes[0].Services, ",") != "DcomLaunch,Power" || r.Processes[0].File.Signature != "catalog" {
		t.Fatalf("by PID: %s", out)
	}
	err := runProcesses(cli.Options{Rest: []string{"gone.exe"}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "no process gone.exe runs") || cli.ExitCode(err) != 1 {
		t.Fatalf("none of that name: %v", err)
	}
}

func TestProcessesRefuses(t *testing.T) {
	processPC(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--top"}, "takes a number"},
		{[]string{"--top", "0"}, "1 to 100"},
		{[]string{"--top", "many"}, "1 to 100"},
		{[]string{"--all"}, "does not take --all"},
		{[]string{"a", "b"}, "one NAME or PID"},
	} {
		err := runProcesses(cli.Options{Rest: c.args}, new(bytes.Buffer))
		var usage cli.UsageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want a usage error saying %q", c.args, err, c.want)
		}
	}
	platform.NativeWindows = false
	if err := runProcesses(cli.Options{}, new(bytes.Buffer)); cli.ExitCode(err) != 2 {
		t.Errorf("off Windows: %v", err)
	}
}

func TestPackageOfReadsTheFolderName(t *testing.T) {
	none := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	p := packageOf(`C:\Program Files\WindowsApps\Claude_18.19841.1.0_x64__pzs8sxrjxfjjc\app\claude.exe`, none)
	if p == nil || p.Name != "Claude" || p.Version != "18.19841.1.0" || p.PublisherID != "pzs8sxrjxfjjc" || p.Publisher != "" {
		t.Fatalf("%+v", p)
	}
	if p := packageOf(`C:\Windows\System32\svchost.exe`, none); p != nil {
		t.Errorf("a file outside WindowsApps: %+v", p)
	}
	if p := packageOf(`C:\Program Files\WindowsApps\not-a-package\x.exe`, none); p != nil {
		t.Errorf("a folder not named as a package: %+v", p)
	}
}

func TestPeSignedReadsOnlyAProgramsOwnTable(t *testing.T) {
	notPE := filepath.Join(t.TempDir(), "notes.exe")
	if err := os.WriteFile(notPE, []byte("MZ but no more"), 0o600); err != nil {
		t.Fatal(err)
	}
	if peSigned(notPE) || peSigned(filepath.Join(t.TempDir(), "gone.exe")) {
		t.Error("a file that is no program, or none, counts as signed")
	}
}
