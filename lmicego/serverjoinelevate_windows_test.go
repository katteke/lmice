//go:build windows

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// runElevateScript runs the elevated script with this PC's own
// powershell.exe as this account (no administrator), on the test's own
// folders: the account's own SID stands in for the Administrators group,
// as an account may own what it makes, and parent, a folder of the test's,
// for ProgramData ("" is ProgramData as Windows names it); named is
// ProgramData as the asking lmice would name it. cmd.exe stands in for
// lmice.exe.
func runElevateScript(t *testing.T, named, parent, sum, owner string) (int, string) {
	t.Helper()
	return runElevateScriptIn(t, named, parent, "", sum, owner)
}

// runElevateScriptIn is runElevateScript with root standing in for the
// drive's root ("" is parent's own) and the script's arguments (check).
func runElevateScriptIn(t *testing.T, named, parent, root, sum, owner string, args ...string) (int, string) {
	t.Helper()
	system, err := knownFolder("System")
	if err != nil {
		t.Skip("no System folder: ", err)
	}
	source := filepath.Join(system, "cmd.exe")
	if sum == "" {
		b, err := os.ReadFile(source)
		if err != nil {
			t.Skip(err)
		}
		s := sha256.Sum256(b)
		sum = hex.EncodeToString(s[:])
	}
	script, err := serverJoinElevateScript(named, source, sum, "/d /c exit 7", owner, parent, root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "elevated.ps1")
	os.WriteFile(path, []byte(script), 0o600)
	cmd := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	cmd.Args = append(cmd.Args, args...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("%v: %s", err, out)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

// guardedParent is a folder that stands in for ProgramData: owned by this
// account, which only Local System and it may change (a folder of the
// test's own inherits the access its account's temporary folder gives to
// others).
func guardedParent(t *testing.T, me string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ProgramData")
	if err := serverJoinMakeDirOwned(dir, "O:"+me+"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+me+")", me); err != nil {
		t.Fatal(err)
	}
	return dir
}

// runsLeft are the folders of runs left in parent.
func runsLeft(parent string) []string {
	left, _ := filepath.Glob(filepath.Join(parent, serverJoinElevatedFolder+"*"))
	return left
}

// copiesLeft are the copies of lmice.exe left in dir.
func copiesLeft(dir string) []string {
	left, _ := filepath.Glob(filepath.Join(dir, "lmice*.exe"))
	return left
}

// isLink says whether path is a junction or symbolic link itself.
func isLink(t *testing.T, path string) bool {
	t.Helper()
	name, _ := syscall.UTF16PtrFromString(path)
	attrs, err := syscall.GetFileAttributes(name)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// junction makes link a junction to target, as any account may.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command(windowsSystemProgram("cmd.exe"), "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
}

// The elevated script makes a folder of its run's, owned and protected,
// copies the program into it, checks its hash, runs only the copy and
// removes the copy and the folder; a different hash runs nothing and
// leaves nothing; what other programs put in ProgramData is left alone.
func TestServerJoinElevateScriptOnWindows(t *testing.T) {
	me := serverJoinReader()
	if me == "" {
		t.Skip("no SID for this account")
	}
	parent := guardedParent(t, me)
	// What another program put there: the old fixed name, a folder and a
	// junction named like a run's. Neither is used nor touched.
	theirs := t.TempDir()
	os.WriteFile(filepath.Join(theirs, "lmice.exe"), []byte("theirs"), 0o600)
	os.Mkdir(filepath.Join(parent, "lmice-elevated"), 0o700)
	junction(t, filepath.Join(parent, serverJoinElevatedFolder+"0123456789abcdef0123456789abcdef"), theirs)
	there := runsLeft(parent)
	for i := 0; i < 2; i++ {
		if code, out := runElevateScript(t, parent, parent, "", me); code != 7 {
			t.Fatalf("the copy's exit %d: %s", code, out)
		}
		if left := runsLeft(parent); !slices.Equal(left, there) {
			t.Errorf("a run's folder left: %q", left)
		}
	}
	if code, out := runElevateScript(t, parent, parent, testElevateSum, me); code != serverJoinExitHash {
		t.Errorf("another hash: %d %s", code, out)
	}
	if left := runsLeft(parent); !slices.Equal(left, there) {
		t.Errorf("a run's folder left after a different hash: %q", left)
	}
	if b, err := os.ReadFile(filepath.Join(theirs, "lmice.exe")); err != nil || string(b) != "theirs" {
		t.Errorf("through the junction: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(parent, "lmice-elevated")); err != nil {
		t.Errorf("the old folder: %v", err)
	}
}

// ProgramData that is not the one the asking lmice named, has another
// owner, a link in its path, or lets another account remove or rename
// what is in it: refused before anything is made.
func TestServerJoinElevateScriptRefusesProgramDataOnWindows(t *testing.T) {
	me := serverJoinReader()
	if me == "" {
		t.Skip("no SID for this account")
	}
	refused := func(name, named, parent, owner string) {
		t.Helper()
		if code, out := runElevateScript(t, named, parent, "", owner); code != serverJoinExitFolder {
			t.Errorf("%s: %d %s", name, code, out)
		}
		if parent != "" {
			if left := runsLeft(parent); len(left) != 0 {
				t.Errorf("%s: made %q", name, left)
			}
		}
	}
	parent := guardedParent(t, me)
	refused("named elsewhere", guardedParent(t, me), parent, me)
	// As Windows names ProgramData, a folder elsewhere (where the
	// environment would have put it).
	elsewhere := guardedParent(t, me)
	refused("not Windows' ProgramData", elsewhere, "", me)
	if left := runsLeft(elsewhere); len(left) != 0 {
		t.Errorf("made outside ProgramData: %q", left)
	}
	// Owned by this account, not one of Local System, Administrators,
	// TrustedInstaller or the owner asked for.
	refused("another owner", parent, parent, "S-1-5-32-545")
	// Everyone may remove what is in it.
	open := guardedParent(t, me)
	if out, err := exec.Command(windowsSystemProgram("icacls.exe"), open, "/grant", "*S-1-1-0:(DC)").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	refused("everyone may delete in it", open, open, me)
	// A link in its path.
	link := filepath.Join(t.TempDir(), "link")
	junction(t, link, guardedParent(t, me))
	refused("a link", link, link, me)
}

// grant gives sid the rights icacls names on dir itself.
func grant(t *testing.T, dir, sid, rights string) {
	t.Helper()
	if out, err := exec.Command(windowsSystemProgram("icacls.exe"), dir, "/grant", "*"+sid+":"+rights).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

// On the drive's root, which can be neither renamed nor removed, Delete
// is no danger (Windows Sandbox's C:\ gives Authenticated Users Modify);
// delete-child is. On ProgramData itself Delete counts too.
func TestServerJoinElevateScriptRootOnWindows(t *testing.T) {
	me := serverJoinReader()
	if me == "" {
		t.Skip("no SID for this account")
	}
	const authenticatedUsers = "S-1-5-11"
	parent := guardedParent(t, me)
	modify := guardedParent(t, me)
	grant(t, modify, authenticatedUsers, "(M)")
	if code, out := runElevateScriptIn(t, parent, parent, modify, "", me); code != 7 {
		t.Errorf("a root that gives Authenticated Users Modify: %d %s", code, out)
	}
	deleteChild := guardedParent(t, me)
	grant(t, deleteChild, authenticatedUsers, "(DC)")
	if code, out := runElevateScriptIn(t, parent, parent, deleteChild, "", me); code != serverJoinExitFolder {
		t.Errorf("a root that gives Authenticated Users delete-child: %d %s", code, out)
	}
	open := guardedParent(t, me)
	grant(t, open, authenticatedUsers, "(M)")
	if code, out := runElevateScriptIn(t, open, open, modify, "", me); code != serverJoinExitFolder {
		t.Errorf("a ProgramData that gives Authenticated Users Modify: %d %s", code, out)
	}
	for _, p := range []string{parent, open} {
		if left := runsLeft(p); len(left) != 0 {
			t.Errorf("made in %s: %q", p, left)
		}
	}
}

// With check, the script makes every check and nothing else, as the
// owner's own account; serverJoinElevateCheck runs it so before Windows'
// prompt and reads its answer.
func TestServerJoinElevateCheckOnWindows(t *testing.T) {
	me := serverJoinReader()
	if me == "" {
		t.Skip("no SID for this account")
	}
	parent := guardedParent(t, me)
	if code, out := runElevateScriptIn(t, parent, parent, "", "", me, "check"); code != 0 {
		t.Errorf("check: %d %s", code, out)
	}
	open := guardedParent(t, me)
	grant(t, open, "S-1-1-0", "(DC)")
	if code, out := runElevateScriptIn(t, open, open, "", "", me, "check"); code != serverJoinExitFolder {
		t.Errorf("check, refused: %d %s", code, out)
	}
	for _, p := range []string{parent, open} {
		if left := runsLeft(p); len(left) != 0 {
			t.Errorf("check made %q", left)
		}
	}
	// Windows' own powershell.exe, not the tests' stand-in for it
	// (testhome_test.go): this one reads only the test's folders.
	was := localPowerShell
	t.Cleanup(func() { localPowerShell = was })
	localPowerShell = func() string {
		return filepath.Join(windowsSystemProgram("WindowsPowerShell"), "v1.0", "powershell.exe")
	}
	write := func(parent string) string {
		script, err := serverJoinElevateScript(parent, windowsSystemProgram("cmd.exe"), testElevateSum, "/d /c exit 7", me, parent, "")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "elevated.ps1")
		os.WriteFile(path, []byte(script), 0o600)
		return path
	}
	if err := serverJoinElevateCheck(write(parent)); err != nil {
		t.Errorf("%v", err)
	}
	if err := serverJoinElevateCheck(write(open)); err == nil || !strings.Contains(err.Error(), "was not made the Administrators group's alone") {
		t.Errorf("%v", err)
	}
	// As Windows names ProgramData, the real one: the owner's own account
	// may read every access list the check reads.
	programData, err := serverJoinProgramData()
	if err != nil {
		t.Fatal(err)
	}
	script, err := serverJoinElevateScript(programData, windowsSystemProgram("cmd.exe"), testElevateSum, "/d /c exit 7", serverJoinAdministrators, "", "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "elevated.ps1")
	os.WriteFile(path, []byte(script), 0o600)
	if err := serverJoinElevateCheck(path); err != nil {
		t.Errorf("this PC's own ProgramData: %v", err)
	}
}

// ProgramData is the one on Windows' own drive whatever the environment
// says: SHGetKnownFolderPath would expand %SystemDrive% from it.
func TestWindowsProgramDataIgnoresTheEnvironment(t *testing.T) {
	system, err := windowsSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	want := system[:2] + `\ProgramData`
	planted := t.TempDir()
	os.Mkdir(filepath.Join(planted, "ProgramData"), 0o700)
	t.Setenv("SystemDrive", planted)
	t.Setenv("ProgramData", filepath.Join(planted, "ProgramData"))
	t.Setenv("ALLUSERSPROFILE", filepath.Join(planted, "ProgramData"))
	t.Setenv("SystemRoot", planted)
	if got, err := knownFolder("ProgramData"); err != nil || !strings.EqualFold(got, want) {
		t.Errorf("knownFolder: %s %v, want %s", got, err, want)
	}
	if got := windowsFolder("ProgramData"); !strings.EqualFold(got, want) {
		t.Errorf("windowsFolder: %s, want %s", got, want)
	}
	if got, err := serverJoinProgramData(); err != nil || !strings.EqualFold(got, want) {
		t.Errorf("serverJoinProgramData: %s %v, want %s", got, err, want)
	}
	if !slices.ContainsFunc(serverJoinSSHEnv(), func(e string) bool { return strings.EqualFold(e, "ProgramData="+want) }) {
		t.Errorf("the join's environment: %q", serverJoinSSHEnv())
	}
	if dir, err := serverJoinStepDir(); err != nil || !strings.EqualFold(filepath.Dir(dir), want) {
		t.Errorf("the step's folder: %s %v", dir, err)
	}
	if err := serverJoinProgramDataCheck(filepath.Join(planted, "ProgramData")); err == nil {
		t.Error("the planted ProgramData taken")
	}
	if err := serverJoinProgramDataCheck(want); err != nil {
		t.Errorf("Windows' own ProgramData: %v", err)
	}
}

// isProcessInJob says whether the process pid is in job.
func isProcessInJob(t *testing.T, pid int, job syscall.Handle) bool {
	t.Helper()
	const processQueryLimitedInformation = 0x1000
	p, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		t.Fatalf("OpenProcess %d: %v", pid, err)
	}
	defer syscall.CloseHandle(p)
	var in int32
	if ok, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("IsProcessInJob").Call(uintptr(p), uintptr(job), uintptr(unsafe.Pointer(&in))); ok == 0 {
		t.Fatalf("IsProcessInJob: %v", err)
	}
	return in != 0
}

// TestServerJoinJobHelperProcess is no test: started by
// TestServerJoinJobOnWindows as the asking PowerShell's stand-in, it starts
// a program of its own (as the asker's Start-Process does), says its
// process id and waits.
func TestServerJoinJobHelperProcess(t *testing.T) {
	if os.Getenv("LMICE_JOB_HELPER") != "1" {
		return
	}
	child := exec.Command(windowsSystemProgram("PING.EXE"), "-n", "60", "127.0.0.1")
	hideWindow(child)
	if err := child.Start(); err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
	fmt.Println(child.Process.Pid)
	time.Sleep(60 * time.Second)
	os.Exit(0)
}

// The asking PowerShell is started suspended and put in the job before it
// runs; the job ends it when its handle closes, as when lmice ends; a
// program it starts leaves the job and keeps running.
func TestServerJoinJobOnWindows(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestServerJoinJobHelperProcess$")
	cmd.Env = append(os.Environ(), "LMICE_JOB_HELPER=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	job, err := serverJoinNewJob()
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			syscall.CloseHandle(job)
		}
	}()
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x4}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := serverJoinAssign(job, cmd.Process.Pid); err != nil {
		cmd.Process.Kill()
		t.Fatal(err)
	}
	if !isProcessInJob(t, cmd.Process.Pid, job) {
		t.Error("the asker is not in the job")
	}
	if err := serverJoinResume(cmd.Process.Pid); err != nil {
		cmd.Process.Kill()
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	pid, perr := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || perr != nil {
		cmd.Process.Kill()
		t.Fatalf("the helper said %q: %v %v", line, err, perr)
	}
	child, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Kill()
	if isProcessInJob(t, pid, job) {
		t.Error("the program the asker started is in the job")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	syscall.CloseHandle(job)
	closed = true
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the asker still runs after the job closed")
	}
	// The program it started still runs.
	const processQueryLimitedInformation = 0x1000
	p, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		t.Fatalf("the program the asker started ended with the job: %v", err)
	}
	var code uint32
	syscall.GetExitCodeProcess(p, &code)
	syscall.CloseHandle(p)
	if code != 259 { // STILL_ACTIVE
		t.Errorf("the program the asker started ended with the job (exit %d)", code)
	}
}

// serverJoinStartTied runs the program, and ends it when released.
func TestServerJoinStartTiedOnWindows(t *testing.T) {
	cmd := exec.Command(windowsSystemProgram("PING.EXE"), "-n", "60", "127.0.0.1")
	hideWindow(cmd)
	release, err := serverJoinStartTied(cmd)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("ended before it was released: %v", err)
	case <-time.After(1500 * time.Millisecond):
	}
	release()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatal("still running after the job closed")
	}
}

// The owner's own environment is read from HKCU, Windows' own from HKLM.
func TestServerJoinEnvironmentReadersOnWindows(t *testing.T) {
	user := serverJoinUserEnvironment()
	if !slices.ContainsFunc(user["Environment"], func(n string) bool { return strings.EqualFold(n, "TEMP") }) {
		t.Errorf("TEMP not in HKCU\\Environment: %q", user["Environment"])
	}
	if !slices.ContainsFunc(serverJoinSystemEnvironment(), func(n string) bool { return strings.EqualFold(n, "windir") }) {
		t.Errorf("windir not in Windows' own environment: %q", serverJoinSystemEnvironment())
	}
	// What this PC's own environment would refuse, if anything.
	if err := serverJoinCheckUserEnvironment(); err != nil {
		t.Log(err)
	}
}

// The reach script, run on a ProgramData of the test's own: the key added
// after the file's last line, the file kept as .bak-DATE, the line
// recorded, and the key's blob in another line refused.
func TestReachWindowsScriptOnWindows(t *testing.T) {
	system, err := knownFolder("System")
	if err != nil {
		t.Skip(err)
	}
	run := func(script string) string {
		path := filepath.Join(t.TempDir(), "reach.ps1")
		os.WriteFile(path, []byte(script), 0o600)
		out, err := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	data := t.TempDir()
	os.Mkdir(filepath.Join(data, "ssh"), 0o700)
	keys := filepath.Join(data, "ssh", "administrators_authorized_keys")
	os.WriteFile(keys, []byte("ssh-ed25519 BBBB other"), 0o600)
	line := `from="100.64.0.9" ssh-ed25519 AAAA lmice-reach@pc1`
	out := run(reachWindowsScriptIn(line, "AAAA", "2026-11-20", psQuoted(data)))
	if out != "added="+keys+"|"+keys+".bak-2026-11-20" {
		t.Fatalf("%s", out)
	}
	if b, _ := os.ReadFile(keys + ".bak-2026-11-20"); string(b) != "ssh-ed25519 BBBB other" {
		t.Errorf("the copy: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "LinuxMice", "added.txt")); string(b) != "key "+line+"\r\n" {
		t.Errorf("the record: %q", b)
	}
	// The file's access list is now Administrators' and Local System's
	// alone, which this account, its owner, may still read back through
	// the list it may change: give itself read to see the lines.
	me := serverJoinReader()
	if me == "" {
		return
	}
	if o, err := exec.Command(windowsSystemProgram("icacls.exe"), keys, "/grant", "*"+me+":R").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	if b, _ := os.ReadFile(keys); string(b) != "ssh-ed25519 BBBB other\r\n"+line+"\r\n" {
		t.Errorf("the keys: %q", b)
	}
	if out := run(reachWindowsScriptIn(line, "AAAA", "2026-11-20", psQuoted(data))); out != "already="+keys {
		t.Errorf("again: %s", out)
	}
	if out := run(reachWindowsScriptIn(`ssh-ed25519 AAAA other-options`, "AAAA", "2026-11-20", psQuoted(data))); !strings.HasPrefix(out, "error=this key is in") {
		t.Errorf("the same key in another line: %s", out)
	}
}

// A held file cannot be written, renamed or removed, nor its folder
// renamed, until it is closed.
func TestServerJoinHoldOnWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "work")
	os.Mkdir(dir, 0o700)
	path := filepath.Join(dir, "elevated.ps1")
	f, err := serverJoinWriteHeld(path, "exit 0\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("exit 1\n"), 0o600); err == nil {
		t.Error("written while held")
	}
	if err := os.Rename(path, path+".x"); err == nil {
		t.Error("renamed while held")
	}
	if err := os.Remove(path); err == nil {
		t.Error("removed while held")
	}
	if err := os.Rename(dir, dir+"2"); err == nil {
		t.Error("its folder renamed while held")
	}
	// Another reader may read it (PowerShell reads the script).
	if b, err := os.ReadFile(path); err != nil || string(b) != "exit 0\n" {
		t.Errorf("%q %v", b, err)
	}
	f.Close()
	if err := os.WriteFile(path, []byte("exit 1\n"), 0o600); err != nil {
		t.Errorf("not written after: %v", err)
	}
}

// tokenOwner is the owner this process gives what it makes without naming
// one (its token's TokenOwner): the account itself, or the Administrators
// group when it runs as administrator.
func tokenOwner(t *testing.T) string {
	t.Helper()
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	const tokenOwnerClass = 4
	var n uint32
	syscall.GetTokenInformation(token, tokenOwnerClass, nil, 0, &n)
	if n == 0 {
		t.Fatal("no TokenOwner")
	}
	b := make([]byte, n)
	if err := syscall.GetTokenInformation(token, tokenOwnerClass, &b[0], n, &n); err != nil {
		t.Fatal(err)
	}
	sid, err := (*(**syscall.SID)(unsafe.Pointer(&b[0]))).String()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// The step's folder is owned as asked, or removed and refused: a folder
// made without O: is the token's default owner's (the account's own, or
// the Administrators group as administrator), not another's.
func TestServerJoinMakeDirOwnedOnWindows(t *testing.T) {
	me := serverJoinReader()
	if me == "" {
		t.Skip("no SID for this account")
	}
	byDefault := tokenOwner(t)
	other := serverJoinAdministrators
	if byDefault == serverJoinAdministrators {
		other = me
	}
	ok := filepath.Join(t.TempDir(), "lmice-join-0000000000000000")
	if err := serverJoinMakeDirOwned(ok, "O:"+me+"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+me+")(A;OICI;FR;;;OW)", me); err != nil {
		t.Fatal(err)
	}
	if owner, err := serverJoinOwner(ok); err != nil || owner != me {
		t.Errorf("%s %v", owner, err)
	}
	refused := filepath.Join(t.TempDir(), "lmice-join-0000000000000001")
	err := serverJoinMakeDirOwned(refused, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+me+")", other)
	if err == nil || !strings.Contains(err.Error(), "removed") {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(refused); !os.IsNotExist(err) {
		t.Errorf("left: %v", err)
	}
	// Made without O:, asked for its default owner: taken.
	taken := filepath.Join(t.TempDir(), "lmice-join-0000000000000003")
	if err := serverJoinMakeDirOwned(taken, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+me+")", byDefault); err != nil {
		t.Errorf("the default owner %s: %v", byDefault, err)
	}
	// The step's own folder names Administrators as its owner: without
	// administrator, Windows refuses it, and nothing is left.
	step := filepath.Join(t.TempDir(), "lmice-join-0000000000000002")
	if err := serverJoinMakeDir(step, me); err != nil {
		if _, serr := os.Stat(step); !os.IsNotExist(serr) {
			t.Errorf("%v, left: %v", err, serr)
		}
	} else if owner, _ := serverJoinOwner(step); owner != serverJoinAdministrators {
		t.Errorf("made, owned by %s", owner)
	}
}
