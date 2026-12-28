package main

// The store step of lmice server join runs as Local System. WireGuard for
// Windows' store (%ProgramFiles%\WireGuard\Data\Configurations) opens to
// Local System alone once its manager service has run: an administrator
// may read it and nothing more. So every write there, rename and removal
// is an op of a run of its own as Local System: a one-time scheduled task
// (principal S-1-5-18, the highest run level, no triggers, so it runs only
// when lmice starts it) that runs the copy of lmice.exe in the
// administrator's step folder (serverjoinelevate.go: Administrators and
// Local System alone in it, the copy checked by SHA-256 before it ran).
//
// The ops, in order, stopping at the first failure:
//
//	ready          the manager runs and the store takes a write (serverJoinStoreReady)
//	new:NAME       the tunnel's new file, from the text (join's file)
//	replace:NAME   the tunnel's file replaced, its sealed one kept aside (--psk)
//	restore:NAME   the sealed file kept aside put back
//	drop-old:NAME  the sealed file kept aside removed
//
// The text of a file (it holds the tunnel's private key) is written by the
// administrator's step into its folder as store.conf, a file only
// Administrators and Local System may read (serverJoinWriteProtected); the
// SYSTEM run reads it and removes it before anything else. The result
// goes back in system-result.json, which holds no key: the ops done, and
// the first failure's words. The task is removed when the run is over.

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	serverJoinStoreText   = "store.conf"
	serverJoinStoreResult = "system-result.json"
	serverJoinStoreSchema = "linuxmice.server.join.store.v1"
	serverJoinStoreXML    = "store-task.xml"
	// serverJoinStoreRunWait bounds one SYSTEM run: its result file must be
	// there within it (the ops wait for WireGuard's manager at most twice
	// serverJoinWait).
	serverJoinStoreRunWait = 4 * time.Minute
)

// serverJoinStoreResultFile is what a SYSTEM run wrote: the ops done and
// the first failure's words, never a key.
type serverJoinStoreResultFile struct {
	Schema string   `json:"schema_version"`
	Done   []string `json:"done,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// serverJoinStoreAsSystem runs ops in WireGuard's store as Local System
// (the file's comment) and returns the first failure. text is the file
// the ops that take one write, "" when none does. The administrator's
// step calls it; a test replaces it with the ops run in its own store.
var serverJoinStoreAsSystem = serverJoinStoreTask

// serverJoinStoreTask is serverJoinStoreAsSystem for the step's own
// folder: the copy of lmice.exe that runs it (os.Executable) is in that
// folder.
func serverJoinStoreTask(text string, ops ...string) (err error) {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("the store step: %v: nothing was changed", err)
	}
	dir := filepath.Dir(exe)
	if !serverJoinDirName.MatchString(filepath.Base(dir)) {
		return fmt.Errorf("the store step runs from the administrator's step's folder, not %s: nothing was changed", dir)
	}
	if _, err := serverJoinStoreParse(ops); err != nil {
		return err
	}
	name := "lmice-store-" + strings.TrimPrefix(filepath.Base(dir), "lmice-join-")
	transit := filepath.Join(dir, serverJoinStoreText)
	result := filepath.Join(dir, serverJoinStoreResult)
	xmlPath := filepath.Join(dir, serverJoinStoreXML)
	os.Remove(transit)
	os.Remove(result)
	if text != "" {
		if err := serverJoinWriteProtected(transit, text); err != nil {
			return fmt.Errorf("the store step's text could not be written (%v): nothing was changed", err)
		}
		defer os.Remove(transit)
	}
	task, err := serverJoinStoreTaskXML(exe, dir, ops)
	if err != nil {
		return err
	}
	if err := os.WriteFile(xmlPath, task, 0o600); err != nil {
		return fmt.Errorf("the store step's task could not be written (%v): nothing was changed", err)
	}
	defer os.Remove(xmlPath)
	schtasks := func(args ...string) (string, error) {
		out, err := serverJoinProgram(windowsSystemProgram("schtasks.exe"), args...).CombinedOutput()
		return string(out), err
	}
	if out, err := schtasks("/Create", "/TN", name, "/XML", xmlPath, "/F"); err != nil {
		return fmt.Errorf("the store step's task was not made (%v %s): nothing was changed", err, firstLine(out))
	}
	defer func() {
		if out, derr := schtasks("/Delete", "/TN", name, "/F"); derr != nil && err == nil {
			err = fmt.Errorf("the store step's task %s was not removed (%v %s): as administrator, schtasks /Delete /TN %s /F", name, derr, firstLine(out), name)
		}
	}()
	if out, err := schtasks("/Run", "/TN", name); err != nil {
		return fmt.Errorf("the store step did not start as Local System (%v %s): nothing was changed", err, firstLine(out))
	}
	var answer serverJoinStoreResultFile
	found := false
	for end := time.Now().Add(serverJoinStoreRunWait); !found && time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if b, rerr := os.ReadFile(result); rerr == nil {
			var got serverJoinStoreResultFile
			if json.Unmarshal(b, &got) == nil {
				answer, found = got, true
			}
		}
	}
	os.Remove(result)
	// A run that ended already says so; one still going is stopped (its
	// result is written).
	schtasks("/End", "/TN", name)
	if !found {
		return fmt.Errorf("the store step did not answer in %s (its task %s): WireGuard's store may hold what its ops did; check it before anything else", serverJoinStoreRunWait, name)
	}
	if answer.Schema != serverJoinStoreSchema {
		return fmt.Errorf("the store step's answer is not lmice's: nothing else was checked")
	}
	if answer.Error != "" {
		return errors.New(answer.Error)
	}
	if len(answer.Done) != len(ops) {
		return fmt.Errorf("the store step did %d of %d ops", len(answer.Done), len(ops))
	}
	return nil
}

// serverJoinStoreTaskXML is the task's definition: Local System, its
// highest run level, no trigger, no battery or idle condition (a laptop
// on battery still runs it), five minutes at most. The command is the
// copy of lmice.exe in dir with the SYSTEM run's own arguments. Task
// Scheduler reads a definition file in UTF-16, as its own export writes it.
func serverJoinStoreTaskXML(exe, dir string, ops []string) ([]byte, error) {
	args := windowsCommandLine([]string{"server", "join", "--system-store", dir, "--ops", strings.Join(ops, ",")})
	var b bytes.Buffer
	esc := func(s string) {
		xml.EscapeText(&b, []byte(s))
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo><Description>lmice server join: one store step as Local System</Description></RegistrationInfo>\n")
	b.WriteString(`  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>` + "\n")
	b.WriteString("  <Settings>\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n")
	b.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\n")
	b.WriteString("    <StartWhenAvailable>false</StartWhenAvailable>\n")
	b.WriteString("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n")
	b.WriteString("    <AllowStartOnDemand>true</AllowStartOnDemand>\n")
	b.WriteString("    <Enabled>true</Enabled>\n")
	b.WriteString("    <Hidden>true</Hidden>\n")
	b.WriteString("    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>\n")
	b.WriteString("  </Settings>\n")
	b.WriteString(`  <Actions Context="Author"><Exec><Command>`) // <!-- window: none: it runs as Local System in session 0, never on a person's desktop, and lmicew.exe would be a second program to copy and check -->
	esc(exe)
	b.WriteString("</Command><Arguments>")
	esc(args)
	b.WriteString("</Arguments></Exec></Actions>\n</Task>\n")
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(b.String())) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out, nil
}

// serverJoinStoreParse reads ops as "op" or "op:NAME": the op must be one
// of the list in the file's comment, NAME a tunnel's name (serverIface).
// It returns each op's name with the tunnel it is for.
func serverJoinStoreParse(ops []string) ([][2]string, error) {
	if len(ops) == 0 {
		return nil, errors.New("the store step has no ops")
	}
	var out [][2]string
	for _, op := range ops {
		name, private, _ := strings.Cut(op, ":")
		switch name {
		case "ready":
			if private != "" {
				return nil, fmt.Errorf("the store step's %q takes no tunnel", op)
			}
		case "new", "replace", "restore", "drop-old":
			if !serverIface.MatchString(private) {
				return nil, fmt.Errorf("the store step's %q names no tunnel", op)
			}
		default:
			return nil, fmt.Errorf("%q is no store step", op)
		}
		out = append(out, [2]string{name, private})
	}
	return out, nil
}

// serverJoinStoreRunOps does the ops in the store as this process is (as
// Local System in a SYSTEM run, as the owner's test in a test's store),
// text being the file the ops that take one write. It stops at the first
// failure and says which ops were done.
func serverJoinStoreRunOps(text string, ops []string) serverJoinStoreResultFile {
	res := serverJoinStoreResultFile{Schema: serverJoinStoreSchema}
	parsed, err := serverJoinStoreParse(ops)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	store := filepath.Join(serverJoinWireGuardDir(), "Data", "Configurations")
	for i, op := range parsed {
		if err := serverJoinStoreDo(store, op[0], op[1], text); err != nil {
			res.Error = err.Error()
			return res
		}
		res.Done = append(res.Done, ops[i])
	}
	return res
}

// serverJoinStoreDo is one op in the store (the file's comment).
func serverJoinStoreDo(store, op, private, text string) error {
	conf := filepath.Join(store, private+".conf")
	sealed := conf + ".dpapi"
	old := sealed + serverJoinPSKOld
	switch op {
	case "ready":
		return serverJoinStoreReady(store)
	case "new":
		if fileThere(sealed) || fileThere(conf) {
			return fmt.Errorf("WireGuard has a tunnel %s already (%s): nothing was changed", private, store)
		}
		return serverJoinStoreNew(conf, sealed, text)
	case "replace":
		return serverJoinPSKStore(conf+".lmice-new", conf, sealed, old, text)
	case "restore":
		return os.Rename(old, sealed)
	case "drop-old":
		return os.Remove(old)
	}
	return fmt.Errorf("%q is no store step", op)
}

// serverJoinStoreNew puts text in the store as the tunnel's new file and
// waits until WireGuard's manager has sealed it (join's file; the
// manager removes the plain one when it seals).
func serverJoinStoreNew(conf, sealed, text string) error {
	tmp := conf + ".lmice-new"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("%s: %v", tmp, err)
	}
	if err := os.Rename(tmp, conf); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("%s: %v", conf, err)
	}
	for end := time.Now().Add(serverJoinWait); !fileThere(sealed) && time.Now().Before(end); {
		time.Sleep(500 * time.Millisecond)
	}
	if !fileThere(sealed) {
		// Not sealed in time: the plain file holds the tunnel's key, so it
		// does not stay in the store.
		os.Remove(conf)
		return fmt.Errorf("WireGuard's manager service did not store %s (no %s after %s), so the plain file was removed again: it stores one once it runs (WireGuard's window starts it); run lmice server join again then", conf, filepath.Base(sealed), serverJoinWait)
	}
	return nil
}

// serverJoinStoreRunAsSystem is the SYSTEM run's own entry: lmice server
// join --system-store DIR --ops LIST, as Local System, started by the
// task serverJoinStoreTask made. It checks that it runs from DIR, a step
// folder of ProgramData, and that ProgramData is as the step checked it,
// reads and removes the text, runs the ops and writes the result beside
// them.
func serverJoinStoreRunAsSystem(e serverJoinElevatedArgs) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	programData, err := serverJoinProgramData()
	if err != nil {
		return fmt.Errorf("%v: nothing was changed", err)
	}
	switch {
	case !strings.EqualFold(filepath.Clean(filepath.Dir(exe)), filepath.Clean(e.system)):
		return cli.UsageError("--system-store is the folder the copy of lmice.exe runs from")
	case !serverJoinDirName.MatchString(filepath.Base(e.system)) || !strings.EqualFold(filepath.Clean(filepath.Dir(e.system)), filepath.Clean(programData)):
		return cli.UsageError("--system-store is the administrator's step's folder, ProgramData\\lmice-join-HEX")
	}
	if err := serverJoinProgramDataCheck(programData); err != nil {
		return fmt.Errorf("%v: nothing was changed", err)
	}
	text := filepath.Join(e.system, serverJoinStoreText)
	raw, rerr := os.ReadFile(text)
	os.Remove(text)
	var res serverJoinStoreResultFile
	if needsText := strings.Contains(e.ops, "new:") || strings.Contains(e.ops, "replace:"); needsText && (rerr != nil || len(strings.TrimSpace(string(raw))) == 0) {
		// Never an empty tunnel file in the store: the text went missing
		// between the administrator's step and this run.
		res = serverJoinStoreResultFile{Schema: serverJoinStoreSchema, Error: "the tunnel's text was not there for the Local System run: nothing was changed"}
	} else {
		res = serverJoinStoreRunOps(string(raw), strings.Split(e.ops, ","))
	}
	raw, _ = json.Marshal(res)
	out := filepath.Join(e.system, serverJoinStoreResult)
	if err := os.WriteFile(out+".tmp", raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(out+".tmp", out); err != nil {
		os.Remove(out + ".tmp")
		return err
	}
	if res.Error != "" {
		return errors.New(res.Error)
	}
	return nil
}
