package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeAge stands in for age: a real age header with an X25519 stanza, then
// the plain bytes, so the test can read what went in.
const fakeAgeHeader = "age-encryption.org/v1\n-> X25519 test\nAAAA\n--- mac\n"

func useFakeAge(t *testing.T) {
	t.Helper()
	old := ageEncryptStream
	t.Cleanup(func() { ageEncryptStream = old })
	ageEncryptStream = func(recipients string, w io.Writer, write func(io.Writer) ([]string, error)) ([]string, error) {
		if r, _ := os.ReadFile(recipients); !strings.Contains(string(r), testRecipient) {
			return nil, errors.New("the wrong recipients file: " + recipients)
		}
		io.WriteString(w, fakeAgeHeader)
		return write(w)
	}
}

// headHome is a head's home with its folders, and root's recipient and the
// probe's root parts in the test's own places.
func headHome(t *testing.T) (home string) {
	t.Helper()
	dir := t.TempDir()
	home = filepath.Join(dir, "home")
	setTestHome(t, home)
	for path, body := range map[string]string{
		".config/linuxmice/micedale.env":                 "MICEDALE_LISTEN=x\n",
		".config/linuxmice/ca/fleet-ca":                  "CA KEY\n",
		".local/state/linuxmice/standalone/key":          "standalone\n",
		".local/state/linuxmice/fleet/id_ed25519":        "fleet key\n",
		".local/state/linuxmice/audit/events.jsonl":      "{}\n",
		".local/share/linuxmice/elsewhere/not-in-a-copy": "no\n",
		"fleets/acme/fleet.toml":                         "[fleet]\n",
	} {
		p := filepath.Join(home, path)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(body), 0o600)
	}
	os.Symlink(filepath.Join(home, "fleets", "acme"), filepath.Join(home, ".config", "linuxmice", "fleet"))
	old, oldParts := headBackupRecipient, headRootParts
	t.Cleanup(func() { headBackupRecipient, headRootParts = old, oldParts })
	headBackupRecipient = filepath.Join(dir, "backup-recipient")
	headRootParts = filepath.Join(dir, "root-parts.tar.age")
	return home
}

// tarNames reads a copy made with fakeAge: its names and one file's body.
func tarNames(t *testing.T, raw []byte) (names []string, bodies map[string]string) {
	t.Helper()
	if !bytes.HasPrefix(raw, []byte(fakeAgeHeader)) {
		t.Fatalf("not through age: %q", raw[:min(40, len(raw))])
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw[len(fakeAgeHeader):]))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	bodies = map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		b, _ := io.ReadAll(tr)
		bodies[h.Name] = string(b)
	}
}

func TestHeadBackupMakeAndSend(t *testing.T) {
	needsPOSIXShell(t)
	home := headHome(t)
	useFakeAge(t)
	var out bytes.Buffer
	// No recipient: nothing written.
	if err := headBackupMake(cli.Options{Yes: true}, &out); err == nil || !strings.Contains(err.Error(), "--backup-to") {
		t.Fatalf("without a recipient: %v", err)
	}
	if _, err := os.Stat(headBackupDir(home)); err == nil {
		t.Fatal("a folder was made without a recipient")
	}
	os.WriteFile(headBackupRecipient, []byte(testRecipient+"\n"), 0o644)
	os.WriteFile(headRootParts, []byte("ROOT PARTS, encrypted as root"), 0o640)
	taken := time.Date(2026, 11, 20, 0, 3, 0, 0, time.UTC)
	os.Chtimes(headRootParts, taken, taken)
	// -n says what it would do and writes nothing.
	if err := headBackupMake(cli.Options{DryRun: true}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("dry run: %v", err)
	}
	// Four older copies: the newest three stay after a new one.
	dir := headBackupDir(home)
	os.MkdirAll(dir, 0o700)
	for _, d := range []string{"20260101-010101", "20260102-010101", "20260103-010101", "20260104-010101"} {
		os.WriteFile(filepath.Join(dir, "head-"+d+".tar.gz.age"), []byte("old"), 0o600)
		os.WriteFile(filepath.Join(dir, "head-"+d+".tar.gz.age.sha256"), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "a-file-of-someone-else"), []byte("kept"), 0o600)
	out.Reset()
	if err := headBackupMake(cli.Options{Yes: true, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var made struct {
		Name   string
		Size   int64
		SHA256 string
		Holds  []string
	}
	if err := json.Unmarshal(out.Bytes(), &made); err != nil || !headCopyName.MatchString(made.Name) {
		t.Fatalf("%v %s", err, out.String())
	}
	copies := headCopies(dir)
	if len(copies) != headBackupKeep || copies[0].Name != made.Name || copies[2].Name != "head-20260103-010101.tar.gz.age" {
		t.Fatalf("copies: %+v", copies)
	}
	if _, err := os.Stat(filepath.Join(dir, "a-file-of-someone-else")); err != nil {
		t.Error("a file that is not a copy was removed")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2*headBackupKeep+1 {
		t.Errorf("left over: %v", entries)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, made.Name))
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != made.SHA256 || copies[0].SHA256 != made.SHA256 || int64(len(raw)) != made.Size {
		t.Errorf("sha256 or size: %+v", made)
	}
	if info, _ := os.Stat(filepath.Join(dir, made.Name)); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	names, bodies := tarNames(t, raw)
	all := strings.Join(names, "\n")
	for _, want := range []string{"home/.config/linuxmice/ca/fleet-ca", "home/.config/linuxmice/micedale.env", "home/.local/state/linuxmice/standalone/key", "home/.local/state/linuxmice/fleet/id_ed25519", "home/.local/state/linuxmice/audit/events.jsonl", "fleet/fleet.toml", "root/root-parts.tar.age"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %s in\n%s", want, all)
		}
	}
	if strings.Contains(all, "not-in-a-copy") || strings.Contains(all, "head-backup") {
		t.Errorf("more than the head's parts:\n%s", all)
	}
	if bodies["root/root-parts.tar.age"] != "ROOT PARTS, encrypted as root" || bodies["fleet/fleet.toml"] != "[fleet]\n" {
		t.Errorf("bodies: %q", bodies)
	}
	// The copy says when the probe took the root parts, which may be up to
	// 15 minutes before it.
	if held := strings.Join(made.Holds, "\n"); !strings.Contains(held, "taken 2026-11-20 00:03 UTC by the probe service") {
		t.Errorf("the root parts' time is not said: %s", held)
	}
	// send: the same bytes; never a path.
	out.Reset()
	if err := headBackupSend(made.Name, &out); err != nil || !bytes.Equal(out.Bytes(), raw) {
		t.Fatalf("send: %v", err)
	}
	for _, bad := range []string{"../x", "head-20260101-010101.tar.gz.age/../../.ssh/id", ".ssh/id_ed25519", "head-x.tar.gz.age"} {
		if err := headBackupSend(bad, &out); err == nil {
			t.Errorf("sent %q", bad)
		}
	}
	// The status lists the copies and what is not in them.
	out.Reset()
	if err := headBackupStatus(cli.Options{JSON: true}, &out); err != nil {
		t.Fatalf("status: %v", err)
	}
	var r HeadBackupReport
	json.Unmarshal(out.Bytes(), &r)
	if r.Recipient != testRecipient || r.RootParts == "" || len(r.Copies) != 3 || len(r.Not) == 0 || r.Schedule != "off" {
		t.Errorf("status: %+v", r)
	}
}

func TestHeadBackupStatusSaysWhatIsMissing(t *testing.T) {
	headHome(t)
	var out bytes.Buffer
	err := headBackupStatus(cli.Options{JSON: true}, &out)
	var r HeadBackupReport
	json.Unmarshal(out.Bytes(), &r)
	if !errors.Is(err, cli.ErrFound) || r.Recipient != "" || len(r.Findings) != 2 || !strings.Contains(r.Findings[0], "--backup-to") {
		t.Errorf("%v %+v", err, r)
	}
	// A recipient that is not one is not used.
	os.WriteFile(headBackupRecipient, []byte("age1short\n"), 0o644)
	if readRecipient() != "" {
		t.Error("a bad recipient was read")
	}
	if _, err := headBackupJob("/h"); err == nil {
		t.Error("a schedule without a recipient")
	}
}

// a fake head for the pull: it lists its copies and sends one.
func fakeHead(t *testing.T, body []byte, list func(*HeadBackupReport)) *[][]string {
	t.Helper()
	var calls [][]string
	old := reachCapture
	t.Cleanup(func() { reachCapture = old })
	reachCapture = func(f reachFleet, args []string, w io.Writer) error {
		calls = append(calls, args)
		switch strings.Join(args[:2], " ") + " " + args[2] {
		case "server backup --format":
			sum := sha256.Sum256(body)
			r := HeadBackupReport{Schema: headBackupSchema, Copies: []HeadBackupCopy{{Name: "head-20261117-023000.tar.gz.age", Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}}}
			if list != nil {
				list(&r)
			}
			json.NewEncoder(w).Encode(r)
			return cli.ErrFound // exit 4: the head had something to say, its list stands
		case "server backup send":
			w.Write(body)
			return nil
		}
		return fmt.Errorf("unexpected %v", args)
	}
	return &calls
}

func TestPullTakesTheNewestCopyChecked(t *testing.T) {
	home := t.TempDir()
	f := reachFleet{Name: "acme", Devices: []reachDevice{{Name: "vps"}}}
	body := []byte(fakeAgeHeader + "secret bytes")
	calls := fakeHead(t, body, nil)
	var out bytes.Buffer
	if err := pullFrom(cli.Options{}, f, home, &out); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v", err)
	}
	if err := pullFrom(cli.Options{Yes: true, JSON: true}, f, home, &out); err != nil {
		t.Fatal(err)
	}
	if got := (*calls)[len(*calls)-1]; strings.Join(got, " ") != "server backup send head-20261117-023000.tar.gz.age" {
		t.Errorf("asked %v", got)
	}
	dir := pulledDir(home, "acme")
	held := pulledCopies(dir)
	if len(held) != 1 || held[0].Name != "head-"+time.Now().Format("2006-01-02")+".tar.gz.age" {
		t.Fatalf("held %+v", held)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, held[0].Name)); !bytes.Equal(raw, body) {
		t.Error("the copy differs")
	}
	// Again: the same copy is held already, nothing is taken.
	out.Reset()
	n := len(*calls)
	if err := pullFrom(cli.Options{Yes: true, JSON: true}, f, home, &out); err != nil || !strings.Contains(out.String(), `"already_held": true`) || len(*calls) != n+1 {
		t.Errorf("twice: %v %s", err, out.String())
	}
	// A copy the head lists wrongly, or that is no age file: nothing kept.
	for name, tc := range map[string]struct {
		body []byte
		list func(*HeadBackupReport)
	}{
		"size":     {[]byte(fakeAgeHeader + "other"), func(r *HeadBackupReport) { r.Copies[0].Size++ }},
		"checksum": {[]byte(fakeAgeHeader + "other"), func(r *HeadBackupReport) { r.Copies[0].SHA256 = strings.Repeat("0", 64) }},
		"plain":    {[]byte("a plain tar, not encrypted"), nil},
		"path":     {[]byte(fakeAgeHeader + "x"), func(r *HeadBackupReport) { r.Copies[0].Name = "../../.ssh/authorized_keys" }},
		"schema":   {[]byte(fakeAgeHeader + "x"), func(r *HeadBackupReport) { r.Schema = "other" }},
	} {
		fakeHead(t, tc.body, tc.list)
		if err := pullFrom(cli.Options{Yes: true}, f, home, &out); err == nil {
			t.Errorf("%s: kept", name)
		}
		if len(pulledCopies(dir)) != 1 {
			t.Errorf("%s: a copy was added", name)
		}
		if _, err := os.Stat(filepath.Join(dir, ".pull.part")); err == nil {
			t.Errorf("%s: the part was left", name)
		}
	}
}

func TestPrunePulledKeepsSevenAndOneAMonth(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	for d := now.AddDate(0, -15, 0); !d.After(now); d = d.AddDate(0, 0, 3) {
		name := "head-" + d.Format("2006-01-02") + ".tar.gz.age"
		os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "head-2026-11-17.tar.gz.age"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "head-2026-11-17-2.tar.gz.age"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "mine.txt"), []byte("x"), 0o600)
	prunePulled(dir, now)
	held := pulledCopies(dir)
	if held[0].Name != "head-2026-11-17-2.tar.gz.age" || held[1].Name != "head-2026-11-17.tar.gz.age" {
		t.Errorf("newest first: %v %v", held[0].Name, held[1].Name)
	}
	months := map[string]int{}
	for _, h := range held[7:] {
		months[h.Name[5:12]]++
	}
	for m, n := range months {
		if n != 1 || m < "2025-11" {
			t.Errorf("month %s: %d kept", m, n)
		}
	}
	if len(months) < 11 || len(held) > 7+13 {
		t.Errorf("kept %d (%v)", len(held), months)
	}
	if _, err := os.Stat(filepath.Join(dir, "mine.txt")); err != nil {
		t.Error("a file that is not a copy was removed")
	}
	if got := freePulledName(dir, now); got != "head-2026-11-17-3.tar.gz.age" {
		t.Errorf("free name %s", got)
	}
}

func TestPullTaskStartsLmiceItself(t *testing.T) {
	x := pullTaskXML("S-1-5-21-1", `C:\Users\a&b\lmice.exe`, "2026-11-17T08:00:00", pullTaskArgs())
	for _, want := range []string{"<StartWhenAvailable>true</StartWhenAvailable>", "<RunLevel>LeastPrivilege</RunLevel>", "<LogonTrigger>", "<UserId>S-1-5-21-1</UserId>", `<Command>C:\Users\a&amp;b\lmicew.exe</Command>`, `<Arguments>server backup pull --yes</Arguments>`, "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(x, ".ps1") || strings.Contains(x, "powershell") || strings.Contains(x, "HighestAvailable") {
		t.Error("the task runs a script or with the highest rights")
	}
	if !strings.HasPrefix(pullTaskName, `\LinuxMice\`) {
		t.Error("the task is outside lmice's folder (uninstall removes that folder)")
	}
}

func TestPullTaskNamesItsFleet(t *testing.T) {
	// A machine of several fleets refuses a command that names none, so the
	// task names the reached fleet it was set up for.
	chosenFleet = &machineFleet{Name: "acmefleet", Reach: &reachFleet{}}
	defer func() { chosenFleet = nil }()
	if got := pullTaskArgs(); got != "server backup pull --in acmefleet --yes" {
		t.Errorf("args %q", got)
	}
	x := pullTaskXML("S-1-5-21-1", `C:\lmice.exe`, "2026-11-17T08:00:00", pullTaskArgs())
	if !strings.Contains(x, "<Arguments>server backup pull --in acmefleet --yes</Arguments>") {
		t.Error("the task does not name its fleet")
	}
	chosenFleet = nil
	if got := pullTaskArgs(); got != "server backup pull --yes" {
		t.Errorf("args with one fleet %q", got)
	}
}

func TestPullRunsAtThisKeyboard(t *testing.T) {
	pull := cli.Options{Rest: []string{"backup", "pull"}}
	if reachWanted("server", pull) && platform.GoOnly() {
		t.Error("the pull is passed to the fleet")
	}
	if !fleetHere("server", pull) || fleetHere("server", cli.Options{Rest: []string{"backup"}}) {
		t.Error("fleetHere")
	}
	if err := onGoOnly("server", pull); err != nil {
		t.Error(err)
	}
	var out bytes.Buffer
	if err := runServer(cli.Options{Rest: []string{"backup"}, Devices: []string{"some-other-device"}}, &out); err == nil {
		t.Error("server backup -d another device ran")
	}
}

func TestCheckAgeFile(t *testing.T) {
	dir := t.TempDir()
	for body, ok := range map[string]bool{
		fakeAgeHeader + "x": true,
		"age-encryption.org/v1\n-> mlkem768x25519 abc\nAAAA\n--- mac\nx": true,
		"age-encryption.org/v1\n-> scrypt abc 18\nAAAA\n--- mac\nx":      false,
		"tar data": false,
		"":         false,
	} {
		p := filepath.Join(dir, "f")
		os.WriteFile(p, []byte(body), 0o600)
		if err := checkAgeFile(p); (err == nil) != ok {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// The daily pull runs with nobody to type a passphrase: a reach key with
// one is usable only from an ssh-agent, and pull schedule on says so
// (a reach key made with a passphrase).
func TestThePullSaysWhenItsKeyNeedsAPassphrase(t *testing.T) {
	keygen, err := reachSiteProgram("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen here")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	// Windows' OpenSSH refuses a private key that other accounts reach, and
	// TEMP may let a group in (a coding agent's sandbox users): the folder
	// is closed to all but this account and SYSTEM, as a reach key's is.
	if runtime.GOOS == "windows" {
		me, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v %s", err, out)
		}
	}
	open, locked := filepath.Join(dir, "open"), filepath.Join(dir, "locked")
	for key, pass := range map[string]string{open: "", locked: "drill-pass"} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", pass, "-f", key).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	if why := reachKeyUnattended(open); why != "" {
		t.Fatalf("a key without a passphrase: %q", why)
	}
	if why := reachKeyUnattended(locked); !strings.Contains(why, "passphrase") || !strings.Contains(why, locked) {
		t.Fatalf("a key with a passphrase and no agent: %q", why)
	}
}

// A full disk: age dies of a broken pipe; the error names the full disk,
// no part of tonight's copy is left and the older copies stay (not only
// "age: signal: broken pipe").
func TestHeadBackupOnAFullDiskSaysSo(t *testing.T) {
	home := headHome(t)
	os.WriteFile(headBackupRecipient, []byte(testRecipient+"\n"), 0o644)
	os.WriteFile(headRootParts, []byte("ROOT PARTS"), 0o640)
	dir := headBackupDir(home)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "head-20260101-010101.tar.gz.age"), []byte("old"), 0o600)
	oldAge, oldFree := ageEncryptStream, backupFreeBytes
	t.Cleanup(func() { ageEncryptStream, backupFreeBytes = oldAge, oldFree })
	ageEncryptStream = func(string, io.Writer, func(io.Writer) ([]string, error)) ([]string, error) {
		return nil, errors.New("age: signal: broken pipe")
	}
	backupFreeBytes = func(string) (int64, error) { return 0, nil }
	err := headBackupMake(cli.Options{Yes: true}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "is full (0 B free)") || !strings.Contains(err.Error(), "the older copies stay") {
		t.Fatalf("full disk: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "head-20260101-010101.tar.gz.age" {
		t.Fatalf("left in %s: %v", dir, entries)
	}
	// Space left: the error as it was.
	backupFreeBytes = func(string) (int64, error) { return 5 << 30, nil }
	if err := headBackupMake(cli.Options{Yes: true}, io.Discard); err == nil || strings.Contains(err.Error(), "full") {
		t.Fatalf("not full: %v", err)
	}
}

// A copy made while the clock ran a year ahead is named in the future: it is
// listed last, so a pull takes the real newest and the keep drops it first.
func TestHeadCopiesPutAFutureNameLast(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"head-20271225-002816.tar.gz.age", "head-20261118-034100.tar.gz.age", "head-20261120-034100.tar.gz.age", "head-20261119-034100.tar.gz.age"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer func(f func() time.Time) { backupNow = f }(backupNow)
	backupNow = func() time.Time { return time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC) }
	c := headCopies(dir)
	if c[0].Name != "head-20261120-034100.tar.gz.age" || c[len(c)-1].Name != "head-20271225-002816.tar.gz.age" {
		t.Fatalf("order: %+v", c)
	}
	if c[headBackupKeep].Name != "head-20271225-002816.tar.gz.age" {
		t.Fatalf("the keep would drop a real copy: %+v", c)
	}
}
