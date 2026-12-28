package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func TestFilesParsesGNUBSDAndWindowsListings(t *testing.T) {
	gnu := "/home/user\ndirectory/4096/1700000000/Documents\nregular file/12/1700000001/a b.txt\nregular empty file/0/1/.env\n"
	listing, err := filesParseListing("homeserver", gnu, false)
	if err != nil {
		t.Fatal(err)
	}
	if listing.Path != "/home/user" || listing.Parent == nil || *listing.Parent != "/home" {
		t.Fatalf("unexpected header: %+v", listing)
	}
	if listing.Entries[0].Name != "Documents" || !listing.Entries[0].Folder {
		t.Fatalf("expected Documents folder first: %+v", listing.Entries[0])
	}
	if listing.Entries[2].Path != "/home/user/a b.txt" || listing.Entries[2].Bytes != 12 {
		t.Fatalf("unexpected entry: %+v", listing.Entries[2])
	}

	bsd := "/Users/user\nDirectory/96/1/Desktop\nRegular File/5/2/notes.md\n"
	bl, err := filesParseListing("macbox", bsd, false)
	if err != nil || !bl.Entries[0].Folder || bl.Entries[1].Folder {
		t.Fatalf("bsd listing: %+v err=%v", bl, err)
	}

	win := "C:\\Users\\Jane\r\ndirectory/0/1/Documents\r\nfile/10/2/x.txt\r\n"
	wl, err := filesParseListing("tvpc", win, true)
	if err != nil {
		t.Fatal(err)
	}
	if wl.Path != "C:/Users/Jane" || wl.Parent == nil || *wl.Parent != "C:/Users" || wl.Entries[1].Path != "C:/Users/Jane/x.txt" {
		t.Fatalf("windows listing: %+v", wl)
	}
	if p := filesParent("C:/Users", true); p == nil || *p != "C:/" {
		t.Fatalf("windows parent: %v", p)
	}
	if p := filesParent("/", false); p != nil {
		t.Fatalf("root parent: %v", *p)
	}
}

func TestFilesFreeNamesAndPaths(t *testing.T) {
	if got := filesNumbered("report.pdf", 2, false); got != "report (2).pdf" {
		t.Fatalf("got %q", got)
	}
	if got := filesNumbered(".env", 2, false); got != ".env (2)" {
		t.Fatalf("got %q", got)
	}
	if got := filesNumbered("photos.2026", 3, true); got != "photos.2026 (3)" {
		t.Fatalf("got %q", got)
	}
	for _, good := range []string{"~/Desktop/a", "/tmp", "C:/Users"} {
		if err := filesCheckPath(good); err != nil {
			t.Errorf("%s rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"Desktop", "~/a/../b", "~/bad\nname"} {
		if err := filesCheckPath(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if got := filesPowerShellPath("~"); got != "$HOME" {
		t.Fatalf("got %q", got)
	}
	if got := filesPowerShellPath("~/it's"); got != "(Join-Path $HOME 'it''s')" {
		t.Fatalf("got %q", got)
	}
}

func TestFilesOntoLocalAndPlan(t *testing.T) {
	local := []string{"laptop"}
	if onto, refused := filesOntoLocal("server", "sparebox", "laptop", local); onto != "laptop" || refused != "" {
		t.Fatalf("got onto=%q refused=%q", onto, refused)
	}
	if onto, refused := filesOntoLocal("server", "laptop", "sparebox", local); onto != "" || refused == "" {
		t.Fatalf("expected refusal, got onto=%q refused=%q", onto, refused)
	}
	if onto, refused := filesOntoLocal("laptop", "sparebox", "server", local); onto != "" || refused == "" {
		t.Fatalf("expected refusal on local device, got onto=%q refused=%q", onto, refused)
	}

	plan, err := filesPlanFrom("server", "~/reports", "laptop", "~/Downloads/reports", "abs=/home/u/reports\nfolder=1\nfile=2048\tb.pdf\nfile=10\ta.txt\n")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Count != 2 || plan.TotalBytes != 2058 || !plan.Folder || plan.FromPath != "/home/u/reports" || plan.Files[0].Path != "a.txt" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if !strings.Contains(textFilesCopyPlan(plan), "Copy onto laptop:~/Downloads/reports") {
		t.Fatalf("unexpected plan text: %s", textFilesCopyPlan(plan))
	}
	if !strings.HasPrefix(filesCopyQuestion(plan), "Copy these 2 file(s)") {
		t.Fatalf("unexpected question: %s", filesCopyQuestion(plan))
	}
	if _, err := filesPlanFrom("server", "~/x", "laptop", "~/x", "error=~/x is not there\n"); err == nil {
		t.Fatal("expected error from plan_from")
	}
}

func TestRunFilesCopyDryRunAndOntoLocalPlan(t *testing.T) {
	oldInv, oldShell, oldSCP := filesLoadInventory, filesRunShell, filesRunSCP
	t.Cleanup(func() { filesLoadInventory, filesRunShell, filesRunSCP = oldInv, oldShell, oldSCP })

	filesLoadInventory = func(string) (fleetInventory, error) {
		return fleetInventory{
			ThisDevice: "server",
			Devices: []fleetDevice{
				{ID: "server", Target: "u@server"},
				{ID: "sparebox", Target: "u@sparebox"},
				{ID: "laptop", Target: "u@laptop"},
			},
			Machines: []listMachine{
				{ID: "server", Kind: "device", SSH: []string{"ssh", "u@server"}},
				{ID: "sparebox", Kind: "device", SSH: []string{"ssh", "u@sparebox"}},
				{ID: "laptop", Kind: "device", SSH: []string{"ssh", "u@laptop"}, Data: dataLocal},
			},
		}, nil
	}
	filesRunShell = func(m Machine, _, script string, _ bool, _ time.Duration) (bool, string, string, error) {
		if m.ID == "laptop" && strings.Contains(script, "free=") {
			return true, "free=report.pdf\n", "", nil
		}
		if strings.Contains(script, "folder=1") {
			return true, "abs=/home/u/report.pdf\nfolder=0\nfile=123\treport.pdf\n", "", nil
		}
		return true, "/home/u\nregular file/123/1700000000/report.pdf\n", "", nil
	}
	filesRunSCP = func(fleetInventory, string, string, string, bool) error {
		return errors.New("should not call scp in dry-run")
	}

	var buf bytes.Buffer
	_, opts, err := cli.Parse([]string{"--dry-run", "-o", "json", "files", "copy", "server:~/report.pdf", "laptop:~/Downloads"})
	if err != nil {
		t.Fatal(err)
	}
	err = runFiles(opts, &buf)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("expected ErrPlanned, got %v", err)
	}
	var plan FilesCopyPlan
	if err := json.Unmarshal(buf.Bytes(), &plan); err != nil {
		t.Fatalf("invalid plan json %q: %v", buf.String(), err)
	}
	if plan.SchemaVersion != copyPlanSchema || plan.ToPath != "~/Downloads/report.pdf" || plan.Count != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	buf.Reset()
	_, dryOpts, err := cli.Parse([]string{"--dry-run", "-o", "json", "files", "copy", "server:~/report.pdf", "sparebox:~/Downloads"})
	if err != nil {
		t.Fatal(err)
	}
	if err := runFiles(dryOpts, &buf); err != nil {
		t.Fatal(err)
	}
	var rep FilesCopyReport
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatalf("invalid copy json %q: %v", buf.String(), err)
	}
	if rep.Schema != filesSchema || rep.Executed || rep.Copied || rep.ToPath != "/home/u/report (2).pdf" {
		t.Fatalf("unexpected copy report: %+v", rep)
	}
}
