package main

import (
	"cmp"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dotnetWorld is newFixWorld with a Windows PC (pc), Microsoft's release
// metadata of the test's own and the PC's answers: fixRun is replaced, so
// nothing reaches a machine, and the metadata server is the test's.
type dotnetWorld struct {
	*fixWorld
	admin string
	// look: the processes the PC's read-only look names (uses= and
	// unread= lines); answer: what the applied script says.
	look    string
	answer  string
	scripts []string
	asked   map[string]int
}

// fakeHash is the SHA-512 the test's metadata names for a file.
func fakeHash(name, version string) string {
	h := sha512.Sum512([]byte(name + version))
	return hex.EncodeToString(h[:])
}

func dotnetMetaFor(channel, phase, latest string, extra ...string) string {
	release := func(v string) string {
		files := func(dir, prefix string) string {
			var out []string
			for _, arch := range []string{"x64", "x86", "arm64"} {
				name := prefix + "-win-" + arch + ".exe"
				out = append(out, fmt.Sprintf(`{"name": %q, "rid": "win-%s", "url": "https://builds.dotnet.microsoft.com/dotnet/%s/%s/%s-%s-win-%s.exe", "hash": %q}`, name, arch, dir, v, prefix, v, arch, strings.ToUpper(fakeHash(name, v))))
			}
			out = append(out, fmt.Sprintf(`{"name": "%s-win-x64.zip", "rid": "win-x64", "url": "https://builds.dotnet.microsoft.com/x.zip", "hash": "00"}`, prefix))
			return strings.Join(out, ",")
		}
		return fmt.Sprintf(`{"release-version": %q, "runtime": {"version": %q, "files": [%s]}, "aspnetcore-runtime": {"version": %q, "files": [%s]}, "windowsdesktop": {"version": %q, "files": [%s]}}`,
			v, v, files("Runtime", "dotnet-runtime"), v, files("aspnetcore/Runtime", "aspnetcore-runtime"), v, files("WindowsDesktop", "windowsdesktop-runtime"))
	}
	releases := []string{release(latest)}
	for _, v := range extra {
		releases = append(releases, release(v))
	}
	return fmt.Sprintf(`{"channel-version": %q, "latest-runtime": %q, "support-phase": %q, "eol-date": "2026-11-10", "releases": [%s]}`, channel, latest, phase, strings.Join(releases, ","))
}

func newDotnetWorld(t *testing.T, metadata map[string]string) *dotnetWorld {
	w := &dotnetWorld{fixWorld: newFixWorld(t), admin: "yes", asked: map[string]int{}}
	oldRun, oldMeta := fixRun, dotnetMetaAPI
	t.Cleanup(func() { fixRun, dotnetMetaAPI = oldRun, oldMeta })
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.asked[r.URL.Path]++
		for mm, body := range metadata {
			if r.URL.Path == "/"+mm+"/releases.json" {
				fmt.Fprint(rw, body)
				return
			}
		}
		http.NotFound(rw, r)
	}))
	t.Cleanup(srv.Close)
	dotnetMetaAPI = srv.URL
	fixTargets = func(cli.Options) (string, []Machine, error) {
		return "box", []Machine{{ID: "box"}, {ID: "pc", Windows: true}}, nil
	}
	fixRun = func(m Machine, this, script string, _ time.Duration) (string, error) {
		if m.ID != "pc" || !m.Windows {
			t.Fatalf("a script reached %s", m.ID)
		}
		w.scripts = append(w.scripts, script)
		if strings.Contains(script, "$apply = $true") {
			return "admin=" + w.admin + "\n" + w.answer, nil
		}
		return "admin=" + w.admin + "\n" + w.look + "runtime=Microsoft.AspNetCore.App 8.0.14 [C:\\Program Files (x86)\\dotnet\\shared\\Microsoft.AspNetCore.App]\ndone=ok\n", nil
	}
	return w
}

const x86Shared = `C:\Program Files (x86)\dotnet\shared`
const x64Shared = `C:\Program Files\dotnet\shared`

func dotnetFinding(product, arch, version, fixed, adv, place string) DepsFinding {
	return DepsFinding{Rule: "vulnerability", Severity: "critical", Ecosystem: "NuGet", Package: "Microsoft." + product + ".App.Runtime.win-" + arch, Version: version, Fixed: fixed, Advisory: adv, Advisories: []string{adv}, Where: []string{"dotnet-runtime: " + place}}
}

func pcDeps(findings []DepsFinding, runtimes ...string) DepsDevice {
	d := DepsDevice{Device: "pc", Status: "ok", User: "alex", Findings: findings}
	bySource := map[string][][2]string{}
	for _, r := range runtimes {
		place, pkg, _ := strings.Cut(r, "|")
		name, version, _ := strings.Cut(pkg, "|")
		bySource[place] = append(bySource[place], [2]string{name, version})
	}
	for place, pkgs := range bySource {
		d.Sources = append(d.Sources, DepsSource{Kind: "dotnet-runtime", Path: place, Ecosystem: "NuGet", Packages: len(pkgs), pkgs: pkgs})
	}
	return d
}

// A PC's critical: ASP.NET Core's x86 runtime 8.0.14, fixed
// in 8.0.34, on a .NET past its end of life. The plan names the file, its
// address and its check, and runs nothing on the PC but the look; -y
// downloads, checks and installs, records it, and reads the PC again.
func TestDepsFixMovesAWindowsPCsDotnetRuntimeOn(t *testing.T) {
	w := newDotnetWorld(t, map[string]string{"8.0": dotnetMetaFor("8.0", "eol", "8.0.34", "8.0.33")})
	asp := dotnetFinding("AspNetCore", "x86", "8.0.14", "8.0.34", "GHSA-asp", x86Shared)
	w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{asp}, x86Shared+"|Microsoft.AspNetCore.App.Runtime.win-x86|8.0.14", x86Shared+"|Microsoft.NETCore.App.Runtime.win-x86|8.0.14")}}
	w.after = DepsReport{Devices: []DepsDevice{pcDeps(nil)}}
	// Microsoft's hash read in either case, passed on in lower case.
	hash := fakeHash("aspnetcore-runtime-win-x86.exe", "8.0.34")
	out, err := w.run("-n")
	url := "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/8.0.34/aspnetcore-runtime-8.0.34-win-x86.exe"
	for _, want := range []string{
		"[apply] the .NET runtimes on pc, by Microsoft's installer of the same major.minor's newest patch: Microsoft.AspNetCore.App.Runtime.win-x86 8.0.14 to 8.0.34",
		"file: aspnetcore-runtime-win-x86.exe 8.0.34, for Microsoft.AspNetCore.App.Runtime.win-x86 8.0.14 to 8.0.34",
		"from " + url, "checked: SHA-512 " + hash, "O=Microsoft Corporation",
		`%ProgramData%\LinuxMice\dotnet-fix-` + fixToday(), "/install /quiet /norestart",
		".NET 8.0 is past its end of life (Microsoft's support-phase eol, since 2026-11-10): its last patch, 8.0.34, fixes these advisories, but no later patch will come",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}
	if err != cli.ErrPlanned || len(w.scripts) != 1 || !strings.Contains(w.scripts[0], "$apply = $false") {
		t.Fatalf("%v: the plan ran %d script(s)", err, len(w.scripts))
	}
	// The JSON names each file with its check.
	w.reads, w.scripts = 0, nil
	raw, _ := w.run("-n", "-o=json")
	var report FixReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if f := report.Devices[0].Steps[0].Files; len(f) != 1 || f[0].URL != url || f[0].SHA512 != hash || f[0].Version != "8.0.34" {
		t.Fatalf("%+v", report.Devices[0].Steps[0])
	}

	w.reads, w.scripts = 0, nil
	w.answer = "dir=C:\\ProgramData\\LinuxMice\\dotnet-fix-" + fixToday() + "\nchecked=aspnetcore-runtime-win-x86.exe|CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US\ninstalled=aspnetcore-runtime-win-x86.exe|0\nruntime=Microsoft.AspNetCore.App 8.0.34 [C:\\Program Files (x86)\\dotnet\\shared\\Microsoft.AspNetCore.App]\ndone=ok\n"
	out, err = w.run("-y")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	apply := w.scripts[len(w.scripts)-1]
	if !strings.Contains(apply, "$apply = $true") || !strings.Contains(apply, "aspnetcore-runtime-win-x86.exe|"+url+"|"+hash) || strings.Contains(apply, "# lmice deps fix") {
		t.Fatalf("the PC got:\n%s", apply)
	}
	for _, want := range []string{"done: installed: aspnetcore-runtime-win-x86.exe (exit 0)", "the PC lists now: Microsoft.AspNetCore.App 8.0.34", "dotnet-runtime: " + x86Shared + ": fixed"} {
		if !strings.Contains(out, want) {
			t.Errorf("-y does not say %q:\n%s", want, out)
		}
	}
	if len(w.tweaks) != 1 || !strings.Contains(w.tweaks[0], "pc deps-fix-dotnet-runtimes | the .NET runtimes moved on by Microsoft's installers") || !strings.Contains(w.tweaks[0], "before: Microsoft.AspNetCore.App.Runtime.win-x86 8.0.14") || !strings.Contains(w.tweaks[0], "the fleet's rule") {
		t.Errorf("tweaks: %q", w.tweaks)
	}
	if len(w.recorded) != 1 || !strings.HasPrefix(w.recorded[0], "deps.fix pc ") {
		t.Errorf("change log: %q", w.recorded)
	}
	if _, err := os.Stat(fixStamp()); err != nil {
		t.Errorf("Attention's stamp: %v", err)
	}
	if w.asked["/8.0/releases.json"] != 3 {
		t.Errorf("the metadata was asked %d times for three runs", w.asked["/8.0/releases.json"])
	}

	// An installer's 3010 is a follow-up: the old patch still read is
	// still there with it, and read fixed it is fixed with a follow-up,
	// never fully done.
	w.reads, w.scripts, w.tweaks = 0, nil, nil
	w.answer = strings.Replace(w.answer, "|0\n", "|3010\nunread=0|\nrestart=wanted|\n", 1)
	w.after = w.before
	out, err = w.run("-y")
	if err != cli.ErrFound || !strings.Contains(out, "follow-up: restart the PC: an installer wants it to finish (exit 3010: aspnetcore-runtime-win-x86.exe)") || !strings.Contains(out, ": still there (Microsoft.AspNetCore.App.Runtime.win-x86 8.0.14 is read there; restart the PC: an installer wants") {
		t.Fatalf("%v\n%s", err, out)
	}
	w.reads, w.scripts, w.tweaks = 0, nil, nil
	w.after = DepsReport{Devices: []DepsDevice{pcDeps(nil)}}
	out, err = w.run("-y")
	if err != cli.ErrFound || !strings.Contains(out, ": fixed, follow-up (restart the PC: an installer wants it to finish") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A crash seen once: an installer removed .NET 10.0.10's folder while a
// Windows service started before it kept running on it, and its shutdown
// failed to load netstandard from there. The plan names, from the PC's
// read of each process's modules, the services the step restarts and the
// programs that will want a restart (only what runs on a patch this step's
// installer replaces); -y restarts each stranded service, names any other
// program for the PC's restart and never as fully done, counts what could
// not be read, and records what it restarted.
func TestDepsFixRestartsWhatRanOnARemovedRuntime(t *testing.T) {
	look := strings.Join([]string{
		`uses=IntelGraphicsSoftware.Service|6456|Microsoft.NETCore.App|10.0.10|C:\Program Files\dotnet\shared|IntelGraphicsSoftwareService`,
		`uses=IntelGraphicsSoftware.Service|6456|Microsoft.WindowsDesktop.App|10.0.10|C:\Program Files\dotnet\shared|IntelGraphicsSoftwareService`,
		`uses=Notes|300|Microsoft.WindowsDesktop.App|10.0.8|c:\program files\dotnet\shared|`,
		// Not on a patch this installer replaces: the new one, another
		// major.minor, a framework it does not install, the 32-bit folder.
		`uses=Fresh|301|Microsoft.NETCore.App|10.0.15|C:\Program Files\dotnet\shared|`,
		`uses=Older|302|Microsoft.NETCore.App|8.0.20|C:\Program Files\dotnet\shared|`,
		`uses=Web|303|Microsoft.AspNetCore.App|10.0.10|C:\Program Files\dotnet\shared|WebSvc`,
		`uses=Thirty|304|Microsoft.NETCore.App|10.0.10|C:\Program Files (x86)\dotnet\shared|`,
		"unread=3|csrss, csrss, MsMpEng", "",
	}, "\n")
	world := func() *dotnetWorld {
		w := newDotnetWorld(t, map[string]string{"10.0": dotnetMetaFor("10.0", "active", "10.0.15")})
		w.look = look
		w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{dotnetFinding("NETCore", "x64", "10.0.10", "10.0.14", "GHSA-ten", x64Shared)},
			x64Shared+"|Microsoft.NETCore.App.Runtime.win-x64|10.0.10", x64Shared+"|Microsoft.WindowsDesktop.App.Runtime.win-x64|10.0.10")}}
		w.after = DepsReport{Devices: []DepsDevice{pcDeps(nil)}}
		return w
	}
	w := world()
	out, err := w.run("-n")
	for _, want := range []string{
		"file: windowsdesktop-runtime-win-x64.exe 10.0.15",
		"then each Windows service still running on a runtime folder the installers removed is restarted (Restart-Service) and checked running, and any other program on one is named for a restart of the PC, never stopped",
		"restarts: the service IntelGraphicsSoftwareService, IntelGraphicsSoftware.Service (pid 6456), on Microsoft.NETCore.App 10.0.10 and Microsoft.WindowsDesktop.App 10.0.10, a patch the step replaces",
		"wants a restart: Notes (pid 300), on Microsoft.WindowsDesktop.App 10.0.8, a patch the step replaces: a program lmice never stops, so the PC restarted, or it closed and opened again, before the next shutdown",
		"unread: 3 process(es) whose modules could not be read (a protected process, or one that ended while it was read), so whether they run on such a folder is not known: csrss, MsMpEng",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"Fresh", "Older", "Web", "Thirty", "follow-up:"} {
		if strings.Contains(out, not) {
			t.Errorf("the plan names %s:\n%s", not, out)
		}
	}
	if err != cli.ErrPlanned {
		t.Fatalf("%v", err)
	}
	w.reads, w.scripts = 0, nil
	raw, _ := w.run("-n", "-o=json")
	var plan FixReport
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if ps := plan.Devices[0].Steps[0].Processes; ps == nil || len(ps.Running) != 3 || ps.Running[0].Services[0] != "IntelGraphicsSoftwareService" || ps.Running[0].PID != 6456 || !ps.RestartWanted || len(ps.Programs) != 1 || ps.Programs[0] != "Notes" || ps.Unread != 3 || len(ps.UnreadNames) != 2 {
		t.Fatalf("%s", raw)
	}

	// An administrator's plan: the restarts are theirs too.
	w = world()
	w.admin = "no"
	if out, _ := w.run("-n"); !strings.Contains(out, "then restarts each service named below (Restart-Service) and restarts the PC, or closes and reopens each program named, before its next shutdown") || !strings.Contains(out, "restarts: the service IntelGraphicsSoftwareService") {
		t.Errorf("an administrator's plan:\n%s", out)
	}

	// -y: the service restarted and running, a program left on 10.0.8: done
	// with a follow-up that says exactly what to do, never fully done.
	w = world()
	head := "dir=C:\\d\nchecked=windowsdesktop-runtime-win-x64.exe|CN=.NET, O=Microsoft Corporation\nunread=3|csrss, csrss, MsMpEng\ninstalled=windowsdesktop-runtime-win-x64.exe|0\n"
	tail := "runtime=Microsoft.NETCore.App 10.0.15 [C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App]\ndone=ok\n"
	stranded := "stranded=IntelGraphicsSoftware.Service|6456|Microsoft.NETCore.App|10.0.10\nstranded=IntelGraphicsSoftware.Service|6456|Microsoft.WindowsDesktop.App|10.0.10\nstranded=Notes|300|Microsoft.WindowsDesktop.App|10.0.8\n"
	w.reads, w.scripts = 0, nil
	w.answer = head + stranded + "restarted=IntelGraphicsSoftwareService|ok\nrestart=wanted|Notes\n" + tail
	out, err = w.run("-y")
	followUp := "restart the PC before shutting down, or close and reopen: Notes; they still run on .NET 10.0.8, whose folder this fix removed"
	for _, want := range []string{
		"done: installed: windowsdesktop-runtime-win-x64.exe (exit 0); restarted, as each ran on a runtime folder the installers removed, and running again: IntelGraphicsSoftwareService; 3 process(es) whose modules could not be read",
		"stranded: IntelGraphicsSoftware.Service (pid 6456), on Microsoft.NETCore.App 10.0.10 and Microsoft.WindowsDesktop.App 10.0.10, whose folder the installers removed",
		"stranded: Notes (pid 300), on Microsoft.WindowsDesktop.App 10.0.8",
		"restarted: IntelGraphicsSoftwareService: ok",
		"follow-up: " + followUp,
		"in dotnet-runtime: " + x64Shared + ": fixed, follow-up (" + followUp + ")",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("-y does not say %q:\n%s", want, out)
		}
	}
	if err != cli.ErrFound {
		t.Errorf("a step with a follow-up ended %v, not exit 4", err)
	}
	if len(w.tweaks) != 1 || !strings.Contains(w.tweaks[0], "restarted, as each ran on a runtime folder the installers removed, and running again: IntelGraphicsSoftwareService") {
		t.Errorf("tweaks: %q", w.tweaks)
	}
	if len(w.recorded) != 1 || !strings.Contains(w.recorded[0], "running again: IntelGraphicsSoftwareService; a follow-up: "+followUp) {
		t.Errorf("change log: %q", w.recorded)
	}
	w.reads, w.scripts = 0, nil
	raw, err = w.run("-y", "-o=json")
	var applied FixReport
	if jerr := json.Unmarshal([]byte(raw), &applied); jerr != nil || err != cli.ErrFound {
		t.Fatalf("%v %v\n%s", err, jerr, raw)
	}
	st := applied.Devices[0].Steps[0]
	if ps := st.Processes; st.FollowUp != followUp || ps == nil || len(ps.Running) != 0 || len(ps.Stranded) != 3 || ps.Stranded[2].Version != "10.0.8" || len(ps.Restarted) != 1 || ps.Restarted[0] != (FixRestart{Service: "IntelGraphicsSoftwareService", Outcome: "ok"}) || !ps.RestartWanted || ps.Programs[0] != "Notes" || ps.Unread != 3 {
		t.Fatalf("%s", raw)
	}
	if r := applied.Devices[0].Results[0]; r.Outcome != "fixed, follow-up" || r.Detail != followUp {
		t.Fatalf("%+v", r)
	}

	// The service's restart failed: said, named, its follow-up the
	// person's, and nothing more tried.
	w = world()
	w.answer = head + stranded[:strings.Index(stranded, "stranded=Notes")] + "restarted=IntelGraphicsSoftwareService|failed Service 'IntelGraphicsSoftwareService' cannot be started\n" + tail
	out, err = w.run("-y")
	for _, want := range []string{
		"not restarted, though each ran on a runtime folder the installers removed: IntelGraphicsSoftwareService (Service 'IntelGraphicsSoftwareService' cannot be started)",
		"restarted: IntelGraphicsSoftwareService: failed (Service 'IntelGraphicsSoftwareService' cannot be started)",
		"follow-up: restart the service IntelGraphicsSoftwareService, or the PC, before shutting down (as an administrator: Restart-Service IntelGraphicsSoftwareService): it ran on a .NET folder this fix removed and lmice's restart failed (Service 'IntelGraphicsSoftwareService' cannot be started)",
		": fixed, follow-up (restart the service IntelGraphicsSoftwareService",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("a failed restart: no %q:\n%s", want, out)
		}
	}
	if err != cli.ErrFound || strings.Contains(out, "close and reopen") {
		t.Errorf("a failed restart: %v\n%s", err, out)
	}

	// Only the service, restarted: fully done. Nothing stranded at all: the
	// same, with what could not be read still counted.
	for name, answer := range map[string]string{
		"restarted": head + stranded[:strings.Index(stranded, "stranded=Notes")] + "restarted=IntelGraphicsSoftwareService|ok\n" + tail,
		"nothing":   head + tail,
	} {
		w = world()
		w.answer = answer
		out, err := w.run("-y")
		if err != nil || strings.Contains(out, "follow-up") || !strings.Contains(out, "in dotnet-runtime: "+x64Shared+": fixed\n") || !strings.Contains(out, "3 process(es) whose modules could not be read") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if (name == "nothing") == strings.Contains(out, "running again: IntelGraphicsSoftwareService") {
			t.Errorf("%s:\n%s", name, out)
		}
	}
}

// An x86 runtime's users are 32-bit processes, read by 32-bit PowerShell
// (as on a test PC: a driver assistant's two services on x86 .NET 8):
// its service restarted, its program named. When that read fails, its
// 32-bit processes are unread with the reason, and moving the x86 runtime
// on leaves the person a restart, never a step done as if they were fine.
func TestDepsFixReadsThe32BitProcesses(t *testing.T) {
	world := func(look string) *dotnetWorld {
		w := newDotnetWorld(t, map[string]string{"8.0": dotnetMetaFor("8.0", "active", "8.0.34")})
		w.look = look
		w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{dotnetFinding("NETCore", "x86", "8.0.33", "8.0.34", "GHSA-x86", x86Shared)}, x86Shared+"|Microsoft.NETCore.App.Runtime.win-x86|8.0.33")}}
		w.after = DepsReport{Devices: []DepsDevice{pcDeps(nil)}}
		return w
	}
	read := strings.Join([]string{
		`uses=DSAService|18880|Microsoft.NETCore.App|8.0.33|` + x86Shared + `|DSAService`,
		`uses=Tool32|5000|Microsoft.NETCore.App|8.0.33|` + x86Shared + `|`,
		"unread=1|csrss", "read32=ok|2", ""}, "\n")
	out, err := world(read).run("-n")
	for _, want := range []string{
		"file: dotnet-runtime-win-x86.exe 8.0.34",
		"restarts: the service DSAService, DSAService (pid 18880), on Microsoft.NETCore.App 8.0.33, a patch the step replaces",
		"wants a restart: Tool32 (pid 5000), on Microsoft.NETCore.App 8.0.33",
		"unread: 1 process(es) whose modules could not be read (a protected process, or one that ended while it was read), so whether they run on such a folder is not known: csrss",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}
	if err != cli.ErrPlanned || strings.Contains(out, "32-bit not read") {
		t.Fatalf("%v\n%s", err, out)
	}

	// -y: the 32-bit service restarted, the 32-bit program named.
	w := world(read)
	head := "dir=C:\\d\nchecked=dotnet-runtime-win-x86.exe|CN=.NET, O=Microsoft Corporation\n"
	tail := "runtime=Microsoft.NETCore.App 8.0.34 [C:\\Program Files (x86)\\dotnet\\shared\\Microsoft.NETCore.App]\ndone=ok\n"
	w.answer = head + "unread=1|csrss\nread32=ok|2\ninstalled=dotnet-runtime-win-x86.exe|0\nstranded=DSAService|18880|Microsoft.NETCore.App|8.0.33\nstranded=Tool32|5000|Microsoft.NETCore.App|8.0.33\nrestarted=DSAService|ok\nrestart=wanted|Tool32\n" + tail
	out, err = w.run("-y")
	followUp := "restart the PC before shutting down, or close and reopen: Tool32; they still run on .NET 8.0.33, whose folder this fix removed"
	for _, want := range []string{"restarted: DSAService: ok", "running again: DSAService", "follow-up: " + followUp} {
		if !strings.Contains(out, want) {
			t.Errorf("-y does not say %q:\n%s", want, out)
		}
	}
	if err != cli.ErrFound {
		t.Errorf("%v", err)
	}

	// The 32-bit read failed: its processes unread, with why, in the plan,
	// its JSON and the result, and a restart left to the person.
	why := "exit 1: Program 'powershell.exe' failed to run: This program is blocked by group policy"
	failed := "unread=3|csrss, DSAService, Tool32\nread32=failed|" + why + "|DSAService, Tool32\n"
	notRead := "32-bit not read: 32-bit PowerShell's read of the 32-bit processes failed (" + why + "), so whether these run on an x86 runtime folder is not known: DSAService, Tool32"
	w = world(failed)
	out, _ = w.run("-n")
	if !strings.Contains(out, notRead) || !strings.Contains(out, "unread: 3 process(es)") || strings.Contains(out, "restarts:") {
		t.Errorf("the plan:\n%s", out)
	}
	w.reads, w.scripts = 0, nil
	raw, _ := w.run("-n", "-o=json")
	var plan FixReport
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if ps := plan.Devices[0].Steps[0].Processes; ps == nil || ps.Read32 != "failed" || ps.Read32Why != why || strings.Join(ps.Unread32, ",") != "DSAService,Tool32" || ps.Unread != 3 {
		t.Fatalf("%s", raw)
	}
	w = world(failed)
	w.answer = head + failed + "installed=dotnet-runtime-win-x86.exe|0\n" + tail
	out, err = w.run("-y")
	followUp = "restart the PC before shutting down, or close and reopen: DSAService, Tool32; they are 32-bit and 32-bit PowerShell could not read them (" + why + "), so whether they run on the x86 .NET patch this fix replaced is not known"
	for _, want := range []string{notRead, "(among them the 32-bit DSAService, Tool32, as 32-bit PowerShell's read failed: " + why + ")", "follow-up: " + followUp, ": fixed, follow-up (" + followUp + ")"} {
		if !strings.Contains(out, want) {
			t.Errorf("a failed 32-bit read: no %q:\n%s", want, out)
		}
	}
	if err != cli.ErrFound {
		t.Errorf("a failed 32-bit read ended %v, not exit 4", err)
	}
	// An x64 runtime moved on: a 32-bit process cannot run on it, so the
	// failed read is said but leaves nothing to do.
	if f := dotnetFollowUp(&FixProcesses{Read32: "failed", Read32Why: why, Unread32: []string{"DSAService"}}, nil, false); f != "" {
		t.Errorf("x64: %q", f)
	}
	// Failed where no process was seen as 32-bit: said, nothing named.
	ps := &FixProcesses{Unread: 1, UnreadNames: []string{"csrss"}}
	dotnetUnread(ps, parseLook("read32=failed|no 32-bit PowerShell at C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe|\n"))
	var b strings.Builder
	if textProcesses(&b, ps); !strings.Contains(b.String(), "32-bit not read: 32-bit PowerShell's read failed (no 32-bit PowerShell at C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe); no process was seen as 32-bit") || dotnetFollowUp(ps, nil, true) != "" {
		t.Errorf("%+v\n%s", ps, b.String())
	}
}

// The installer per runtime: the Desktop runtime's carries the base runtime
// and is taken for it when the PC has the Desktop runtime of that version
// and architecture; otherwise the base runtime's own. A runtime installed for
// the account is dotnet-install's, a plan.
func TestDepsFixChoosesEachRuntimesInstaller(t *testing.T) {
	w := newDotnetWorld(t, map[string]string{"8.0": dotnetMetaFor("8.0", "active", "8.0.34"), "9.0": dotnetMetaFor("9.0", "active", "9.0.22")})
	core64 := dotnetFinding("NETCore", "x64", "8.0.14", "8.0.30", "GHSA-c64", x64Shared)
	core86 := dotnetFinding("NETCore", "x86", "9.0.10", "9.0.20", "GHSA-c86", x86Shared)
	user := dotnetFinding("AspNetCore", "x64", "8.0.14", "8.0.30", "GHSA-u", `C:\Users\alex\.dotnet\shared`)
	w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{core64, core86, user},
		x64Shared+"|Microsoft.NETCore.App.Runtime.win-x64|8.0.14", x64Shared+"|Microsoft.WindowsDesktop.App.Runtime.win-x64|8.0.14",
		x86Shared+"|Microsoft.NETCore.App.Runtime.win-x86|9.0.10", x86Shared+"|Microsoft.WindowsDesktop.App.Runtime.win-x86|9.0.2")}}
	out, _ := w.run("-n")
	for _, want := range []string{
		"file: windowsdesktop-runtime-win-x64.exe 8.0.34, for Microsoft.NETCore.App.Runtime.win-x64 8.0.14 to 8.0.34",
		"file: dotnet-runtime-win-x86.exe 9.0.22, for Microsoft.NETCore.App.Runtime.win-x86 9.0.10 to 9.0.22",
		`[plan] the .NET runtimes installed for the account in C:\Users\alex\.dotnet\shared`,
		`-InstallDir C:\Users\alex\.dotnet and each of: -Channel 8.0 -Runtime aspnetcore`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "past its end of life") {
		t.Errorf("an active .NET was called past its end of life:\n%s", out)
	}
	// deps names the command on what deps fix does itself.
	d := w.before.Devices[0]
	fixCommands(&d, true)
	if d.Findings[0].FixCommand != "lmice deps fix -d pc --advisory GHSA-c64 -y" || d.Findings[2].FixCommand != "" {
		t.Errorf("%q %q", d.Findings[0].FixCommand, d.Findings[2].FixCommand)
	}
	npm := DepsDevice{Device: "pc", Findings: []DepsFinding{vuln("x", "1", "2", "GHSA-n", "critical", "npm-global: C:/npm")}}
	if fixCommands(&npm, true); npm.Findings[0].FixCommand != "" {
		t.Errorf("a Windows PC's npm finding got %q", npm.Findings[0].FixCommand)
	}
}

// What is refused: no patch of the same major.minor at or past the fixed
// version (never a major jump), an address that is not Microsoft's, metadata
// that cannot be read, an account that is not an administrator.
func TestDepsFixRefusesWhatItCannotTakeOnAWindowsPC(t *testing.T) {
	bad := strings.Replace(dotnetMetaFor("7.0", "eol", "7.0.20"), "https://builds.dotnet.microsoft.com/dotnet/aspnetcore", "https://example.invalid/dotnet/aspnetcore", -1)
	w := newDotnetWorld(t, map[string]string{"8.0": dotnetMetaFor("8.0", "eol", "8.0.34"), "7.0": bad})
	w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{
		dotnetFinding("AspNetCore", "x86", "8.0.14", "9.0.1", "GHSA-major", x86Shared),
		dotnetFinding("AspNetCore", "x64", "7.0.5", "7.0.20", "GHSA-addr", x64Shared),
		dotnetFinding("NETCore", "x64", "6.0.36", "6.0.40", "GHSA-gone", x64Shared),
	})}}
	out, err := w.run("-y")
	for _, want := range []string{
		"[none] the ASP.NET Core Runtime (x86) 8.0 on pc: Microsoft.AspNetCore.App.Runtime.win-x86 8.0.14 (fixed in 9.0.1)", "Microsoft's newest 8.0 patch of the ASP.NET Core Runtime (x86) is 8.0.34, before the fixed 9.0.1", "never moves to another major version", ".NET 8.0 is past its end of life (Microsoft's support-phase eol, since 2026-11-10): no later patch will come",
		"at an address, hash or version lmice does not pass on to the PC (https://example.invalid/",
		"Microsoft's release metadata for 6.0 could not be read",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("-y does not say %q:\n%s", want, out)
		}
	}
	if err != cli.ErrFound || len(w.scripts) != 0 {
		t.Fatalf("%v: %d script(s) reached the PC", err, len(w.scripts))
	}

	// Not an administrator: a plan, and -y runs no installer.
	w = newDotnetWorld(t, map[string]string{"8.0": dotnetMetaFor("8.0", "eol", "8.0.34")})
	w.admin = "no"
	w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{dotnetFinding("AspNetCore", "x86", "8.0.14", "8.0.34", "GHSA-asp", x86Shared)})}}
	out, err = w.run("-y")
	if err != cli.ErrFound || !strings.Contains(out, "[plan] the .NET runtimes on pc") || !strings.Contains(out, "(alex) is not an administrator (its SSH session is not elevated), so an administrator runs it") {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, s := range w.scripts {
		if strings.Contains(s, "$apply = $true") {
			t.Fatal("an installer ran for an account that is not an administrator")
		}
	}
}

// What the PC says when a check fails reaches the person, with what was
// not installed and the next command.
func TestDepsFixSaysWhyTheInstallerDidNotRun(t *testing.T) {
	for answer, want := range map[string]string{
		"dir=C:\\d\nerror=hash|aspnetcore-runtime-win-x86.exe|ABCD\nruntime=x\ndone=ok\n":                                             "aspnetcore-runtime-win-x86.exe's SHA-512 is not the one Microsoft's release metadata names (the PC read ABCD): nothing was installed; the files are kept in C:\\d",
		"dir=C:\\d\nerror=signature|aspnetcore-runtime-win-x86.exe|NotSigned \ndone=ok\n":                                             "has no valid Authenticode signature of Microsoft Corporation (NotSigned): nothing was installed",
		"error=admin||this session is not elevated\ndone=ok\n":                                                                        "is not an administrator (this session is not elevated): nothing was installed",
		"dir=C:\\d\nerror=download|aspnetcore-runtime-win-x86.exe|The remote name could not be resolved\ndone=ok\n":                   "could not be downloaded (The remote name could not be resolved): nothing was installed",
		"dir=C:\\d\ninstalled=aspnetcore-runtime-win-x86.exe|1618\nerror=install|aspnetcore-runtime-win-x86.exe|exit 1618\ndone=ok\n": "the installer aspnetcore-runtime-win-x86.exe did not finish (exit 1618)",
		"admin=yes\n": "the PC did not finish the step",
	} {
		w := newDotnetWorld(t, map[string]string{"8.0": dotnetMetaFor("8.0", "eol", "8.0.34")})
		w.before = DepsReport{Devices: []DepsDevice{pcDeps([]DepsFinding{dotnetFinding("AspNetCore", "x86", "8.0.14", "8.0.34", "GHSA-asp", x86Shared)})}}
		w.after = w.before
		w.answer = answer
		out, err := w.run("-y")
		if err == nil || !strings.Contains(out, "failed: ") || !strings.Contains(out, want) || len(w.tweaks) != 0 {
			t.Errorf("%q: %v\n%s", answer, err, out)
		}
		if !strings.Contains(err.Error(), "a fix failed") || !strings.Contains(out, "lmice deps") {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

// dotnetScript runs dotnet-fix.ps1 in PowerShell with Windows' own parts as
// stand-ins (functions come before cmdlets, whoami.exe is one in the
// test's System32, its Windows folders given as windowsFoldersFor does,
// System32 the one system names, else win\System32): the signature,
// Start-Process (an installer: it logs its start and removes the folders
// FAKE_REMOVE names, as Microsoft's removes the older patch), Get-Process
// (FAKE_PROCS: NAME|PID|MODULE*MODULE;..., ? for modules that cannot be
// read; FAKE_ENDED the ids gone after the installers), Get-CimInstance's
// services (FAKE_SVCS: NAME|PID;...), Restart-Service (logged; FAKE_SVC_FAIL
// refused; FAKE_RESTART_ENDS the ids that end with it) and Get-Service
// (FAKE_SVC_STOPPED not running). The files come
// from the test's own server, dotnet.exe is a stand-in, and nothing reads
// the machine the test runs on. 32-bit PowerShell in SysWOW64 is a stand-in
// that decodes what it is sent and runs it in PowerShell (in Constrained
// Language Mode with FAKE_CLM) with a Get-Process of the 32-bit session's
// view (FAKE_PROCS32, the same form); FAKE_PS32_FAIL makes it print that to
// stderr and exit 1, FAKE_PS32_CUT stop before the read ends.
type dotnetScript struct {
	dir     string
	system  string
	files   []FixFile
	run     func(script string, env ...string) string
	started func() string
}

func newDotnetScript(t *testing.T) *dotnetScript {
	pwsh := pwshForTests(t)
	installers := map[string][]byte{"aspnetcore-runtime-win-x86.exe": []byte("MZ asp"), "windowsdesktop-runtime-win-x64.exe": []byte("MZ desktop")}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, ok := installers[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(rw, r)
			return
		}
		rw.Write(body)
	}))
	t.Cleanup(srv.Close)
	sum := func(b []byte) string { h := sha512.Sum512(b); return hex.EncodeToString(h[:]) }
	s := &dotnetScript{dir: t.TempDir(), files: []FixFile{
		{Name: "windowsdesktop-runtime-win-x64.exe", URL: srv.URL + "/windowsdesktop-runtime-win-x64.exe", SHA512: sum(installers["windowsdesktop-runtime-win-x64.exe"])},
		{Name: "aspnetcore-runtime-win-x86.exe", URL: srv.URL + "/aspnetcore-runtime-win-x86.exe", SHA512: sum(installers["aspnetcore-runtime-win-x86.exe"])},
	}}
	write := func(rel, text string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(s.dir, rel)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	whoami := "#!/bin/sh\nif [ -n \"$FAKE_ADMIN\" ]; then echo '\"Mandatory Label\\High Mandatory Level\",\"Label\",\"S-1-16-12288\",\"Mandatory group\"'; else echo '\"Mandatory Label\\Medium Mandatory Level\",\"Label\",\"S-1-16-8192\",\"Mandatory group\"'; fi\n"
	write("win/System32/whoami.exe", whoami, 0o755)
	write("nowin/System32/whoami.exe", whoami, 0o755)
	write("pf/dotnet/dotnet.exe", "#!/bin/sh\n[ \"$1\" = --list-runtimes ] && echo 'Microsoft.NETCore.App 8.0.34 [C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App]'\n", 0o755)
	write("win/SysWOW64/WindowsPowerShell/v1.0/powershell.exe", `#!/bin/sh
if [ -n "$FAKE_PS32_FAIL" ]; then echo "$FAKE_PS32_FAIL" >&2; exit 1; fi
case " $* " in *" -Command - "*) ;; *) echo "not started to read its script from stdin: $*" >&2; exit 9 ;; esac
cat > "$FAKE_LOG.stdin32"
exec "$FAKE_PWSH" -NoProfile -NonInteractive -File "$FAKE_RUN32" "$FAKE_LOG.stdin32"
`, 0o755)
	write("run32.ps1", `param($path)
$text = Get-Content -Raw -LiteralPath $path
if ($env:FAKE_PS32_CUT) { $text = $text -replace "'done32=ok'", '' }
Set-Content -LiteralPath "$env:FAKE_LOG.read32.ps1" -Value $text
function Get-Process {
  foreach ($line in "$env:FAKE_PROCS32" -split ';') {
    if (-not $line) { continue }
    $name, $num, $mods = $line -split '\|'
    $o = [pscustomobject]@{ ProcessName = $name; Id = [int]$num }
    if ($mods -eq '?') { $o | Add-Member -MemberType ScriptProperty -Name Modules -Value { throw 'A 32 bit processes cannot access modules of a 64 bit process' } }
    else { $o | Add-Member -MemberType NoteProperty -Name Modules -Value @(foreach ($m in $mods -split '\*') { [pscustomobject]@{ FileName = $m } }) }
    $o } }
if ($env:FAKE_CLM) { $ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage' }
& "$env:FAKE_LOG.read32.ps1"
`, 0o644)
	stubs := write("stubs.ps1", `function Get-AuthenticodeSignature { param($LiteralPath) [pscustomobject]@{ Status = $env:FAKE_SIG; SignerCertificate = [pscustomobject]@{ Subject = $env:FAKE_SUBJECT } } }
function Start-Process { [CmdletBinding()] param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru)
  $leaf = Split-Path -Leaf $FilePath
  Add-Content -LiteralPath $env:FAKE_LOG ("start " + $leaf + " " + ($ArgumentList -join ' '))
  foreach ($r in "$env:FAKE_REMOVE" -split ';') { if ($r) { Remove-Item -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue } }
  $code = $env:FAKE_EXIT
  if ($env:FAKE_EXIT_FOR) { $n, $c = $env:FAKE_EXIT_FOR -split '='; if ($leaf -eq $n) { $code = $c } }
  [pscustomobject]@{ ExitCode = [int]$code } }
function Get-Process { param($Id)
  $gone = @("$env:FAKE_ENDED" -split ',') + @("$(Get-Content -LiteralPath "$env:FAKE_LOG.ended" -ErrorAction SilentlyContinue)" -split ',')
  foreach ($line in "$env:FAKE_PROCS" -split ';') {
    if (-not $line) { continue }
    $name, $num, $mods = $line -split '\|'
    if ($Id -and ("$Id" -ne $num -or $gone -contains $num)) { continue }
    $o = [pscustomobject]@{ ProcessName = $name; Id = [int]$num }
    if ($mods -eq '?') { $o | Add-Member -MemberType ScriptProperty -Name Modules -Value { throw 'Access is denied' } }
    else { $o | Add-Member -MemberType NoteProperty -Name Modules -Value @(foreach ($m in $mods -split '\*') { [pscustomobject]@{ FileName = $m } }) }
    $o } }
function Get-CimInstance { param($ClassName) foreach ($line in "$env:FAKE_SVCS" -split ';') { if ($line) { $n, $i = $line -split '\|'; [pscustomobject]@{ Name = $n; ProcessId = [uint32]$i } } } }
function Restart-Service { [CmdletBinding()] param($Name) Add-Content -LiteralPath $env:FAKE_LOG "restart $Name"; if (("$env:FAKE_SVC_FAIL" -split ',') -contains $Name) { throw "Service '$Name' cannot be started" }; if ($env:FAKE_RESTART_ENDS) { Set-Content -LiteralPath "$env:FAKE_LOG.ended" $env:FAKE_RESTART_ENDS } }
function Get-Service { param($Name) $state = 'Running'; if (("$env:FAKE_SVC_STOPPED" -split ',') -contains $Name) { $state = 'Stopped' }; [pscustomobject]@{ Name = $Name; Status = $state } }
if ($env:FAKE_CLM) { $ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage' }
& $args[0]
`, 0o644)
	log := filepath.Join(s.dir, "log")
	s.run = func(script string, env ...string) string {
		t.Helper()
		os.Remove(log)
		os.Remove(log + ".ended")
		folders := testWindowsFolders{System: cmp.Or(s.system, filepath.Join(s.dir, "win", "System32")), ProgramData: filepath.Join(s.dir, "pd"), ProgramFiles: filepath.Join(s.dir, "pf"), ProgramFilesX86: filepath.Join(s.dir, "pf86")}
		path := write("dotnet-fix.ps1", windowsFoldersFor(t, script, folders), 0o644)
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", stubs, path)
			cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + s.dir, "LOCALAPPDATA=" + filepath.Join(s.dir, "local"),
				"FAKE_PWSH=" + pwsh, "FAKE_RUN32=" + filepath.Join(s.dir, "run32.ps1"),
				"FAKE_LOG=" + log, "FAKE_SIG=Valid", "FAKE_SUBJECT=CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "FAKE_EXIT=0", "FAKE_ADMIN=1",
				"POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"}, env...)
			return cmd
		})
		if err != nil {
			t.Fatalf("pwsh: %v\n%s", err, out)
		}
		return string(out)
	}
	s.started = func() string { raw, _ := os.ReadFile(log); return string(raw) }
	return s
}

// The look-only run names no file, and lmice still sends it: the empty list
// is no blank line inside a here-string, which the stdin reader refuses.
func TestTheDotnetLookOnlyRunIsSent(t *testing.T) {
	for _, files := range [][]FixFile{nil, {{Name: "aspnetcore-runtime-win-x64.exe", URL: "https://example.com/a.exe", SHA512: strings.Repeat("ab", 64)}}} {
		_, in := windowsCommand(dotnetFixFor(len(files) > 0, files, "2026-12-08"))
		if strings.Contains(in, "lmice did not send this script") || !strings.Contains(in, "'done=ok'") {
			t.Errorf("%d file(s): lmice refuses to send the script:\n%s", len(files), in[:min(len(in), 300)])
		}
	}
}

// dotnet-fix.ps1 itself: every file is downloaded and checked before any
// installer starts, and a failed check starts none.
func TestTheDotnetFixScriptChecksBeforeItInstalls(t *testing.T) {
	s := newDotnetScript(t)
	dir, files, run, started := s.dir, s.files, s.run, s.started

	// The look: whether this session may install, what runs on a runtime
	// folder (nothing here), and the runtimes.
	out := run(dotnetFixFor(false, nil, "2026-11-17"))
	if out != "admin=yes\nunread=0|\nread32=none|\nruntime=Microsoft.NETCore.App 8.0.34 [C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App]\ndone=ok\n" || started() != "" {
		t.Fatalf("%q", out)
	}
	if out := run(dotnetFixFor(false, nil, "2026-11-17"), "FAKE_ADMIN="); !strings.HasPrefix(out, "admin=no\n") {
		t.Fatalf("%q", out)
	}
	// The same where an organisation holds PowerShell to Constrained
	// Language Mode.
	if again := run(dotnetFixFor(false, nil, "2026-11-17"), "FAKE_CLM=1"); again != out {
		t.Fatalf("Constrained Language Mode: %q", again)
	}

	// Applied: both downloaded and checked, then both installed in order.
	out = run(dotnetFixFor(true, files, "2026-11-17"))
	folder := filepath.Join(dir, "pd", "LinuxMice") + `\dotnet-fix-2026-11-17`
	for _, want := range []string{"dir=" + folder + "\n", "checked=windowsdesktop-runtime-win-x64.exe|CN=.NET, O=Microsoft Corporation", "installed=windowsdesktop-runtime-win-x64.exe|0\ninstalled=aspnetcore-runtime-win-x86.exe|0\n", "runtime=Microsoft.NETCore.App 8.0.34", "done=ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if started() != "start windowsdesktop-runtime-win-x64.exe /install /quiet /norestart\nstart aspnetcore-runtime-win-x86.exe /install /quiet /norestart\n" || strings.Contains(out, "error=") {
		t.Fatalf("started:\n%s\n%s", started(), out)
	}
	// A second run the same day, in Constrained Language Mode: a folder of
	// its own, never the first, and both installed the same way.
	if out := run(dotnetFixFor(true, files, "2026-11-17"), "FAKE_CLM=1"); !strings.Contains(out, "dir="+folder+"-1\n") || !strings.Contains(out, "installed=aspnetcore-runtime-win-x86.exe|0\n") || strings.Contains(out, "error=") {
		t.Fatalf("%s", out)
	}

	// Refused: a wrong hash on the second file, a bad signature, a subject
	// that only looks like Microsoft's, no administrator, a failed install.
	wrong := append([]FixFile(nil), files...)
	wrong[1].SHA512 = strings.Repeat("0", 128)
	for _, c := range []struct {
		script string
		env    []string
		want   string
		starts string
	}{
		{dotnetFixFor(true, wrong, "2026-11-18"), nil, "error=hash|aspnetcore-runtime-win-x86.exe|" + strings.ToUpper(files[1].SHA512), ""},
		{dotnetFixFor(true, files, "2026-11-18"), []string{"FAKE_SIG=HashMismatch"}, "error=signature|windowsdesktop-runtime-win-x64.exe|HashMismatch CN=.NET", ""},
		{dotnetFixFor(true, files, "2026-11-18"), []string{"FAKE_SUBJECT=CN=x, O=Microsoft Corporation Fake"}, "error=signature|windowsdesktop-runtime-win-x64.exe|Valid CN=x", ""},
		{dotnetFixFor(true, files, "2026-11-18"), []string{"FAKE_ADMIN="}, "error=admin||this session is not elevated", ""},
		{dotnetFixFor(true, files, "2026-11-18"), []string{"FAKE_EXIT=1618"}, "installed=windowsdesktop-runtime-win-x64.exe|1618\nerror=install|windowsdesktop-runtime-win-x64.exe|exit 1618\n", "start windowsdesktop-runtime-win-x64.exe /install /quiet /norestart\n"},
		{strings.Replace(dotnetFixFor(true, files, "2026-11-18"), "aspnetcore-runtime-win-x86.exe|", "..\\evil.exe|", 1), nil, "error=file|..\\evil.exe|not a file lmice installs", ""},
	} {
		out := run(c.script, c.env...)
		if !strings.Contains(out, c.want) || started() != c.starts || !strings.HasSuffix(out, "done=ok\n") {
			t.Errorf("%v: want %q, started %q:\n%s", c.env, c.want, started(), out)
		}
	}
	// Four runs downloaded (hash, signature, subject, install); the
	// administrator's and the file's refusals made no folder.
	if _, err := os.Stat(filepath.Join(dir, "pd", "LinuxMice", "dotnet-fix-2026-11-18-3")); err != nil {
		t.Errorf("the fourth folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "pd", "LinuxMice", "dotnet-fix-2026-11-18-4")); err == nil {
		t.Error("a refusal before the download made a folder")
	}
}

// dotnet-fix.ps1 and what runs on a runtime folder (the crash above):
// the look names each process on a Program Files runtime folder with its
// services and counts what it could not read; applied, a process still
// running on a folder an installer removed is stranded, a service among
// them restarted and checked once, any other program named for a restart,
// in Constrained Language Mode too.
func TestTheDotnetFixScriptRestartsWhatRanOnARemovedRuntime(t *testing.T) {
	s := newDotnetScript(t)
	shared := filepath.Join(s.dir, "pf") + `\dotnet\shared`
	x86 := filepath.Join(s.dir, "pf86") + `\dotnet\shared`
	old := []string{filepath.Join(s.dir, "pf", "dotnet", "shared", "Microsoft.NETCore.App", "10.0.10"), filepath.Join(s.dir, "pf", "dotnet", "shared", "Microsoft.WindowsDesktop.App", "10.0.10")}
	fresh := func() {
		for _, d := range append([]string{filepath.Join(s.dir, "pf", "dotnet", "shared", "Microsoft.NETCore.App", "10.0.15"), filepath.Join(s.dir, "pf86", "dotnet", "shared", "Microsoft.NETCore.App", "8.0.20")}, old...) {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	procs := "FAKE_PROCS=" + strings.Join([]string{
		`IntelGraphicsSoftware.Service|6456|C:\Windows\System32\ntdll.dll*` + shared + `\Microsoft.NETCore.App\10.0.10\coreclr.dll*` + shared + `\Microsoft.WindowsDesktop.App\10.0.10\PresentationCore.dll*` + shared + `\Microsoft.NETCore.App\10.0.10\System.Private.CoreLib.dll`,
		`Notes|300|` + shared + `\Microsoft.NETCore.App\10.0.10\coreclr.dll`,
		`Fresh|301|` + shared + `\Microsoft.NETCore.App\10.0.15\coreclr.dll`,
		`Ended|303|` + shared + `\Microsoft.NETCore.App\10.0.10\coreclr.dll`,
		// A runtime of the account's own: not Program Files', so not read.
		`Own|302|C:\Users\alex\.dotnet\shared\Microsoft.NETCore.App\10.0.10\coreclr.dll`,
		// A protected process, and a 32-bit one whose 32-bit modules this
		// session is not shown: unread. A 32-bit one shown whole: read.
		`csrss|804|?`,
		`Helper32|900|C:\Windows\System32\ntdll.dll*C:\Windows\System32\wow64.dll`,
		`Tool32|901|C:\Windows\System32\wow64.dll*C:\Windows\SysWOW64\kernel32.dll*` + x86 + `\Microsoft.NETCore.App\8.0.20\coreclr.dll`,
	}, ";")
	env := []string{procs, "FAKE_SVCS=IntelGraphicsSoftwareService|6456;Spooler|500", "FAKE_ENDED=303", "FAKE_REMOVE=" + strings.Join(old, ";")}

	fresh()
	look := strings.Join([]string{"admin=yes",
		"uses=IntelGraphicsSoftware.Service|6456|Microsoft.NETCore.App|10.0.10|" + shared + "|IntelGraphicsSoftwareService",
		"uses=IntelGraphicsSoftware.Service|6456|Microsoft.WindowsDesktop.App|10.0.10|" + shared + "|IntelGraphicsSoftwareService",
		"uses=Notes|300|Microsoft.NETCore.App|10.0.10|" + shared + "|",
		"uses=Fresh|301|Microsoft.NETCore.App|10.0.15|" + shared + "|",
		"uses=Ended|303|Microsoft.NETCore.App|10.0.10|" + shared + "|",
		"uses=Tool32|901|Microsoft.NETCore.App|8.0.20|" + x86 + "|",
		"unread=2|csrss, Helper32", "read32=ok|0", "runtime=Microsoft.NETCore.App 8.0.34 [C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App]", "done=ok", ""}, "\n")
	if out := s.run(dotnetFixFor(false, nil, "2026-11-17"), env...); out != look || s.started() != "" {
		t.Fatalf("the look:\n%s\nwant:\n%s", out, look)
	}
	if out := s.run(dotnetFixFor(false, nil, "2026-11-17"), append(env, "FAKE_CLM=1")...); out != look {
		t.Fatalf("the look in Constrained Language Mode:\n%s", out)
	}

	// Applied: the service restarted and checked, the program named, the
	// process that ended and the one on the new patch left alone.
	settled := "installed=windowsdesktop-runtime-win-x64.exe|0\ninstalled=aspnetcore-runtime-win-x86.exe|0\n" +
		"stranded=IntelGraphicsSoftware.Service|6456|Microsoft.NETCore.App|10.0.10\nstranded=IntelGraphicsSoftware.Service|6456|Microsoft.WindowsDesktop.App|10.0.10\nstranded=Notes|300|Microsoft.NETCore.App|10.0.10\n"
	starts := "start windowsdesktop-runtime-win-x64.exe /install /quiet /norestart\nstart aspnetcore-runtime-win-x86.exe /install /quiet /norestart\n"
	for _, c := range []struct {
		name   string
		env    []string
		want   string
		starts string
	}{
		{"restarted", nil, "unread=2|csrss, Helper32\nread32=ok|0\n" + settled + "restarted=IntelGraphicsSoftwareService|ok\nrestart=wanted|Notes\nruntime=", starts + "restart IntelGraphicsSoftwareService\n"},
		{"in Constrained Language Mode", []string{"FAKE_CLM=1"}, settled + "restarted=IntelGraphicsSoftwareService|ok\nrestart=wanted|Notes\nruntime=", starts + "restart IntelGraphicsSoftwareService\n"},
		{"refused", []string{"FAKE_SVC_FAIL=IntelGraphicsSoftwareService"}, settled + "restarted=IntelGraphicsSoftwareService|failed Service 'IntelGraphicsSoftwareService' cannot be started\nrestart=wanted|Notes\n", starts + "restart IntelGraphicsSoftwareService\n"},
		{"not running", []string{"FAKE_SVC_STOPPED=IntelGraphicsSoftwareService"}, settled + "restarted=IntelGraphicsSoftwareService|failed it is Stopped after its restart, not Running\n", starts + "restart IntelGraphicsSoftwareService\n"},
		// The program ended with the service's restart (a service's own
		// child): stranded when read, nothing left to restart for.
		{"ended with the service", []string{"FAKE_RESTART_ENDS=300"}, settled + "restarted=IntelGraphicsSoftwareService|ok\nruntime=", starts + "restart IntelGraphicsSoftwareService\n"},
		{"nothing removed", []string{"FAKE_REMOVE="}, "installed=aspnetcore-runtime-win-x86.exe|0\nruntime=", starts},
		{"3010", []string{"FAKE_REMOVE=", "FAKE_EXIT=3010"}, "installed=aspnetcore-runtime-win-x86.exe|3010\nrestart=wanted|\nruntime=", starts},
		{"the second installer failed", []string{"FAKE_EXIT_FOR=aspnetcore-runtime-win-x86.exe=1603"}, "installed=aspnetcore-runtime-win-x86.exe|1603\nstranded=IntelGraphicsSoftware.Service|6456|Microsoft.NETCore.App|10.0.10\nstranded=IntelGraphicsSoftware.Service|6456|Microsoft.WindowsDesktop.App|10.0.10\nstranded=Notes|300|Microsoft.NETCore.App|10.0.10\nrestarted=IntelGraphicsSoftwareService|ok\nrestart=wanted|Notes\nerror=install|aspnetcore-runtime-win-x86.exe|exit 1603\n", starts + "restart IntelGraphicsSoftwareService\n"},
	} {
		fresh()
		out := s.run(dotnetFixFor(true, s.files, "2026-11-17"), append(append([]string(nil), env...), c.env...)...)
		if !strings.Contains(out, c.want) || s.started() != c.starts || !strings.HasSuffix(out, "done=ok\n") {
			t.Errorf("%s: want %q, started %q:\n%s", c.name, c.want, s.started(), out)
		}
		if c.name == "nothing removed" || c.name == "3010" {
			if strings.Contains(out, "stranded=") || strings.Contains(out, "restarted=") || (c.name != "3010") == strings.Contains(out, "restart=") {
				t.Errorf("%s:\n%s", c.name, out)
			}
		}
		if strings.Contains(out, "stranded=Ended") || strings.Contains(out, "stranded=Fresh") || strings.Contains(out, "uses=") {
			t.Errorf("%s:\n%s", c.name, out)
		}
	}
}

// dotnet-fix.ps1's second read: the 32-bit processes, of which this
// PowerShell is shown only WOW64's own modules, read by 32-bit PowerShell
// with the same function, in Constrained Language Mode too; a 32-bit
// service on a removed x86 folder restarted, a 32-bit program named. When
// 32-bit PowerShell fails, is cut short or is not there, its processes are
// unread with why, never read as fine.
func TestTheDotnetFixScriptReadsThe32BitProcesses(t *testing.T) {
	s := newDotnetScript(t)
	x86 := filepath.Join(s.dir, "pf86") + `\dotnet\shared`
	old := filepath.Join(s.dir, "pf86", "dotnet", "shared", "Microsoft.NETCore.App", "8.0.33")
	wow := `*C:\Windows\SYSTEM32\ntdll.dll*C:\Windows\System32\wow64.dll*C:\Windows\System32\wow64win.dll`
	env := []string{
		// What 64-bit PowerShell is shown: the 32-bit ones' WOW64 modules.
		"FAKE_PROCS=" + strings.Join([]string{`DSAService|18880|C:\Program Files (x86)\Intel\DSA\DSAService.exe` + wow, `Tool32|5000|C:\Tools\Tool32.exe` + wow, `Gone32|5001|C:\Gone\Gone32.exe` + wow, `csrss|804|?`, `Hidden32|6000|?`, `Native|400|C:\Windows\System32\ntdll.dll`}, ";"),
		// What 32-bit PowerShell is shown: the 32-bit ones whole (Gone32
		// ended in between; Hidden32, not shown to 64-bit PowerShell at
		// all, read here), its own process, nothing of the 64-bit ones.
		"FAKE_PROCS32=" + strings.Join([]string{
			`DSAService|18880|C:\Program Files (x86)\Intel\DSA\DSAService.exe*C:\Windows\SysWOW64\ntdll.dll*` + x86 + `\Microsoft.NETCore.App\8.0.33\coreclr.dll*` + x86 + `\Microsoft.NETCore.App\8.0.33\System.Private.CoreLib.dll`,
			`Tool32|5000|C:\Tools\Tool32.exe*` + x86 + `\Microsoft.NETCore.App\8.0.33\coreclr.dll`,
			`powershell|7777|C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe*C:\Windows\Microsoft.NET\Framework\v4.0.30319\clr.dll`,
			`Hidden32|6000|C:\Hidden\Hidden32.exe*C:\Windows\SysWOW64\ntdll.dll`, `csrss|804|?`, `Native|400|?`}, ";"),
		"FAKE_SVCS=DSAService|18880;Spooler|500", "FAKE_REMOVE=" + old,
	}
	fresh := func() {
		if err := os.MkdirAll(old, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runtime := "runtime=Microsoft.NETCore.App 8.0.34 [C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App]\ndone=ok\n"
	uses := "uses=DSAService|18880|Microsoft.NETCore.App|8.0.33|" + x86 + "|DSAService\nuses=Tool32|5000|Microsoft.NETCore.App|8.0.33|" + x86 + "|\n"
	look := "admin=yes\n" + uses + "unread=2|csrss, Gone32\nread32=ok|3\n" + runtime
	fresh()
	for _, clm := range []string{"", "1"} {
		if out := s.run(dotnetFixFor(false, nil, "2026-11-18"), append(env, "FAKE_CLM="+clm)...); out != look || s.started() != "" {
			t.Fatalf("the look (Constrained Language Mode %q):\n%s\nwant:\n%s", clm, out, look)
		}
	}
	// 32-bit PowerShell was handed the read function itself, no more.
	sent, _ := os.ReadFile(filepath.Join(s.dir, "log.read32.ps1"))
	if !strings.Contains(string(sent), "function ReadModules(") || !strings.Contains(string(sent), "'done32=ok'") || strings.Contains(string(sent), "Get-CimInstance") || strings.Contains(string(sent), "Start-Process") {
		t.Fatalf("sent to 32-bit PowerShell:\n%s", sent)
	}

	unread := "unread=5|csrss, DSAService, Gone32, Hidden32, Tool32\nread32=failed|"
	gone := filepath.Join(s.dir, "nowin") + `\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`
	starts := "start windowsdesktop-runtime-win-x64.exe /install /quiet /norestart\nstart aspnetcore-runtime-win-x86.exe /install /quiet /norestart\n"
	for _, c := range []struct {
		name, want, starts string
		env                []string
		system             string
	}{
		{"restarted", "unread=2|csrss, Gone32\nread32=ok|3\ninstalled=windowsdesktop-runtime-win-x64.exe|0\ninstalled=aspnetcore-runtime-win-x86.exe|0\nstranded=DSAService|18880|Microsoft.NETCore.App|8.0.33\nstranded=Tool32|5000|Microsoft.NETCore.App|8.0.33\nrestarted=DSAService|ok\nrestart=wanted|Tool32\nruntime=", starts + "restart DSAService\n", nil, ""},
		{"in Constrained Language Mode", "read32=ok|3\ninstalled=windowsdesktop-runtime-win-x64.exe|0\ninstalled=aspnetcore-runtime-win-x86.exe|0\nstranded=DSAService|18880|Microsoft.NETCore.App|8.0.33\nstranded=Tool32|5000|Microsoft.NETCore.App|8.0.33\nrestarted=DSAService|ok\nrestart=wanted|Tool32\nruntime=", starts + "restart DSAService\n", []string{"FAKE_CLM=1"}, ""},
		{"the 32-bit read failed", unread + "exit 1: Program 'powershell.exe' failed to run: blocked by group policy|DSAService, Gone32, Tool32\ninstalled=windowsdesktop-runtime-win-x64.exe|0\ninstalled=aspnetcore-runtime-win-x86.exe|0\nruntime=", starts, []string{"FAKE_PS32_FAIL=Program 'powershell.exe' failed to run: blocked by group policy"}, ""},
		// Windows PowerShell's errors on a redirected stderr: CLIXML.
		{"its error as CLIXML", unread + "exit 1: The term 'Get-Process' is not recognized|DSAService, Gone32, Tool32\ninstalled=", starts, []string{"FAKE_PS32_FAIL=#< CLIXML\n" + `<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">The term 'Get-Process' is not recognized_x000D__x000A_</S><S S="Error">At line:1_x000D__x000A_</S></Objs>`}, ""},
		{"cut short", unread + "its read did not finish|DSAService, Gone32, Tool32\ninstalled=", starts, []string{"FAKE_PS32_CUT=1", "FAKE_CLM=1"}, ""},
		{"not there", unread + "no 32-bit PowerShell at " + gone + "|DSAService, Gone32, Tool32\ninstalled=", starts, nil, filepath.Join(s.dir, "nowin", "System32")},
	} {
		fresh()
		s.system = c.system
		out := s.run(dotnetFixFor(true, s.files, "2026-11-18"), append(append([]string(nil), env...), c.env...)...)
		if !strings.Contains(out, c.want) || s.started() != c.starts || !strings.HasSuffix(out, "done=ok\n") {
			t.Errorf("%s: want %q, started %q:\n%s", c.name, c.want, s.started(), out)
		}
		if c.starts == starts && (strings.Contains(out, "stranded=") || strings.Contains(out, "restart")) {
			t.Errorf("%s: a process not read was taken as stranded or fine:\n%s", c.name, out)
		}
	}
}
