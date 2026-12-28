package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A Windows PC's folders as the test writes them (forward slashes: PowerShell
// for Linux takes the probe's backslashes as separators too), and stand-ins
// for npm and go on PATH.
func windowsDepsFixture(t *testing.T) (dir string, env []string) {
	t.Helper()
	dir = t.TempDir()
	write := func(rel, text string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	home, appdata, local, pf, pf86 := "home", "roaming", "local", "pf", "pf86"
	write(home+"/.npmrc", "//registry.npmjs.org/:_authToken=npm_SECRET\nignore-scripts=true\nmin-release-age = 14\n", 0o600)
	write(home+"/.bunfig.toml", "[install]\nminimumReleaseAge = 1209600\n", 0o644)
	write(local+"/pnpm/config/config.yaml", "minimumReleaseAge: 20160\n", 0o644)
	write(appdata+"/uv/uv.toml", "exclude-newer = \"14 days\"\n", 0o644)
	// npm root -g, Node's own folder, and a package's inner package.json
	// that is not a package.
	write("nodeglobal/node_modules/@scope/pkg/package.json", "{\n  \"name\": \"@scope/pkg\",\n  \"version\": \"2.0.0\"\n}\n", 0o644)
	write("nodeglobal/node_modules/a/package.json", "{\n  \"version\": \"1.0.0\"\n}\n", 0o644)
	write("nodeglobal/node_modules/a/node_modules/b/package.json", "{\n  \"version\": \"3.1.4\"\n}\n", 0o644)
	write("nodeglobal/node_modules/a/lib/package.json", "{\n  \"version\": \"9.9.9\"\n}\n", 0o644)
	write(pf+"/nodejs/node_modules/npm/package.json", "{\n  \"version\": \"11.6.0\"\n}\n", 0o644)
	write(home+"/.bun/install/global/bun.lock", "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"@alloc/quick-lru\": [\"@alloc/quick-lru@5.2.0\", \"\", {}, \"sha512-x\"],\n    \"app\": [\"app@workspace:apps/app\"],\n  }\n}\n", 0o644)
	write(local+"/pnpm/global/5/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      x:\n        version: 1.0.0\n\npackages:\n\n  '@babel/runtime@7.29.7':\n    resolution: {integrity: sha512-x}\n\n  next@14.2.16(react@18.3.1):\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  zzz@9.9.9:\n    dependencies: {}\n", 0o644)
	mkdir(local + "/pipx/pipx/venvs/httpie/Lib/site-packages/requests-2.32.3.dist-info")
	mkdir(appdata + "/uv/data/tools/ruff/Lib/site-packages/ruff-0.6.0.dist-info")
	mkdir(appdata + "/Python/Python312/site-packages/six-1.16.0.dist-info")
	write(home+"/.cargo/.crates.toml", "[v1]\n\"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"rg\"]\n\"local 0.1.0 (path+file:///x)\" = [\"local\"]\n", 0o644)
	write(home+"/go/bin/tool.exe", "MZ", 0o755)
	for _, rt := range []string{"Microsoft.NETCore.App/8.0.14", "Microsoft.AspNetCore.App/8.0.14", "Microsoft.WindowsDesktop.App/8.0.14"} {
		mkdir(pf + "/dotnet/shared/" + rt)
	}
	mkdir(pf86 + "/dotnet/shared/Microsoft.NETCore.App/6.0.36")
	// The stand-ins: npm answers root -g, go answers version -m as Go
	// does on Windows (a drive letter's colon in the program's name).
	write("bin/npm", "#!/bin/sh\n[ \"$1 $2\" = 'root -g' ] && echo '"+filepath.Join(dir, "nodeglobal", "node_modules")+"'\n", 0o755)
	write("bin/go", "#!/bin/sh\n[ \"$1 $2\" = 'version -m' ] || exit 2\nprintf 'C:\\\\Users\\\\alex\\\\go\\\\bin\\\\tool.exe: go1.27.0\\n\\tpath\\texample.com/tool\\n\\tmod\\texample.com/tool\\tv1.0.0\\th1:x\\n\\tdep\\tgolang.org/x/net\\tv0.30.0\\th1:y\\n\\t=>\\tgolang.org/x/text\\tv0.21.0\\th1:z\\n'\necho 'not-go.exe: could not read Go build info' >&2\n", 0o755)
	env = []string{
		"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "HOME=" + filepath.Join(dir, home), "USERNAME=alex",
		"APPDATA=" + filepath.Join(dir, appdata), "LOCALAPPDATA=" + filepath.Join(dir, local),
		"ProgramFiles=" + filepath.Join(dir, pf), "ProgramFiles(x86)=" + filepath.Join(dir, pf86), "PROCESSOR_ARCHITECTURE=AMD64",
		"POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off",
	}
	return dir, env
}

// The probe as Windows PowerShell runs it on a PC, in full and in
// Constrained Language Mode (an organisation's managed Windows): the same
// lines in both, every source of a Windows PC, the settings by key only, and
// the projects it does not read said.
func TestTheWindowsDepsProbe(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	dir, env := windowsDepsFixture(t)
	probe := filepath.Join(dir, "deps-probe.ps1")
	if err := os.WriteFile(probe, []byte(depsWindowsProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	var outs []string
	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		raw, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", "$ExecutionContext.SessionState.LanguageMode = '"+mode+"'; & '"+probe+"'")
			cmd.Env = env
			return cmd
		})
		if err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, raw)
		}
		outs = append(outs, string(raw))
	}
	if outs[0] != outs[1] {
		t.Fatalf("Constrained Language Mode printed something else:\n%s\n---\n%s", outs[0], outs[1])
	}
	out := outs[0]
	for _, want := range []string{
		"user=alex\n", "home=" + filepath.Join(dir, "home") + "\n", "tool=npm\n", "tool=go\n",
		"setting=npm|ignore-scripts|true", "setting=npm|min-release-age|14", "setting=bun|minimumReleaseAge|1209600",
		"setting=pnpm|minimumReleaseAge|20160", "setting=uv|exclude-newer|14 days",
		"source=npm-global|" + filepath.Join(dir, "nodeglobal", "node_modules") + "\np=@scope/pkg|2.0.0\np=a|1.0.0\np=b|3.1.4\n",
		"p=npm|11.6.0",
		"source=bun-global|", "p=@alloc/quick-lru|5.2.0",
		"source=pnpm-global|", "p=@babel/runtime|7.29.7", "p=next|14.2.16",
		"source=pipx|", "p=requests|2.32.3",
		"source=uv-tool|", "p=ruff|0.6.0",
		"source=pip-user|", "p=six|1.16.0",
		"source=cargo-install|", "p=ripgrep|14.1.0",
		"source=go-binary|C:\\Users\\alex\\go\\bin\\tool.exe\np=stdlib|1.27.0\np=golang.org/x/net|v0.30.0\np=golang.org/x/text|v0.21.0\n",
		"source=dotnet-runtime|", "p=Microsoft.NETCore.App.Runtime.win-x64|8.0.14", "p=Microsoft.AspNetCore.App.Runtime.win-x64|8.0.14",
		"p=Microsoft.WindowsDesktop.App.Runtime.win-x64|8.0.14", "p=Microsoft.NETCore.App.Runtime.win-x86|6.0.36",
		"unread=projects' lockfiles",
		"done=ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"SECRET", "_authToken", "p=a|9.9.9", "p=app|", "p=zzz|", "p=x|", "p=local|", "example.com/tool", "could not read"} {
		if strings.Contains(out, never) {
			t.Errorf("the probe printed %q:\n%s", never, out)
		}
	}
	// lmice deps reads it as any machine's: the .NET runtimes against
	// NuGet's list, the settings judged, what is not read kept.
	d := parseDeps("pc", out)
	if d.Status != "ok" || d.User != "alex" || len(d.Unread) != 1 {
		t.Fatalf("%+v", d)
	}
	var runtimes *DepsSource
	for i := range d.Sources {
		if d.Sources[i].Kind == "dotnet-runtime" && runtimes == nil {
			runtimes = &d.Sources[i]
		}
	}
	if runtimes == nil || runtimes.Ecosystem != "NuGet" || runtimes.Packages != 3 {
		t.Fatalf("%+v", d.Sources)
	}
	upTo := []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "8.0.0"}, {"fixed": "8.0.22"}}}}
	advisories := map[string]map[string][]advisory{"NuGet": {"Microsoft.NETCore.App.Runtime.win-x64": {{ID: "GHSA-dn1", Summary: ".NET Remote Code Execution", Severity: "HIGH", Ranges: upTo}}}}
	judgeDeps(&d, advisories, &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, time.Now())
	found := false
	for _, f := range d.Findings {
		if f.Rule == "vulnerability" && f.Package == "Microsoft.NETCore.App.Runtime.win-x64" && f.Severity == "warn" && f.Fixed == "8.0.22" {
			found = true
		}
		if f.Rule == "setting" {
			t.Errorf("a setting the PC has was raised: %+v", f)
		}
	}
	if !found {
		t.Errorf("the .NET runtime's advisory was not matched: %+v", d.Findings)
	}
}

// Without go, the Go programs are said, not read; with nothing installed,
// the probe still answers to the end.
func TestTheWindowsDepsProbeSaysWhatItCouldNotRead(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	dir, env := windowsDepsFixture(t)
	if err := os.Remove(filepath.Join(dir, "bin", "go")); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "deps-probe.ps1")
	if err := os.WriteFile(probe, []byte(depsWindowsProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", probe)
		cmd.Env = env
		return cmd
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	if !strings.Contains(out, "unread=the Go programs' modules (no go here to read them with)") || strings.Contains(out, "source=go-binary") || !strings.HasSuffix(out, "done=ok\n") {
		t.Errorf("%s", out)
	}
}

// A Windows PC goes through deps-probe.ps1 (never the sh probe), over its
// SSH as PowerShell, and its answer is read as any machine's.
func TestDepsReadsAWindowsPCWithItsOwnProbe(t *testing.T) {
	answer := "user=alex\nsource=dotnet-runtime|C:\\Program Files\\dotnet\\shared\np=Microsoft.NETCore.App.Runtime.win-x64|8.0.14\nunread=projects' lockfiles (on a Windows PC only what is installed for the account and the .NET runtimes are read)\ndone=ok\n"
	_, log := asWindows(t, answer)
	d := readDeps(Machine{ID: "pc", Windows: true}, "pc", "")
	if d.Status != "ok" || d.Packages != 1 || len(d.Unread) != 2 || !strings.HasPrefix(d.Unread[1], "language runtimes and trust stores") || d.Sources[0].Ecosystem != "NuGet" {
		t.Fatalf("%+v", d)
	}
	if script := handed(t, log); !strings.Contains(script, "source=dotnet-runtime|") || strings.Contains(script, "uname") {
		t.Fatal("powershell did not get the Windows deps probe")
	}
}
