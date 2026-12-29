package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"linuxmice/lmicego/internal/vault"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The old key of a checkout the test makes (lmice's own release key).
const testOldKey = "RWTRwYXo5Cn3wlPNCldXWnkNV9rfGYkSD69a7oTj/51aNJ/TO9XgyP1B"

// releaseBox is a home with a vault, a fleet folder and a small checkout of
// lmice committed in git; the check and the builds are stand-ins.
func releaseBox(t *testing.T) (home, checkout string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not here")
	}
	home = vaultTestSetup(t, true)
	if _, err := vaultCmd(t, "", "init", "-y"); err != nil {
		t.Fatal(err)
	}
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	writeAt(t, filepath.Join(fleet, "pc1.toml"), "[fleet]\n\n[[machine]]\nid = \"pc1\"\n")
	t.Setenv("LMICE_FLEET", fleet)
	checkout = filepath.Join(home, "src", "lmice")
	files := map[string]string{
		"lmicego/go.mod":              "module example.invalid/lmice/lmicego\n\ngo 1.24.0\n",
		"lmicego/install.sh":          "LMICE_KEY='" + testOldKey + "'\n",
		"lmicego/install.ps1":         "  if ($key -like '@*@') { $key = '" + testOldKey + "' }\n",
		"lmicego/uninstall.ps1":       "# uninstall\n",
		"lmicego/release-signing.pub": "untrusted comment: minisign public key C2F729E4E885C1D1\n" + testOldKey + "\n",
		"components/x.toml":           "id = \"x\"\n",
	}
	for name, text := range files {
		writeAt(t, filepath.Join(checkout, filepath.FromSlash(name)), text)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-q", "-m", "x"}} {
		if out, err := exec.Command("git", append([]string{"-C", checkout}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	check, builds := releaseCheck, releaseBuilds
	t.Cleanup(func() { releaseCheck, releaseBuilds = check, builds })
	releaseCheck = func(string, string, io.Writer) error { return nil }
	releaseBuilds = func(src, home, version, committed, work string) ([]releaseBuild, error) {
		// The copy carries the fleet's key in all three places.
		pack := filepath.Join(work, "pack")
		writeAt(t, filepath.Join(pack, "bin", "lmice"), "elf")
		writeAt(t, filepath.Join(pack, "share", "linuxmice", "components", "x.toml"), "id = \"x\"\n")
		raw, err := releaseTarGz(pack, nil)
		// As the real builds: two archives of lmice in one version folder.
		return []releaseBuild{
			{tool: "lmice", target: "linux-x86_64", file: "lmice-" + version + "-linux-x86_64.tar.gz", raw: raw},
			{tool: "lmice", target: "windows-x86_64", file: "lmice-" + version + "-windows-x86_64.tar.gz", raw: []byte("windows")},
			{tool: "micedale", target: "linux-x86_64", file: "micedale-" + version + "-linux-x86_64.tar.gz", raw: []byte("micedale")},
		}, err
	}
	return home, checkout
}

func TestReleaseKeyAndPublishSignWithTheFleetsKey(t *testing.T) {
	home, checkout := releaseBox(t)
	var out bytes.Buffer
	if err := runReleaseKey(cli.Options{Yes: true}, []string{"work/release"}, &out); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(home, ".config", "linuxmice", "fleet", releaseKeyName)
	pub, err := os.ReadFile(pubPath)
	if err != nil || !strings.HasPrefix(string(pub), "untrusted comment: minisign public key ") {
		t.Fatalf("public key: %q %v", pub, err)
	}
	if strings.Contains(out.String(), minisign.SecretPrefix) {
		t.Fatal("the secret was printed")
	}
	if meta := vault.ReadMeta("work", "release"); meta.Kind != "signing" || !meta.Ask {
		t.Fatalf("the secret's settings: %+v", meta)
	}
	if err := runReleaseKey(cli.Options{Yes: true}, []string{"work/other"}, &out); err == nil {
		t.Fatal("a second release key was made beside the first")
	}

	// An agent may not sign: the key asks a person at a terminal.
	vault.Person = func() bool { return false }
	dir := filepath.Join(home, "releases")
	if err := runReleasePublish(cli.Options{Yes: true}, []string{"lmice", "--key", "work/release", "--from-source", checkout, "--out", dir}, &out); err == nil {
		t.Fatal("an agent signed a release")
	}
	vault.Person = func() bool { return true }
	out.Reset()
	if err := runReleasePublish(cli.Options{Yes: true}, []string{"lmice", "--key", "work/release", "--from-source", checkout, "--out", dir}, &out); err != nil {
		t.Fatalf("publish: %v\n%s", err, out.String())
	}
	archives, _ := filepath.Glob(filepath.Join(dir, "lmice", "*", "lmice-*-linux-x86_64.tar.gz"))
	if len(archives) != 1 {
		t.Fatalf("archives: %v\n%s", archives, out.String())
	}
	for _, pattern := range []string{"lmice/*/lmice-*-windows-x86_64.tar.gz.sha256.minisig", "micedale/*/micedale-*-linux-x86_64.tar.gz.sha256.minisig"} {
		if found, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pattern))); len(found) != 1 {
			t.Fatalf("%s: %v\n%s", pattern, found, out.String())
		}
	}
	file := filepath.Base(archives[0])
	checksum, _ := os.ReadFile(archives[0] + ".sha256")
	sig, _ := os.ReadFile(archives[0] + ".sha256.minisig")
	if err := releaseSignatureCheck(string(pub), file, checksum, string(sig)); err != nil {
		t.Fatalf("the fleet's key does not check its release: %v", err)
	}
	if err := releaseSignatureCheck(testOldKey, file, checksum, string(sig)); err == nil {
		t.Fatal("lmice's own key checked the fleet's release")
	}
	installSh, _ := os.ReadFile(filepath.Join(dir, "install.sh"))
	installPs1, _ := os.ReadFile(filepath.Join(dir, "install.ps1"))
	line := minisign.Lines(string(pub))[1]
	for name, text := range map[string]string{"install.sh": string(installSh), "install.ps1": string(installPs1)} {
		if !strings.Contains(text, line) || strings.Contains(text, testOldKey) {
			t.Errorf("%s does not trust the fleet's key alone: %q", name, text)
		}
	}
	// The checkout itself keeps lmice's own key.
	if raw, _ := os.ReadFile(filepath.Join(checkout, "lmicego", "install.sh")); !strings.Contains(string(raw), testOldKey) {
		t.Fatal("the checkout's install.sh was changed")
	}
	// A key that is not the fleet's is refused before anything is built.
	vaultAddTestSecret(t, "notakey", "something")
	if err := runReleasePublish(cli.Options{Yes: true}, []string{"lmice", "--key", "work/notakey", "--from-source", checkout, "--out", dir}, &out); err == nil {
		t.Fatal("a secret that is not a release key signed")
	}
}

// Linux's programs are executable in the archive whatever Windows wrote.
func TestReleaseTarGzMarksProgramsExecutable(t *testing.T) {
	dir := t.TempDir()
	writeAt(t, filepath.Join(dir, "bin", "lmice"), "x")
	writeAt(t, filepath.Join(dir, "libexec", "lmice-root"), "x")
	writeAt(t, filepath.Join(dir, "share", "linuxmice", "components", "a.toml"), "x")
	raw, err := releaseTarGz(dir, map[string]string{"bin/lmice-go": "lmice"})
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]int64{}
	link := ""
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		modes[h.Name] = h.Mode
		if h.Typeflag == tar.TypeSymlink {
			link = h.Name + " -> " + h.Linkname
		}
	}
	for name, want := range map[string]int64{"./bin/": 0o755, "./bin/lmice": 0o755, "./libexec/lmice-root": 0o755, "./share/linuxmice/components/a.toml": 0o644} {
		if modes[name] != want {
			t.Errorf("%s: %o, want %o (%v)", name, modes[name], want, modes)
		}
	}
	// lmice-go is the front door under its older name (frontdoor.go).
	if link != "./bin/lmice-go -> lmice" {
		t.Errorf("link: %q", link)
	}
}

func TestReleaseFilesNeverReplaceARelease(t *testing.T) {
	dir := t.TempDir()
	folder := filepath.Join(dir, "lmice", "2026.11.28-abc")
	if err := releaseWriteFiles(folder, []releaseFile{{"a.tar.gz", []byte("x")}, {"a.tar.gz.sha256", []byte("y")}}); err != nil {
		t.Fatal(err)
	}
	if err := releaseWriteFiles(folder, []releaseFile{{"a.tar.gz", []byte("other")}}); err == nil {
		t.Fatal("a published release was replaced")
	}
	if got, _ := os.ReadFile(filepath.Join(folder, "a.tar.gz")); string(got) != "x" {
		t.Fatalf("the release changed: %q", got)
	}
	if _, err := os.Stat(folder + ".part"); err == nil {
		t.Fatal("a .part folder was left")
	}
	script := filepath.Join(dir, "install.sh")
	for _, text := range []string{"one", "one", "two"} {
		if err := releaseReplace(script, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if baks, _ := filepath.Glob(script + ".bak-*"); len(baks) != 1 {
		t.Fatalf("kept aside: %v", baks)
	}
}

func TestRenameSettledRenames(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "v.part"), filepath.Join(dir, "v")
	os.MkdirAll(from, 0o755)
	if err := renameSettled(from, to); err != nil {
		t.Fatal(err)
	}
	if err := renameSettled(filepath.Join(dir, "missing"), to+"2"); err == nil {
		t.Fatal("a missing folder renamed")
	}
}

// The release check runs in git archive's copy, which has no .git: owner-words
// is given the checkout the copy came from, or it stops before any check
// (2026-12-03, the first release signed on a PC).
func TestReleaseCheckNamesTheCheckoutForOwnerWords(t *testing.T) {
	was, wasGit := goRunStream, agentsGitPath
	t.Cleanup(func() { goRunStream, agentsGitPath = was, wasGit })
	root := t.TempDir()
	writeAt(t, filepath.Join(root, "usr", "bin", "ssh.exe"), "")
	agentsGitPath = func() string { return filepath.Join(root, "cmd", "git.exe") }
	var ran [][]string
	goRunStream = func(dir string, env []string, stream io.Writer, args ...string) (string, error) {
		ran = append(ran, append([]string{dir}, args...))
		if stream != nil {
			_, _ = io.WriteString(stream, "step ok\n")
		}
		return "step ok\n", nil
	}
	src, top := t.TempDir(), t.TempDir()
	var progress bytes.Buffer
	if err := releaseCheck(src, top, &progress); err != nil {
		t.Fatal(err)
	}
	first := ran[0]
	if first[0] != filepath.Join(src, "lmicego") || first[2] != "./cmd/owner-words" || first[len(first)-1] != top {
		t.Fatalf("owner-words ran as %q, want it in the copy's lmicego naming %s", first, top)
	}
	for _, want := range []string{"[1/6] lmicego: go run ./cmd/owner-words", "[4/6] lmicego: go test", "step ok"} {
		if !strings.Contains(progress.String(), want) {
			t.Errorf("releaseCheck progress missing %q:\n%s", want, progress.String())
		}
	}
}

// Regression test: a failing go test inside releaseCheck must surface --- FAIL:
// and FAIL lines at the front instead of hundreds of leading dry-run lines.
func TestReleaseCheckSummarizesTestFailuresBeforeDryRunNoise(t *testing.T) {
	was, wasGit := goRunStream, agentsGitPath
	t.Cleanup(func() { goRunStream, agentsGitPath = was, wasGit })
	root := t.TempDir()
	writeAt(t, filepath.Join(root, "usr", "bin", "ssh.exe"), "")
	agentsGitPath = func() string { return filepath.Join(root, "cmd", "git.exe") }
	var noisy strings.Builder
	for i := 0; i < 60; i++ {
		noisy.WriteString("dry run, would: do harmless thing\n")
	}
	noisy.WriteString("--- FAIL: TestPublicSiteAndReleaseBuilderContracts (0.12s)\n")
	noisy.WriteString("    public_launch_test.go:484: site/public/install.sh is out of sync\n")
	noisy.WriteString("FAIL\tlinuxmice/lmicego\t12.345s\n")
	goRunStream = func(dir string, env []string, stream io.Writer, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "test" {
			return noisy.String(), os.ErrInvalid
		}
		return "", nil
	}
	err := releaseCheck(t.TempDir(), t.TempDir(), &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected releaseCheck failure")
	}
	msg := err.Error()
	if strings.Contains(msg, "dry run, would:") {
		t.Errorf("failure message still carries noisy dry-run lines:\n%s", msg)
	}
	for _, want := range []string{"--- FAIL: TestPublicSiteAndReleaseBuilderContracts", "site/public/install.sh is out of sync", "FAIL\tlinuxmice/lmicego"} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure message missing %q:\n%s", want, msg)
		}
	}
	if len(msg) > 300 {
		// Ensure the test name appears well inside a 300-byte audit truncation window.
		if !strings.Contains(msg[:300], "TestPublicSiteAndReleaseBuilderContracts") {
			t.Errorf("failing test name pushed past 300 bytes:\n%s", msg)
		}
	}
}

// On Windows the release check's tests run with Git for Windows' usr\bin
// first on the PATH, as in Git Bash: a PowerShell window has no sh, and its
// ssh is Windows' (2026-12-03, the first release signed on a PC stopped at 40
// tests that start sh).
func TestReleaseTestsRunWithGitsOwnTools(t *testing.T) {
	root := t.TempDir()
	git := filepath.Join(root, "cmd", "git.exe")
	if env, err := releaseTestEnv("linux", git, "/usr/bin"); env != nil || err != nil {
		t.Fatalf("linux: %q %v", env, err)
	}
	if _, err := releaseTestEnv("windows", git, `C:\Windows`); err == nil || !strings.Contains(err.Error(), "winget install Git.Git") {
		t.Fatalf("without Git's usr\bin: %v", err)
	}
	writeAt(t, filepath.Join(root, "usr", "bin", "ssh.exe"), "")
	env, err := releaseTestEnv("windows", git, `C:\Windows`)
	want := "PATH=" + filepath.Join(root, "usr", "bin") + string(os.PathListSeparator) + `C:\Windows`
	if err != nil || len(env) != 1 || env[0] != want {
		t.Fatalf("got %q %v, want %q", env, err, want)
	}
}

// An agent signs a release through the broker the owner started with the
// key open: the signer is not the key itself, its public half is the
// fleet's, and its signature passes the release's own check. A broker
// holding another key than the fleet's is found before a build. What the
// broker signs and records is the vault's own test
// (TestVaultBrokerSignsChecksumLinesForAgents).
func TestReleaseSignerForAnAgentThroughTheBroker(t *testing.T) {
	k := testReleaseKey(t, 7)
	brokerSignKey = &k
	t.Cleanup(func() { brokerSignKey = nil })
	brokerOwner(t)
	pub := k.PublicFile()

	s, err := releaseSignerFor(cli.Options{Yes: true}, "work/release", "lmice 2026.12.04-test", pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, isKey := s.(minisign.Key); isKey {
		t.Fatal("the agent got the key itself")
	}
	if s.IDText() != k.IDText() || s.PublicLine() != k.PublicLine() || s.PublicFile() != pub {
		t.Errorf("the broker signer's public half: %s %s", s.IDText(), s.PublicLine())
	}
	file := "lmice-2026.12.04-test-x86_64-linux.tar.gz"
	checksum := testChecksum(file)
	sig, err := s.Sign(checksum, "lmice release "+file)
	if err != nil {
		t.Fatal(err)
	}
	if err := releaseSignatureCheck(pub, file, checksum, sig); err != nil {
		t.Errorf("the broker's signature does not check: %v\n%s", err, sig)
	}
	other := testReleaseKey(t, 9)
	if _, err := releaseSignerFor(cli.Options{Yes: true}, "work/release", "lmice 2026.12.04-test", other.PublicFile()); err == nil || !strings.Contains(err.Error(), "not the fleet's release key") {
		t.Errorf("another fleet key: %v", err)
	}
}

// Without a broker, an agent is told how the owner lets it sign.
func TestReleaseSignerForAnAgentWithoutABroker(t *testing.T) {
	vaultTestSetup(t, false)
	k := testReleaseKey(t, 7)
	_, err := releaseSignerFor(cli.Options{Yes: true}, "work/release", "lmice x", k.PublicFile())
	if err == nil || !strings.Contains(err.Error(), "lmice vault serve --socket PATH --sign work/release -y") {
		t.Errorf("no broker: %v", err)
	}
	if _, err := releaseSignerFor(cli.Options{Yes: true}, "work/release:note", "lmice x", k.PublicFile()); cli.ExitCode(err) != 2 {
		t.Errorf("a field: %v", err)
	}
}

// Regression test: `lmice tools publish --info` resolves cleanly on a multi-fleet
// PC both without a fleet word (falling back to the default fleet) and with
// `--in FLEET` (reflecting that fleet locally without forwarding over SSH).
func TestReleasePublishInfoResolvesOnMultiFleetPC(t *testing.T) {
	newCompanies(t, "own", "acmefleet")
	var out bytes.Buffer
	if err := run([]string{"tools", "publish", "--info", "-o", "json"}, &out); err != nil {
		t.Fatalf("without --in: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), `"schema_version": "linuxmice.tools.publish.info.v1"`) || !strings.Contains(out.String(), `"fleet": "workfleet"`) {
		t.Fatalf("default fleet info: %s", out.String())
	}
	out.Reset()
	if err := run([]string{"tools", "publish", "--info", "--in", "acmefleet", "-o", "json"}, &out); err != nil {
		t.Fatalf("with --in acmefleet: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), `"fleet": "acmefleet"`) {
		t.Fatalf("--in acmefleet info: %s", out.String())
	}
}
