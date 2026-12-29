package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/qr"
)

func sampleAppManifestText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "application.toml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func setupAppCatalogDirs(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	system := filepath.Join(root, "system")
	user := filepath.Join(root, "user")
	overrides := filepath.Join(root, "overrides")
	for _, d := range []string{system, user, overrides} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("LINUXMICE_APPLICATION_SYSTEM_DIR", system)
	t.Setenv("LINUXMICE_APPLICATION_USER_DIR", user)
	t.Setenv("LINUXMICE_APPLICATION_OVERRIDE_DIR", overrides)
	return system, user, overrides
}

func TestAppManifestValidationAndFind(t *testing.T) {
	sample := sampleAppManifestText(t)
	manifest, err := parseAppManifest(sample)
	if err != nil {
		t.Fatalf("sample manifest valid: %v", err)
	}
	if manifest.ID != "example.sample" || manifest.Network.ProviderEgress != "disabled" || !manifest.Network.PrivateAccessOnly || manifest.Update.Automatic || manifest.Resources.NodeHeapMiB != nil {
		t.Fatalf("unexpected sample manifest: %+v", manifest)
	}

	// Short name lookup and ambiguity.
	makeLoaded := func(id string) loadedApp {
		m := manifest
		m.ID = id
		return loadedApp{Manifest: m, Source: appSourceLayer{Layer: "system", Path: "/x"}}
	}
	cat := appCatalogReport{Applications: []loadedApp{makeLoaded("example.sample"), makeLoaded("other.notes")}}
	if found, ok := cat.find("example.sample"); !ok || found.Manifest.ID != "example.sample" {
		t.Fatalf("full id find failed")
	}
	if found, ok := cat.find("sample"); !ok || found.Manifest.ID != "example.sample" {
		t.Fatalf("short name find failed")
	}
	if _, ok := cat.find("x.sample"); ok {
		t.Fatalf("unexpected match for x.sample")
	}
	if _, ok := cat.find(""); ok {
		t.Fatalf("unexpected match for empty id")
	}
	cat.Applications = append(cat.Applications, makeLoaded("someone.sample"))
	if _, ok := cat.find("sample"); ok {
		t.Fatalf("ambiguous short name should find nothing")
	}

	// Invalid cases.
	for _, tc := range []struct {
		name string
		src  string
		want string
	}{
		{
			name: "heap above memory_high_mib",
			src:  strings.Replace(sample, "memory_high_mib = 512", "node_heap_mib = 1024\nmemory_high_mib = 512", 1),
			want: "memory_high_mib",
		},
		{
			name: "unknown field",
			src:  strings.Replace(sample, "summary = \"", "secret = \"token=bad\"\nsummary = \"", 1),
			want: "unknown field",
		},
		{
			name: "automatic without preserve_previous_artifact",
			src: strings.Replace(
				strings.Replace(sample, "automatic = false", "automatic = true", 1),
				"preserve_previous_artifact = true", "preserve_previous_artifact = false", 1,
			),
			want: "preserve_previous_artifact",
		},
		{
			name: "unsafe revision",
			src:  strings.Replace(sample, `revision = "d946c4fba6fc9a5cfbca1f3d85184d62ad2fb683"`, `revision = "../unsafe"`, 1),
			want: "revision",
		},
		{
			name: "unsafe patch path",
			src:  strings.Replace(sample, `path = "overlay/private-defaults.sh"`, `path = "../secret.sh"`, 1),
			want: "path",
		},
	} {
		if _, err := parseAppManifest(tc.src); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got err=%v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestAppCatalogMissingDirsAndPrecedence(t *testing.T) {
	root := t.TempDir()
	report := loadAppCatalog(appCatalogPaths{
		System:    filepath.Join(root, "system"),
		User:      filepath.Join(root, "user"),
		Overrides: filepath.Join(root, "overrides"),
	})
	if report.SchemaVersion != appCatalogSchemaVersion || len(report.Applications) != 0 || len(report.Diagnostics) != 0 {
		t.Fatalf("missing dirs report: %+v", report)
	}

	system, user, overrides := setupAppCatalogDirs(t)
	sample := sampleAppManifestText(t)
	if err := os.WriteFile(filepath.Join(system, "sample.toml"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	userSample := strings.Replace(sample, `version = "1.0.0"`, `version = "1.1.0"`, 1)
	if err := os.WriteFile(filepath.Join(user, "sample.toml"), []byte(userSample), 0o644); err != nil {
		t.Fatal(err)
	}
	overrideSample := strings.Replace(sample, `version = "1.0.0"`, `version = "1.2.0"`, 1)
	if err := os.WriteFile(filepath.Join(overrides, "sample.toml"), []byte(overrideSample), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := loadAppCatalog(defaultAppCatalogPaths())
	if len(rep.Applications) != 1 || rep.Applications[0].Manifest.Version != "1.2.0" || rep.Applications[0].Source.Layer != "operator-override" {
		t.Fatalf("unexpected override result: %+v", rep.Applications)
	}
	if len(rep.Diagnostics) != 2 {
		t.Fatalf("expected 2 override warnings, got %+v", rep.Diagnostics)
	}
}

func TestAppPlanInspectMissingAndApproval(t *testing.T) {
	system, _, _ := setupAppCatalogDirs(t)
	missingAdapter := filepath.ToSlash(filepath.Join(t.TempDir(), "missing-adapter"))
	sample := strings.Replace(sampleAppManifestText(t), "/usr/libexec/linuxmice/application/sample", missingAdapter, 1)
	if err := os.WriteFile(filepath.Join(system, "sample.toml"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	// Plan blocked without trusted adapter.
	planResp := appPlan("example.sample")
	if planResp.Data == nil || planResp.Data.SchemaVersion != appPlanSchema || planResp.Data.ExecutionReady {
		t.Fatalf("unexpected plan: %+v", planResp)
	}
	if !strings.HasPrefix(planResp.Data.PlanDigest, "sha256:") {
		t.Fatalf("plan digest: %q", planResp.Data.PlanDigest)
	}

	// Inspect redacts path to basename.
	inspectResp := appInspect("example.sample")
	if inspectResp.Data == nil || inspectResp.Data.SourceFile == nil || *inspectResp.Data.SourceFile != "sample.toml" {
		t.Fatalf("inspect source_file: %+v", inspectResp.Data)
	}

	// Missing app returns exit 4 and application.not-found envelope on stdout.
	for _, args := range [][]string{
		{"app", "inspect", "missing.example", "-o", "json"},
		{"app", "plan", "missing.example", "-o", "json"},
		{"app", "apply", "missing.example", "-n", "-o", "json"},
	} {
		var out bytes.Buffer
		err := run(args, &out)
		if cli.ExitCode(err) != 4 {
			t.Errorf("%v: exit %d (%v), want 4", args, cli.ExitCode(err), err)
		}
		var env map[string]any
		if jerr := json.Unmarshal(out.Bytes(), &env); jerr != nil {
			t.Fatalf("%v: bad json %q: %v", args, out.String(), jerr)
		}
		errObj, _ := env["error"].(map[string]any)
		if env["outcome"] != "error" || errObj["code"] != "application.not-found" {
			t.Errorf("%v: unexpected envelope %+v", args, env)
		}
	}

	// Replaced ADR 0111 words exit 2.
	var oldOut bytes.Buffer
	oldErr := run([]string{"app", "apply", "missing.example", "preview", "json"}, &oldOut)
	if cli.ExitCode(oldErr) != 2 || !strings.Contains(oldErr.Error(), "did you mean -n?") {
		t.Errorf("old words: exit=%d err=%v", cli.ExitCode(oldErr), oldErr)
	}

	// Operation requires approval without -y or terminal.
	oldStdin, oldStderr := appStdinTerminal, appStderrTerminal
	appStdinTerminal, appStderrTerminal = func() bool { return false }, func() bool { return false }
	t.Cleanup(func() { appStdinTerminal, appStderrTerminal = oldStdin, oldStderr })
	var opOut bytes.Buffer
	opErr := run([]string{"app", "apply", "example.sample", "-o", "json"}, &opOut)
	if cli.ExitCode(opErr) != 3 || !errors.As(opErr, new(cli.Answered)) {
		t.Fatalf("approval required: exit=%d err=%v", cli.ExitCode(opErr), opErr)
	}
	var opEnv map[string]any
	if err := json.Unmarshal(opOut.Bytes(), &opEnv); err != nil {
		t.Fatal(err)
	}
	if opEnv["error"].(map[string]any)["code"] != "application.approval-required" {
		t.Fatalf("expected approval-required, got %+v", opEnv)
	}
}

func TestAppTrustedAdapterStatusAutomaticUpdateAndOpenQR(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix adapter permissions")
	}
	system, _, _ := setupAppCatalogDirs(t)
	auditLog := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", auditLog)

	adapter := filepath.Join(t.TempDir(), "adapter")
	script := `#!/bin/sh
req=$(cat)
op=$(printf '%s' "$req" | sed -n 's/.*"operation":"\([^"]*\)".*/\1/p')
case "$op" in
  status)
    printf '%s\n' '{"schema_version":"linuxmice.application-adapter-response.v1","application_id":"example.sample","operation":"status","state":"ready","message":"adapter ok","handoff":null,"warnings":[]}'
    ;;
  update)
    printf '%s\n' '{"schema_version":"linuxmice.application-adapter-response.v1","application_id":"example.sample","operation":"update","state":"current","message":"already current","handoff":null,"warnings":[]}'
    ;;
  open)
    printf '%s\n' '{"schema_version":"linuxmice.application-adapter-response.v1","application_id":"example.sample","operation":"open","state":"ready","message":"handoff ready","handoff":"https://host.example.ts.net/pair#token=abc","warnings":[]}'
    ;;
esac
`
	if err := os.WriteFile(adapter, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(sampleAppManifestText(t), "automatic = false", "automatic = true", 1)
	manifest = strings.Replace(manifest, "/usr/libexec/linuxmice/application/sample", adapter, 1)
	if err := os.WriteFile(filepath.Join(system, "sample.toml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	// Status via trusted adapter.
	statusResp := appStatus("example.sample")
	if statusResp.Outcome != "success" || statusResp.Data == nil || statusResp.Data.State != "ready" {
		t.Fatalf("status: %+v", statusResp)
	}

	// Automatic update requires no confirmation.
	planResp := appPlanFor("example.sample", "update")
	if planResp.Data == nil || planResp.Data.RequiresApproval {
		t.Fatalf("automatic update plan should not require approval: %+v", planResp.Data)
	}
	oldStdin, oldStderr := appStdinTerminal, appStderrTerminal
	appStdinTerminal, appStderrTerminal = func() bool { return false }, func() bool { return false }
	t.Cleanup(func() { appStdinTerminal, appStderrTerminal = oldStdin, oldStderr })
	var updOut bytes.Buffer
	if err := run([]string{"app", "update", "sample", "-o", "json"}, &updOut); err != nil {
		t.Fatalf("automatic update failed: %v\n%s", err, updOut.String())
	}

	// Open with -y produces QR rows and writes audit record.
	var openOut bytes.Buffer
	if err := run([]string{"app", "open", "sample", "-y", "-o", "json"}, &openOut); err != nil {
		t.Fatalf("open failed: %v\n%s", err, openOut.String())
	}
	var env appResponseEnvelope[appOperationView]
	if err := json.Unmarshal(openOut.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data == nil || len(env.Data.QR) < 21 || !strings.HasPrefix(env.Data.QR[0], "1111111") {
		t.Fatalf("unexpected QR: %+v", env.Data)
	}
	if len(appQRRows("http://host/pair")) != 0 || len(appQRRows("javascript:alert(1)")) != 0 {
		t.Fatalf("non-https link should produce no QR")
	}
	if !strings.HasPrefix(qr.Text(env.Data.QR, true), "\x1b[30;47m") {
		t.Fatalf("color QR should start with black-on-white ANSI")
	}
	logRaw, err := os.ReadFile(auditLog)
	if err != nil || !strings.Contains(string(logRaw), `"action":"application.open"`) {
		t.Fatalf("audit log missing application.open: err=%v log=%s", err, logRaw)
	}
}

func TestAppCommandDataBoundary(t *testing.T) {
	if got := commandData(cmdApp, []string{"list"}); got != dataMachine {
		t.Fatalf("app list data = %q, want machine", got)
	}
	for _, op := range []string{"apply", "update", "open", "remove"} {
		if got := commandData(cmdApp, []string{op, "sample"}); got != dataSettings {
			t.Errorf("app %s data = %q, want settings", op, got)
		}
	}
}
