package main

import (
	"bytes"
	"errors"
	"image/png"
	"io"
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

const iosTailnetOK = `status={"Self":{"DNSName":"mac.example.ts.net."},"CertDomains":["mac.example.ts.net"]}` + "\n"

func TestTheLinkNeedsTheMacsHTTPSNameAndAnLmiceThatServes(t *testing.T) {
	if name, err := iosTailnetName("mac", iosTailnetOK); err != nil || name != "mac.example.ts.net" {
		t.Fatalf("%q %v", name, err)
	}
	for output, want := range map[string]string{
		`status={"Self":{"DNSName":"mac.example.ts.net."},"CertDomains":[]}`: "HTTPS",
		"error=notailscale\n":             "no Tailscale",
		"error=oldlmice\n" + iosTailnetOK: "lmice tools roll lmice -d mac",
		"status=not json":                 "could not be read",
	} {
		if _, err := iosTailnetName("mac", output); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: %v", output, err)
		}
	}
}

// The link server answers four fixed paths and nothing else; done is
// called once the app went out whole, not for a part of it.
func TestTheLinkServerServesFourFilesOnly(t *testing.T) {
	export := t.TempDir()
	os.WriteFile(filepath.Join(export, "manifest.plist"), []byte("<plist>m</plist>"), 0o600)
	os.WriteFile(filepath.Join(export, "Hello.ipa"), bytes.Repeat([]byte("x"), 5000), 0o600)
	os.WriteFile(filepath.Join(export, "options.plist"), []byte("secret-ish"), 0o600)
	base := "https://mac.example.ts.net/lmice-ios/0123456789abcdef0123456789abcdef"
	done := 0
	var logged []string
	h := iosLinkHandler(export, "Hello", base, time.Date(2026, 11, 12, 15, 5, 0, 0, time.Local), func(r *http.Request, code int) {
		logged = append(logged, r.URL.Path)
	}, func() { done++ })
	get := func(method, path string, header map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		for k, v := range header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	page := get("GET", "/", nil)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "itms-services://?action=download-manifest&amp;url=https%3A%2F%2Fmac.example.ts.net%2Flmice-ios%2F0123456789abcdef0123456789abcdef%2Fmanifest.plist") || !strings.Contains(page.Body.String(), "15:05") {
		t.Fatalf("%d %s", page.Code, page.Body.String())
	}
	if w := get("GET", "/manifest.plist", nil); w.Code != 200 || w.Header().Get("Content-Type") != "text/xml" || w.Body.String() != "<plist>m</plist>" {
		t.Fatalf("manifest %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := get("GET", "/icon.png", nil); w.Code != 200 {
		t.Fatal("icon")
	} else if _, err := png.Decode(w.Body); err != nil {
		t.Fatalf("the icon is no PNG: %v", err)
	}
	if w := get("GET", "/app.ipa", map[string]string{"Range": "bytes=0-99"}); w.Code != 206 || done != 0 {
		t.Fatalf("a part: %d, done %d", w.Code, done)
	}
	if w := get("HEAD", "/app.ipa", nil); w.Code != 200 || done != 0 {
		t.Fatalf("HEAD: %d, done %d", w.Code, done)
	}
	if w := get("GET", "/app.ipa", nil); w.Code != 200 || w.Body.Len() != 5000 || done != 1 {
		t.Fatalf("the app: %d %d bytes, done %d", w.Code, w.Body.Len(), done)
	}
	for _, path := range []string{"/Hello.ipa", "/options.plist", "/export/Hello.ipa", "/../manifest.plist", "/index.htm", "/manifest.plist/"} {
		if w := get("GET", path, nil); w.Code != 404 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	if w := get("POST", "/app.ipa", nil); w.Code != 405 {
		t.Fatalf("POST: %d", w.Code)
	}
	for _, h := range []string{"Cache-Control", "X-Content-Type-Options", "Referrer-Policy"} {
		if get("GET", "/", nil).Header().Get(h) == "" {
			t.Fatalf("no %s", h)
		}
	}
	if len(logged) == 0 {
		t.Fatal("nothing was logged")
	}
}

func TestABuildWithALinkServesItTailnetOnlyAndSaysWhere(t *testing.T) {
	var job, start string
	ran := fakeIOSMac(t, iosReady, func(script string) string {
		switch {
		case strings.Contains(script, "serve-link --probe"):
			return iosTailnetOK
		case strings.Contains(script, "checkout -q -f main"):
			return "commit=13b60d45870a75a3225aaa8448dc47b58df209aa\ncandidate=Hello.xcodeproj\nschemes=Hello.xcodeproj|{\"project\":{\"schemes\":[\"Hello\"]}}\n"
		case strings.Contains(script, "LMICE_JOB"):
			job = script
			return "result=ok\nexit=0\nexport=0\nbundle_id=com.example.hello\nexpires=2026-11-19T08:32:04Z\nseconds=9\nfree_low=61%\nswap_mb=0\n"
		case strings.Contains(script, "serve-link</string>"):
			start = script
			return "ready=https://mac.example.ts.net/lmice-ios/0123456789abcdef0123456789abcdef/|2026-11-12T15:05:00+01:00\n"
		}
		return ""
	})
	oldToken := iosLinkToken
	t.Cleanup(func() { iosLinkToken = oldToken })
	iosLinkToken = func() string { return "0123456789abcdef0123456789abcdef" }
	home := t.TempDir()
	setTestHome(t, home)
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700)
	os.WriteFile(filepath.Join(home, ".config", "linuxmice", "attention.toml"), []byte("notify = \"https://ntfy.example.ts.net/fleet\"\n"), 0o600)

	// The plan (a dry run writes it to stderr) names where and how long,
	// never the random part of the address.
	r, w, _ := os.Pipe()
	stderr := os.Stderr
	os.Stderr = w
	err := runIOS(cli.Options{DryRun: true, Rest: []string{"build", "hello", "--link", "--minutes", "15"}}, &strings.Builder{})
	os.Stderr = stderr
	w.Close()
	var plan strings.Builder
	io.Copy(&plan, r)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "tailnet only") || !strings.Contains(plan.String(), "15 minutes") || !strings.Contains(plan.String(), "exported copy is removed") || strings.Contains(plan.String(), "0123456789abcdef") {
		t.Fatalf("the plan: %s", plan.String())
	}
	*ran = nil
	var out strings.Builder
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello", "--link", "--minutes", "15", "--bundle-id", "com.example.hello.dev"}}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*ran, ",") != "status,other,checkout,job,other" {
		t.Fatalf("ran %v", *ran)
	}
	for _, want := range []string{" archive ", "-exportArchive", "<string>debugging</string>", "https://mac.example.ts.net/lmice-ios/0123456789abcdef0123456789abcdef/app.ipa", "PRODUCT_BUNDLE_IDENTIFIER='com.example.hello.dev'", "rm -rf \"$l/app.xcarchive\""} {
		if !strings.Contains(job, want) {
			t.Fatalf("the job lacks %q", want)
		}
	}
	for _, want := range []string{"<string>--token</string><string>0123456789abcdef0123456789abcdef</string>", "<string>--minutes</string><string>15</string>", "launchctl bootout"} {
		if !strings.Contains(start, want) {
			t.Fatalf("the start lacks %q", want)
		}
	}
	// The link is said here, never pushed to a phone (an install link is
	// no danger): the attention.toml above has a topic, and nothing uses it.
	if !strings.Contains(out.String(), "https://mac.example.ts.net/lmice-ios/0123456789abcdef0123456789abcdef/") || strings.Contains(out.String(), "phone (ntfy)") {
		t.Fatalf("%s", out.String())
	}
}

func TestALinkIsRefusedWhereItMakesNoSense(t *testing.T) {
	for _, words := range [][]string{
		{"build", "hello", "--link", "--install"},
		{"build", "hello", "--link", "--minutes", "0"},
		{"build", "hello", "--link", "--minutes", "121"},
		{"build", "hello", "--link", "--minutes", "x"},
		{"build", "hello", "--minutes", "10"},
		{"build", "hello", "--notify"},
		{"serve-link", "hello", "--token", "short", "--minutes", "5"},
	} {
		ran := fakeIOSMac(t, iosReady, func(string) string { return "" })
		err := runIOS(cli.Options{Yes: true, Rest: words}, &strings.Builder{})
		var usage cli.UsageError
		if !errors.As(err, &usage) || len(*ran) != 0 {
			t.Fatalf("%v: %v, ran %v", words, err, *ran)
		}
	}
}

func TestTheStatusSaysAnOpenLink(t *testing.T) {
	s := parseIOSStatus("mac", iosReady+"link=hello|2026-11-12T15:05:00+01:00\n")
	if s.Link == "" || !strings.Contains(iosText(s), "install link open: hello") {
		t.Fatalf("%q\n%s", s.Link, iosText(s))
	}
}

func TestTheLinkScriptsAreValidSh(t *testing.T) {
	for name, script := range map[string]string{
		"tailnet": iosTailnetScript,
		"link":    iosJobScript(iosLinkBody("hello", "App.xcworkspace", "App", "AB12CD34EF", "abc", "com.example.app.dev", "https://mac.example.ts.net/lmice-ios/0123456789abcdef0123456789abcdef"), time.Hour),
		"start":   iosLinkStartScript("hello", "0123456789abcdef0123456789abcdef", 20),
	} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: sh -n: %v %s", name, err, out)
		}
	}
}
