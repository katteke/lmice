package main

import (
	"strings"
	"testing"
)

// A candidate that fixes some of a container's findings is taken when no
// package in it is older than in the running image; the findings no build
// has yet stay open and are named. One with an older package is refused.
func TestDepsFixTakesACandidateThatFixesSomeFindings(t *testing.T) {
	needsPOSIXShell(t)
	w := newFixWorld(t)
	compose := w.write("plugroot/compose.yaml", "services:\n  media:\n    image: example/media:3.22.1@sha256:"+strings.Repeat("a", 64)+"\n", 0o644)
	w.fakeDocker(compose)
	w.registry()
	w.write("ctr/old/etc/os-release", "ID=alpine\nVERSION_ID=3.22.1\nPRETTY_NAME=\"Alpine Linux v3.22\"\n", 0o644)
	w.write("ctr/old/lib/apk/db/installed", "P:brotli-libs\nV:1.1.0-r2\no:brotli\n\nP:zlib\nV:1.3.1-r0\no:zlib\n\nP:musl\nV:1.2.5-r1\no:musl\n\n", 0o644)
	w.write("ctr/new/lib/apk/db/installed", "P:brotli-libs\nV:1.1.1-r0\no:brotli\n\nP:zlib\nV:1.3.1-r0\no:zlib\n\nP:musl\nV:1.2.5-r1\no:musl\n\n", 0o644)
	zlib := containerFinding()
	zlib.Package, zlib.Version, zlib.Fixed, zlib.Advisory, zlib.Aliases, zlib.bins = "zlib", "1.3.1-r0", "1.4-r0", "ALPINE-CVE-2026-2", []string{"CVE-2026-2"}, []string{"zlib"}
	w.before = DepsReport{Devices: []DepsDevice{{Device: "box", Status: "ok", Findings: []DepsFinding{containerFinding(), zlib}}}}
	w.after = w.before
	out, _ := w.run("-y")
	if !strings.Contains(out, "verified: example/media:3.22.2@sha256:"+strings.Repeat("b", 64)+" read inside: brotli 1.1.1-r0") ||
		!strings.Contains(out, "still open, in no build yet: in container media: Alpine:v3.22 zlib 1.3.1-r0 (CVE-2026-2)") ||
		!strings.Contains(out, "zlib 1.3.1-r0 (CVE-2026-2) in container media: still there (no build of its image has the fix yet") {
		t.Fatalf("a candidate that fixes one of two was not taken:\n%s\n%s", out, w.log())
	}

	// The same candidate with musl older than the running image's.
	w.write("ctr/new/lib/apk/db/installed", "P:brotli-libs\nV:1.1.1-r0\no:brotli\n\nP:zlib\nV:1.3.1-r0\no:zlib\n\nP:musl\nV:1.2.4-r0\no:musl\n\n", 0o644)
	w.reads = 0
	out, _ = w.run("-y")
	if strings.Contains(out, "verified: example/media") || !strings.Contains(out, "older than the running image: musl 1.2.4-r0 (runs 1.2.5-r1)") {
		t.Fatalf("a candidate older than the running image was taken:\n%s", out)
	}
}

func TestCandidateFixesTakesAllOrSomeWithoutRegression(t *testing.T) {
	src := func(pkgs ...[2]string) DepsDevice {
		return DepsDevice{Status: "ok", Containers: []DepsContainer{{}}, Sources: []DepsSource{{Container: "c", Ecosystem: "Go", pkgs: pkgs}}}
	}
	pkgs := []fixPkg{{Eco: "Go", Name: "golang.org/x/net", Version: "0.60.0", Fixed: "0.63.0"}, {Eco: "Go", Name: "stdlib", Version: "1.27.0", Fixed: "1.28.0"}}
	running := src([2]string{"golang.org/x/net", "0.60.0"}, [2]string{"stdlib", "1.27.0"}, [2]string{"github.com/x/y", "1.2.0"})
	some := candidateFixes(src([2]string{"golang.org/x/net", "0.63.0"}, [2]string{"stdlib", "1.27.4"}, [2]string{"github.com/x/y", "1.2.0"}), &running, pkgs)
	if !some.takeable(true) || some.takeable(false) || len(some.open) != 1 || len(some.fixed) != 1 {
		t.Errorf("one of two fixed, nothing older: %+v", some)
	}
	older := candidateFixes(src([2]string{"golang.org/x/net", "0.63.0"}, [2]string{"stdlib", "1.27.4"}, [2]string{"github.com/x/y", "1.1.0"}), &running, pkgs)
	if older.takeable(true) || len(older.regressed) != 1 {
		t.Errorf("an older package was taken: %+v", older)
	}
	if none := candidateFixes(running, &running, pkgs); none.takeable(true) {
		t.Errorf("a candidate that fixes nothing was taken: %+v", none)
	}
	if all := candidateFixes(src([2]string{"golang.org/x/net", "0.63.0"}, [2]string{"stdlib", "1.28.0"}), nil, pkgs); !all.takeable(false) {
		t.Errorf("a full fix was not taken: %+v", all)
	}
}
