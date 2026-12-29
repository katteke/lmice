package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The committed object is what this program writes from the icon, so the
// icon and the names in lmice.exe never drift from their source; and it is
// a COFF object Go's debug/pe (and so its linker's loader) reads: one .rsrc
// section, its relocations at the data entries, the section's symbol.
func TestTheCommittedResourcesAreWhatWinresWrites(t *testing.T) {
	png := icon(t)
	want, err := Syso(png, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join("..", "..", output))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("lmicego/%s is not what winres writes (%v): cd lmicego && go run ./cmd/winres", output, err)
	}
	f, err := pe.NewFile(bytes.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || len(f.Sections) != 1 || f.Sections[0].Name != ".rsrc" || len(f.COFFSymbols) != 1 {
		t.Fatalf("machine %x, sections %d, symbols %d", f.Machine, len(f.Sections), len(f.COFFSymbols))
	}
	s := f.Sections[0]
	data, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Relocs) != 3 {
		t.Fatalf("%d relocations", len(s.Relocs))
	}
	// Each relocation is at a data entry whose offset points at its data:
	// the icon is the PNG itself.
	first := binary.LittleEndian.Uint32(data[s.Relocs[0].VirtualAddress:])
	size := binary.LittleEndian.Uint32(data[s.Relocs[0].VirtualAddress+4:])
	if s.Relocs[0].Type != 3 || int(size) != len(png) || !bytes.Equal(data[first:first+size], png) {
		t.Fatalf("the icon's entry: type %d, at %d, %d bytes", s.Relocs[0].Type, first, size)
	}
	// The committed names: the publisher and the licence, no version.
	info, err := ReadVersion(want)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"FileDescription": "lmice", "ProductName": "lmice", "OriginalFilename": "lmice.exe", "CompanyName": companyName, "LegalCopyright": legalCopyright, "FileVersion#": "0.0.0.0"} {
		if info[k] != v {
			t.Errorf("%s = %q, want %q", k, info[k], v)
		}
	}
	if _, ok := info["FileVersion"]; ok {
		t.Errorf("the committed object names a version: %v", info)
	}
}

// A release's version goes in as text and as its date's numbers, and a bad
// one is refused rather than stamped as 0.
func TestTheReleaseVersionIsStamped(t *testing.T) {
	data, err := Syso(icon(t), "2026.11.21-9bc57d726b")
	if err != nil {
		t.Fatal(err)
	}
	info, err := ReadVersion(data)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"FileVersion": "2026.11.21-9bc57d726b", "ProductVersion": "2026.11.21-9bc57d726b", "FileVersion#": "2026.11.21.0", "ProductVersion#": "2026.11.21.0", "CompanyName": companyName} {
		if info[k] != v {
			t.Errorf("%s = %q, want %q", k, info[k], v)
		}
	}
	for _, bad := range []string{"dev", "2026.11-abc", "70000.1.1-abc", "2026.x.21-abc"} {
		if _, err := Syso(nil, bad); err == nil {
			t.Errorf("version %q was taken", bad)
		}
	}
}

// Another program of lmice's (the tasks' launcher) carries its own name,
// with lmice's product, publisher and version; a name that is not one of
// lmice's is refused.
func TestAnotherProgramCarriesItsOwnName(t *testing.T) {
	for _, name := range []string{"lmicew", "lmice-app"} {
		data, err := SysoNamed(icon(t), "2026.11.21-9bc57d726b", name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		info, err := ReadVersion(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for k, v := range map[string]string{"FileDescription": name, "InternalName": name, "OriginalFilename": name + ".exe", "ProductName": "lmice", "CompanyName": companyName, "FileVersion": "2026.11.21-9bc57d726b"} {
			if info[k] != v {
				t.Errorf("%s %s = %q, want %q", name, k, info[k], v)
			}
		}
		if name == "lmice-app" {
			f, err := pe.NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			// 1 RT_ICON + 2 RT_GROUP_ICON (IDs 3 and 32512 for Wails v3) + 1 RT_VERSION = 4 relocs.
			if got := len(f.Sections[0].Relocs); got != 4 {
				t.Fatalf("lmice-app relocs = %d, want 4", got)
			}
		}
	}
	for _, bad := range []string{"", "w", "lmice.exe", "lmiceW", "lmice-w", "other"} {
		if _, err := SysoNamed(nil, "", bad); err == nil {
			t.Errorf("name %q was taken", bad)
		}
	}
}

// What Windows reads is the linked .exe: Go's linker takes the stamped
// object into a small Windows program, and its .rsrc section holds the
// same version information.
func TestTheLinkedExeCarriesTheVersion(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go")
	}
	dir := t.TempDir()
	data, err := Syso(icon(t), "2026.11.21-9bc57d726b")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"go.mod":                  []byte("module winrestest\n\ngo 1.24\n"),
		"main.go":                 []byte("package main\n\nfunc main() {}\n"),
		"rsrc_windows_amd64.syso": data,
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", "t.exe", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	exe, err := os.ReadFile(filepath.Join(dir, "t.exe"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := ReadVersion(exe)
	if err != nil {
		t.Fatal(err)
	}
	if info["FileVersion"] != "2026.11.21-9bc57d726b" || info["FileVersion#"] != "2026.11.21.0" || info["CompanyName"] != companyName || info["LegalCopyright"] != legalCopyright {
		t.Fatalf("the linked exe: %v", info)
	}
}

func icon(t *testing.T) []byte {
	t.Helper()
	png, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(iconSource)))
	if err != nil {
		t.Fatal(err)
	}
	return png
}
