// winres writes lmicego/rsrc_windows_amd64.syso: lmice.exe's Windows
// resources, its icon (lmice's own 256 px PNG, lmicego/linuxmice.png) and its
// version information (the name "lmice" that Windows shows for it in Search,
// Task Manager and a file's properties, its publisher and its licence).
// Go links a .syso file in a package into every build for the system its
// name says (GOOS=windows GOARCH=amd64), so a build needs nothing more.
//
// No third-party module and no resource compiler: the object is the small
// COFF file a resource compiler writes, one .rsrc section with the resource
// directory, its data and a relocation per data entry (Go's linker reads the
// addend from the section, cmd/link/internal/loadpe). The file is committed;
// a test writes it again and fails when it differs.
//
// The committed file carries no version. `lmice tools publish` stamps the
// release's version into lmice.exe: it copies lmicego to a temporary
// folder, writes the object there with -version and -o, and builds
// lmice.exe from that copy, so the checkout stays as committed (Go's
// -overlay does not reach a .syso: the linker's archive reads it from disk).
//
//	cd lmicego && go run ./cmd/winres
//	cd lmicego && go run ./cmd/winres -version 2026.11.21-9bc57d726b -o DIR/rsrc_windows_amd64.syso
//	cd lmicego && go run ./cmd/winres -read lmice.exe
//	cd lmicego && go run ./cmd/winres -name lmicew -version 2026.11.21-9bc57d726b -o DIR/cmd/lmicew/rsrc_windows_amd64.syso
//
// -name gives another program of lmice's its own name in the same
// information (lmicew, the tasks' launcher: cmd/lmicew).
package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Paths from lmicego.
const (
	iconSource = "linuxmice.png"
	output     = "rsrc_windows_amd64.syso"
)

// The publisher and the licence in lmice.exe's version information: public
// text, so the product's publisher, never a person (ADR 0126 for the
// licence, LICENSE for its text).
const (
	companyName    = "Katteke"
	legalCopyright = "Copyright (C) " + companyName + ". Licensed under AGPL-3.0-only."
)

// readOrder is the order -read prints: the fixed numbers (marked #), then
// the strings as a file's Details tab lists them.
var readOrder = []string{"FileDescription", "FileVersion#", "ProductName", "ProductVersion#", "FileVersion", "ProductVersion", "CompanyName", "LegalCopyright", "OriginalFilename", "InternalName"}

func main() {
	version := flag.String("version", "", "the release's version (YYYY.MM.DD-COMMIT) for FileVersion and ProductVersion")
	out := flag.String("o", output, "where to write the object")
	read := flag.String("read", "", "print the version information of this .exe or .syso and write nothing")
	name := flag.String("name", "lmice", "the program's name, for FileDescription, InternalName and OriginalFilename (NAME.exe)")
	flag.Parse()
	if *read != "" {
		data, err := os.ReadFile(*read)
		var info map[string]string
		if err == nil {
			info, err = ReadVersion(data)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "winres:", err)
			os.Exit(1)
		}
		for _, k := range readOrder {
			if v, ok := info[k]; ok {
				fmt.Printf("%s\t%s\n", k, v)
			}
		}
		return
	}
	png, err := os.ReadFile(filepath.FromSlash(iconSource))
	if err != nil {
		fmt.Fprintln(os.Stderr, "winres: run it in lmicego:", err)
		os.Exit(1)
	}
	data, err := SysoNamed(png, *version, *name)
	if err == nil {
		err = os.WriteFile(*out, data, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", *out)
}

// Resource types and the US English language.
const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	langEnUS    = 0x0409
)

type resource struct {
	kind  uint32
	names []uint32 // defaults to [1] when empty
	data  []byte
}

// Syso is the COFF object holding the icon (one 256 px PNG, which Windows
// Vista and later read) and the version information, the release's version
// in it when version is not empty.
func Syso(png []byte, version string) ([]byte, error) {
	return SysoNamed(png, version, "lmice")
}

// SysoNamed is Syso for the program name: lmice.exe's object is
// SysoNamed(png, version, "lmice").
func SysoNamed(png []byte, version, name string) ([]byte, error) {
	if !validName(name) {
		return nil, fmt.Errorf("name %q is not lmice or lmice followed by lowercase letters", name)
	}
	info, err := versionInfo(version, name)
	if err != nil {
		return nil, err
	}
	group := new(bytes.Buffer)
	// GRPICONDIR and one GRPICONDIRENTRY: 0 is 256 px; 32 bits; icon 1.
	le(group, uint16(0), uint16(1), uint16(1))
	le(group, uint8(0), uint8(0), uint8(0), uint8(0), uint16(1), uint16(32), uint32(len(png)), uint16(1))
	// In the order of their type: each type, then name(s), then language.
	// Wails v3 (lmice-app) loads its window icon from RT_GROUP_ICON ID 3
	// (webview_window_windows.go, dialogs_windows.go) and its window class
	// icon from IDI_APPLICATION (32512, application_windows.go).
	groupNames := []uint32{1}
	if name == "lmice-app" {
		groupNames = []uint32{3, 32512}
	}
	res := []resource{
		{kind: rtIcon, data: png},
		{kind: rtGroupIcon, names: groupNames, data: group.Bytes()},
		{kind: rtVersion, data: info},
	}
	return coff(res), nil
}

// coff lays out the .rsrc section: the root directory (one entry per type),
// one directory per type (its name IDs), one per name (the language), the data
// entries, then the data, each 8-byte aligned.
func coff(res []resource) []byte {
	const dir, entry, dataEntry = 16, 8, 16
	namesOf := func(r resource) []uint32 {
		if len(r.names) == 0 {
			return []uint32{1}
		}
		return r.names
	}
	nTypes := uint32(len(res))
	typeOff := make([]uint32, len(res))
	cur := dir + nTypes*entry
	totalNames := uint32(0)
	for i, r := range res {
		typeOff[i] = cur
		cnt := uint32(len(namesOf(r)))
		cur += dir + cnt*entry
		totalNames += cnt
	}
	langBase := cur
	entryBase := langBase + totalNames*(dir+entry)
	dataStart := align(entryBase+totalNames*dataEntry, 8)

	section := new(bytes.Buffer)
	directory := func(entries uint16) { le(section, uint32(0), uint32(0), uint16(0), uint16(0), uint16(0), entries) }
	const subdir = 0x80000000
	directory(uint16(nTypes))
	for i, r := range res {
		le(section, r.kind, typeOff[i]|subdir)
	}
	nameIdx := uint32(0)
	for _, r := range res {
		ns := namesOf(r)
		directory(uint16(len(ns)))
		for _, id := range ns {
			le(section, id, (langBase+nameIdx*(dir+entry))|subdir)
			nameIdx++
		}
	}
	for i := uint32(0); i < totalNames; i++ {
		directory(1)
		le(section, uint32(langEnUS), entryBase+i*dataEntry)
	}
	var relocs []uint32
	dataOff := make([]uint32, len(res))
	at := dataStart
	for i, r := range res {
		dataOff[i] = at
		at = align(at+uint32(len(r.data)), 8)
	}
	for i, r := range res {
		for range namesOf(r) {
			// OffsetToData is an RVA: its offset in the section here, relocated
			// by the linker (IMAGE_REL_AMD64_ADDR32NB against the section).
			relocs = append(relocs, uint32(section.Len()))
			le(section, dataOff[i], uint32(len(r.data)), uint32(0), uint32(0))
		}
	}
	for _, r := range res {
		pad(section, 8)
		section.Write(r.data)
	}
	pad(section, 8)

	const fileHeader, sectionHeader, relocSize = 20, 40, 10
	raw := uint32(fileHeader + sectionHeader)
	relocAt := raw + uint32(section.Len())
	symbolsAt := relocAt + uint32(len(relocs))*relocSize
	out := new(bytes.Buffer)
	// IMAGE_FILE_HEADER: AMD64, one section, one symbol, no optional header.
	le(out, uint16(0x8664), uint16(1), uint32(0), symbolsAt, uint32(1), uint16(0), uint16(0))
	// The section header: initialized data, read only.
	out.WriteString(".rsrc\x00\x00\x00")
	le(out, uint32(0), uint32(0), uint32(section.Len()), raw, relocAt, uint32(0), uint16(len(relocs)), uint16(0), uint32(0x40000040))
	out.Write(section.Bytes())
	for _, off := range relocs {
		le(out, off, uint32(0), uint16(3))
	}
	// The section's symbol (static, section 1), then an empty string table.
	out.WriteString(".rsrc\x00\x00\x00")
	le(out, uint32(0), int16(1), uint16(0), uint8(3), uint8(0))
	le(out, uint32(4))
	return out.Bytes()
}

// versionInfo is VS_VERSIONINFO with the names Windows shows. Without a
// version (the committed file) its numbers are 0 and it has no version
// text; with one, FileVersion and ProductVersion are the release's version
// as text (`lmice version` says the same) and its date as numbers.
func versionInfo(version, name string) ([]byte, error) {
	var ms, ls uint32
	if version != "" {
		var err error
		if ms, ls, err = numeric(version); err != nil {
			return nil, err
		}
	}
	fixed := new(bytes.Buffer)
	// VS_FIXEDFILEINFO: signature, structure 1.0, the file's and the
	// product's version, every flag known, none set, Windows NT, an
	// application.
	le(fixed, uint32(0xFEEF04BD), uint32(0x00010000), ms, ls, ms, ls, uint32(0x3F), uint32(0), uint32(0x00040004), uint32(1), uint32(0), uint32(0), uint32(0))
	pairs := [][2]string{{"CompanyName", companyName}, {"FileDescription", name}}
	if version != "" {
		pairs = append(pairs, [2]string{"FileVersion", version})
	}
	pairs = append(pairs, [2]string{"InternalName", name}, [2]string{"LegalCopyright", legalCopyright}, [2]string{"OriginalFilename", name + ".exe"}, [2]string{"ProductName", "lmice"})
	if version != "" {
		pairs = append(pairs, [2]string{"ProductVersion", version})
	}
	var strs [][]byte
	for _, kv := range pairs {
		value := utf16z(kv[1])
		strs = append(strs, block(kv[0], value, uint16(len(value)/2), 1, nil))
	}
	table := block("040904B0", nil, 0, 1, strs)
	stringInfo := block("StringFileInfo", nil, 0, 1, [][]byte{table})
	translation := new(bytes.Buffer)
	le(translation, uint16(langEnUS), uint16(0x04B0))
	varInfo := block("VarFileInfo", nil, 0, 1, [][]byte{block("Translation", translation.Bytes(), 4, 0, nil)})
	return block("VS_VERSION_INFO", fixed.Bytes(), uint16(fixed.Len()), 0, [][]byte{stringInfo, varInfo}), nil
}

// validName: lmice, lmice-app, or lmice and lowercase letters (lmicew), the
// names of lmice's own programs.
func validName(name string) bool {
	if name == "lmice-app" {
		return true
	}
	rest, ok := strings.CutPrefix(name, "lmice")
	return ok && strings.Trim(rest, "abcdefghijklmnopqrstuvwxyz") == ""
}

// numeric maps a release version to Windows' four 16-bit numbers: its
// date's year, month and day, then 0 (2026.11.21-9bc57d726b is
// 2026.11.21.0; the commit after the dash is no number).
func numeric(version string) (ms, ls uint32, err error) {
	date, _, _ := strings.Cut(version, "-")
	parts := strings.Split(date, ".")
	if len(parts) != 3 {
		return 0, 0, fmt.Errorf("version %q is not YYYY.MM.DD-COMMIT", version)
	}
	var n [3]uint32
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return 0, 0, fmt.Errorf("version %q is not YYYY.MM.DD-COMMIT", version)
		}
		n[i] = uint32(v)
	}
	return n[0]<<16 | n[1], n[2] << 16, nil
}

// ReadVersion reads the version information back from a built .exe or from
// this program's object: each string by its name, and the fixed numbers as
// "FileVersion#" and "ProductVersion#" (a.b.c.d).
func ReadVersion(file []byte) (map[string]string, error) {
	f, err := pe.NewFile(bytes.NewReader(file))
	if err != nil {
		return nil, err
	}
	s := f.Section(".rsrc")
	if s == nil {
		return nil, errors.New("no .rsrc section")
	}
	data, err := s.Data()
	if err != nil {
		return nil, err
	}
	// In an .exe a data entry's offset is an RVA; in the object it is the
	// offset in the section (the linker adds the section's address).
	base := s.VirtualAddress
	if f.OptionalHeader == nil {
		base = 0
	}
	inRange := func(at, n uint32) bool { return uint64(at)+uint64(n) <= uint64(len(data)) }
	u32 := func(at uint32) uint32 { return binary.LittleEndian.Uint32(data[at:]) }
	// first is the entry of directory dir with this id, or its first entry.
	first := func(dir, id uint32, anyID bool) (uint32, bool) {
		if !inRange(dir, 16) {
			return 0, false
		}
		count := uint32(binary.LittleEndian.Uint16(data[dir+12:])) + uint32(binary.LittleEndian.Uint16(data[dir+14:]))
		for i := uint32(0); i < count; i++ {
			e := dir + 16 + i*8
			if inRange(e, 8) && (anyID || u32(e) == id) {
				return u32(e + 4), true
			}
		}
		return 0, false
	}
	const subdir = 0x80000000
	// The type's directory, then its name's, then the language's data entry.
	at, ok := first(0, rtVersion, false)
	for step := 0; step < 2 && ok; step++ {
		if ok = at&subdir != 0; ok {
			at, ok = first(at&^subdir, 0, true)
		}
	}
	if !ok || at&subdir != 0 || !inRange(at, 16) || u32(at) < base {
		return nil, errors.New("no version information")
	}
	off, size := u32(at)-base, u32(at+4)
	if !inRange(off, size) {
		return nil, errors.New("version information outside its section")
	}
	return parseVersionInfo(data[off : off+size])
}

// node is one version-information block as read: where it ends, where its
// value and its children start, its value's length, its type and its key.
type node struct {
	end, value, children uint32
	valueLen, kind       uint16
	key                  string
}

var errMalformed = errors.New("malformed version information")

// parseVersionInfo reads VS_VERSIONINFO: its fixed numbers and every
// string of its StringFileInfo.
func parseVersionInfo(b []byte) (map[string]string, error) {
	text := func(from, to uint32) (string, uint32) {
		var s []uint16
		at := from
		for ; at+2 <= to; at += 2 {
			c := binary.LittleEndian.Uint16(b[at:])
			if c == 0 {
				break
			}
			s = append(s, c)
		}
		return string(utf16.Decode(s)), at + 2
	}
	read := func(off uint32) (node, error) {
		if uint64(off)+6 > uint64(len(b)) {
			return node{}, errMalformed
		}
		n := node{end: off + uint32(binary.LittleEndian.Uint16(b[off:])), valueLen: binary.LittleEndian.Uint16(b[off+2:]), kind: binary.LittleEndian.Uint16(b[off+4:])}
		if n.end > uint32(len(b)) || n.end < off+6 {
			return node{}, errMalformed
		}
		var after uint32
		n.key, after = text(off+6, n.end)
		n.value = align(after, 4)
		size := uint32(n.valueLen)
		if n.kind == 1 {
			size *= 2
		}
		n.children = align(n.value+size, 4)
		return n, nil
	}
	var walk func(n node, depth int, each func(node, int)) error
	walk = func(n node, depth int, each func(node, int)) error {
		for at := n.children; at+6 <= n.end; {
			c, err := read(at)
			if err != nil || c.end > n.end {
				return errMalformed
			}
			each(c, depth)
			if err := walk(c, depth+1, each); err != nil {
				return err
			}
			at = align(c.end, 4)
		}
		return nil
	}
	root, err := read(0)
	if err != nil || root.key != "VS_VERSION_INFO" || root.valueLen < 52 || uint64(root.value)+52 > uint64(root.end) {
		return nil, errMalformed
	}
	le32 := func(i uint32) uint32 { return binary.LittleEndian.Uint32(b[root.value+i:]) }
	dotted := func(ms, ls uint32) string {
		return fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xFFFF, ls>>16, ls&0xFFFF)
	}
	info := map[string]string{
		"FileVersion#":    dotted(le32(8), le32(12)),
		"ProductVersion#": dotted(le32(16), le32(20)),
	}
	// StringFileInfo (depth 0), its table (1), the strings (2).
	inStrings := false
	err = walk(root, 0, func(n node, depth int) {
		switch depth {
		case 0:
			inStrings = n.key == "StringFileInfo"
		case 2:
			if inStrings && n.kind == 1 {
				info[n.key], _ = text(n.value, n.end)
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

// block is one version-information block: its length, its value's length
// (in words for text, bytes otherwise), its type (1 text), its key, the
// value and its children, each 4-byte aligned.
func block(key string, value []byte, valueLength, kind uint16, children [][]byte) []byte {
	b := new(bytes.Buffer)
	le(b, uint16(0), valueLength, kind)
	b.Write(utf16z(key))
	pad(b, 4)
	b.Write(value)
	for _, c := range children {
		pad(b, 4)
		b.Write(c)
	}
	out := b.Bytes()
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	return out
}

func utf16z(s string) []byte {
	b := new(bytes.Buffer)
	for _, u := range utf16.Encode([]rune(s)) {
		le(b, u)
	}
	le(b, uint16(0))
	return b.Bytes()
}

func le(b *bytes.Buffer, values ...any) {
	for _, v := range values {
		_ = binary.Write(b, binary.LittleEndian, v)
	}
}

func pad(b *bytes.Buffer, to int) {
	for b.Len()%to != 0 {
		b.WriteByte(0)
	}
}

func align(v, to uint32) uint32 { return (v + to - 1) / to * to }
