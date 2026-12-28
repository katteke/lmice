// lmice config notes -d D: the notes coding agents start from (notes.md,
// repos.toml, notes/agents/ and notes/skills/ beside lmice.toml) copied one way from
// this controller onto another Linux or macOS device of the fleet, so the
// agents there read the same instructions and skills. The notes folder is
// a plain folder (no repository to clone), so this copy is how it reaches
// another device; the skills settings then link it (lmice skills install).
// A file there that differs is kept as .bak-DATE before it is written;
// nothing is deleted, and what is only there stays.
package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// notesParts are the parts of ~/.config/linuxmice an agent starts from:
// the fleet's facts, repository rules, the agents' rules and open list, and
// the fleet's own skills. The rest of notes/ (reports, screenshots) stays on
// the controller.
var notesParts = []string{"notes.md", "repos.toml", "notes/agents", "notes/skills"}

// notesFiles are the files of notesParts under base, relative to it,
// sorted: symlinks to files and directories in notesParts are followed so
// linked notes folders work; kept copies (.bak-*), caches, .git entries,
// broken symlinks, and directory symlinks inside a walked folder are left out.
func notesFiles(base string) ([]string, error) {
	var files []string
	for _, part := range notesParts {
		root := filepath.Join(base, filepath.FromSlash(part))
		info, err := os.Stat(root)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		if !info.IsDir() {
			if info.Mode().IsRegular() && !strings.Contains(filepath.Base(root), ".bak") {
				files = append(files, filepath.ToSlash(part))
			}
			continue
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if name == "__pycache__" || name == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if name == ".git" || strings.Contains(name, ".bak") {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				fi, err := os.Stat(p)
				if err != nil {
					if os.IsNotExist(err) {
						return nil
					}
					return err
				}
				if fi.IsDir() || !fi.Mode().IsRegular() {
					return nil
				}
			} else if !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(resolved, p)
			if err != nil {
				return err
			}
			files = append(files, path.Join(filepath.ToSlash(part), filepath.ToSlash(rel)))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

// notesArchive is files under base as a gzipped tar.
func notesArchive(base string, files []string) ([]byte, int64, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	var size int64
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(rel)))
		if err != nil {
			return nil, 0, err
		}
		size += int64(len(raw))
		if err := tw.WriteHeader(&tar.Header{Name: rel, Mode: 0o600, Size: int64(len(raw)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return nil, 0, err
		}
		if _, err := tw.Write(raw); err != nil {
			return nil, 0, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, 0, err
	}
	if err := gz.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), size, nil
}

// notesCopyScript unpacks the archive on the device into
// ~/.config/linuxmice: a file that is the same stays, one that differs is
// kept as .bak-DATE first, readable by its owner alone (umask 077).
func notesCopyScript(archive []byte, date string) string {
	enc := base64.StdEncoding.EncodeToString(archive)
	var lines []string
	for len(enc) > 76 {
		lines = append(lines, enc[:76])
		enc = enc[76:]
	}
	lines = append(lines, enc)
	return `umask 077
d="$HOME/.config/linuxmice"
t=$(mktemp -d "${TMPDIR:-/tmp}/lmice-notes.XXXXXX") || { echo "error=no temporary folder"; exit 0; }
cat > "$t/n.b64" <<'LMICE_NOTES_END'
` + strings.Join(lines, "\n") + `
LMICE_NOTES_END
if ! { base64 -d < "$t/n.b64" > "$t/n.tgz" 2>/dev/null || base64 -D < "$t/n.b64" > "$t/n.tgz"; }; then echo "error=base64 could not read the copy"; rm -rf "$t"; exit 0; fi
mkdir "$t/x" && tar -xzf "$t/n.tgz" -C "$t/x" || { echo "error=tar could not unpack the copy"; rm -rf "$t"; exit 0; }
( cd "$t/x" && find . -type f ) | sort | while IFS= read -r f; do
  f=${f#./}; dst="$d/$f"
  if [ -f "$dst" ] && cmp -s "$t/x/$f" "$dst"; then echo "same=$f"; continue; fi
  mkdir -p "$(dirname "$dst")" || { echo "error=$f: its folder could not be made"; continue; }
  if [ -e "$dst" ]; then b="$dst.bak-` + date + `"; [ -e "$b" ] && b="$b-$(date +%H%M%S)"; cp -p "$dst" "$b" || { echo "error=$f: no copy kept, not written"; continue; }; fi
  cp "$t/x/$f" "$dst" && echo "wrote=$f" || echo "error=$f: not written"
done
rm -rf "$t"`
}

func configNotes(opts cli.Options, out io.Writer) (err error) {
	if opts.Fleet || len(opts.Devices) != 1 {
		return cli.UsageError("lmice config notes -d DEVICE [-n | -y]: this controller's notes for agents (notes.md, repos.toml, notes/agents/, notes/skills/) copied onto one other device")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.ID == this {
		return cli.UsageError("lmice config notes copies this device's notes onto another: -d names another device")
	}
	if m.Windows {
		return cli.UsageError(m.ID + " is a Windows PC: there lmice agents setup brings the agents' instructions; lmice config notes serves a Linux or macOS device")
	}
	base := filepath.Join(fleetHome(), ".config", "linuxmice")
	files, err := notesFiles(base)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no notes here to copy: %s holds none of %s", base, strings.Join(notesParts, ", "))
	}
	archive, size, err := notesArchive(base, files)
	if err != nil {
		return err
	}
	date := time.Now().Format("2006-01-02")
	fmt.Fprintf(out, "lmice config notes: %d file(s), %d KB, from %s onto %s: %s.\n", len(files), (size+1023)/1024, base, m.ID, strings.Join(notesParts, ", "))
	fmt.Fprintln(out, "A file there that differs is kept as .bak-"+date+" first; nothing is deleted; the files are readable by their owner alone.")
	question := fmt.Sprintf("Copy %d notes file(s) (%s) from this device onto %s, a differing file there kept as .bak-%s first?", len(files), strings.Join(notesParts, ", "), m.ID, date)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("config.notes", question, err) }()
	output, _, err := scriptOn(m, this, notesCopyScript(archive, date), "", 180*time.Second)
	if err != nil {
		return err
	}
	wrote, same, failed := notesCounts(output)
	fmt.Fprintf(out, "%s: %d file(s) written, %d the same already.\n", m.ID, wrote, same)
	if len(failed) > 0 {
		return fmt.Errorf("%s: %s", m.ID, strings.Join(failed, "; "))
	}
	if wrote+same != len(files) {
		return fmt.Errorf("%s: %d of %d file(s) confirmed: %s", m.ID, wrote+same, len(files), cmp.Or(lastLine(output), "no answer"))
	}
	fmt.Fprintf(out, "Next: lmice skills install --all --replace --device %s links them for its coding agents.\n", m.ID)
	return nil
}

// notesCounts reads the copy script's answer.
func notesCounts(output string) (wrote, same int, failed []string) {
	for _, l := range strings.Split(output, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "wrote="):
			wrote++
		case strings.HasPrefix(l, "same="):
			same++
		case strings.HasPrefix(l, "error="):
			failed = append(failed, strings.TrimPrefix(l, "error="))
		}
	}
	return wrote, same, failed
}
