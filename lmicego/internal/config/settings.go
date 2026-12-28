package config

// A command's settings part through the one loader, as lmice-go's commands
// read and write them (docs/research/2026-11-30-one-settings-file.md, step
// 3): lmice.toml's part when lmice.toml holds it, else the part's own file.

import (
	"fmt"
	"time"
)

// PartText is part name's settings as the text of its own file own:
// lmice.toml's part when lmice.toml in home holds it, else own's text. An
// error wrapping fs.ErrNotExist when neither has it.
func PartText(home, name, own string) ([]byte, error) {
	raw, _, err := ReadPart(home, name, own)
	return raw, err
}

// PartWritten puts text, the part's own file as a command just wrote it,
// into lmice.toml in home when lmice.toml is there (WritePart: only
// that part changes, the file before kept as .bak-DATE).
func PartWritten(home, name string, text []byte) error {
	if _, err := WritePart(home, name, string(text), time.Now()); err != nil {
		return fmt.Errorf("[%s] written to its own file, but not to lmice.toml: %w", name, err)
	}
	return nil
}
