package qr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The grids are qrcodegen's (the Rust part's qr_rows), byte for byte: the
// goldens in testdata are its rows and its terminal text for the same
// texts. QR_REF_DIR names a folder of more (NAME.in, NAME.rows, NAME.text).
func TestRowsAreQrcodegens(t *testing.T) {
	dirs := []string{"testdata"}
	if dir := os.Getenv("QR_REF_DIR"); dir != "" {
		dirs = append(dirs, dir)
	}
	seen := 0
	for _, dir := range dirs {
		inputs, _ := filepath.Glob(filepath.Join(dir, "*.in"))
		for _, in := range inputs {
			text, err := os.ReadFile(in)
			if err != nil {
				t.Fatal(err)
			}
			base := strings.TrimSuffix(in, ".in")
			want, err := os.ReadFile(base + ".rows")
			if err != nil {
				t.Fatal(err)
			}
			rows := Rows(string(text), Medium)
			if got := strings.Join(rows, "\n") + "\n"; got != string(want) {
				t.Errorf("%s: rows differ (%d rows, want %d)", in, len(rows), strings.Count(string(want), "\n"))
				continue
			}
			wantText, err := os.ReadFile(base + ".text")
			if err != nil {
				t.Fatal(err)
			}
			if got := Text(rows, true) + "\n"; got != string(wantText) {
				t.Errorf("%s: text differs", in)
			}
			seen++
		}
	}
	if seen < 2 {
		t.Fatalf("%d texts compared", seen)
	}
}

func TestTooLongIsNoCode(t *testing.T) {
	if Rows(strings.Repeat("x", 3000), Medium) != nil {
		t.Fatal("3000 bytes do not fit")
	}
}
