package fleetfile

import (
	"os"
	"testing"

	"linuxmice/lmicego/internal/testhome"
)

// No test reads or writes the person's home: the tests get one of their
// own (testhome.Throwaway), as main's TestMain gives its tests.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lmice-fleetfile-test-")
	if err != nil {
		panic(err)
	}
	testhome.Throwaway(dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
