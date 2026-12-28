package vault

// One writer at a time per vault: VAULT.lock beside the vault's key.
//
// Why: a rekey copies every entry into a new folder and swaps it in whole. A
// `vault add` or `remove` between the copy and the swap would land in the old
// folder and be lost with it, or be encrypted to the old key inside the new
// one. So rekey, protect, add (Store), remove, uses, ask and fix-pub each
// hold the vault's lock while they read and write it, and every write but
// rekey's refuses while a rekey has not finished (its VAULT.rekey-commit or a
// *.rekey-new part is there): the fix is to run the rekey again, which
// finishes a stopped swap or starts a stopped preparation over.
//
// The lock is a file made with O_EXCL holding the process's id. A lock whose
// process is gone (a crash, a closed window) is stale: the next taker removes
// it and takes it. Within one process the lock is re-entrant (protect writes
// its entries through Store while it holds the lock).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// vaultLockPath is vault v's lock file.
func vaultLockPath(v string) string { return filepath.Join(KeyDir(), v+".lock") }

var (
	vaultLocksMu sync.Mutex
	// vaultLocksHeld counts this process's holds of each lock path.
	vaultLocksHeld = map[string]int{}
)

// vaultLock takes vault v's lock for a write: refused while another lmice
// holds it, or while a rekey of v has not finished. The returned func lets
// it go.
func vaultLock(v string) (func(), error) { return vaultTakeLock(v, false) }

// vaultLockRekey takes vault v's lock for a rekey, which finishes or starts
// over what a stopped rekey left.
func vaultLockRekey(v string) (func(), error) { return vaultTakeLock(v, true) }

func vaultTakeLock(v string, rekey bool) (func(), error) {
	path := vaultLockPath(v)
	vaultLocksMu.Lock()
	defer vaultLocksMu.Unlock()
	if vaultLocksHeld[path] > 0 {
		vaultLocksHeld[path]++
		return func() { vaultLetGo(path) }, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	for try := 0; ; try++ {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, werr := f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			cerr := f.Close()
			if werr != nil || cerr != nil {
				_ = os.Remove(path)
				return nil, fmt.Errorf("the %s vault's lock %s could not be written: %v", v, path, errors.Join(werr, cerr))
			}
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("the %s vault's lock %s could not be made: %v", v, path, err)
		}
		pid, stale := vaultLockStale(path)
		if stale && try < 3 {
			_ = os.Remove(path)
			continue
		}
		return nil, fmt.Errorf("the %s vault is being changed by another lmice (process %d: a rekey, protect, add or remove); nothing was changed: run this again once it has finished (if no lmice runs, remove %s)", v, pid, path)
	}
	vaultLocksHeld[path] = 1
	if !rekey {
		if left := vaultRekeyLeft(v); len(left) > 0 {
			delete(vaultLocksHeld, path)
			_ = os.Remove(path)
			return nil, fmt.Errorf("a rekey of the %s vault has not finished (%s is there), and a change now would be lost by its swap or encrypted to the old key; nothing was changed: run lmice vault rekey %s --pq -y to finish it (a rekey stopped before its swap starts over), then this again", v, filepath.Base(left[0]), v)
		}
	}
	return func() { vaultLetGo(path) }, nil
}

func vaultLetGo(path string) {
	vaultLocksMu.Lock()
	defer vaultLocksMu.Unlock()
	if vaultLocksHeld[path]--; vaultLocksHeld[path] > 0 {
		return
	}
	delete(vaultLocksHeld, path)
	_ = os.Remove(path)
}

// vaultLockStale reads the lock's process id: stale when that process is
// gone, or when the file holds no id and is older than a few seconds (a
// taker that stopped between making it and writing its id).
func vaultLockStale(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		// Gone since the try: take it again.
		return 0, errors.Is(err, os.ErrNotExist)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		info, serr := os.Stat(path)
		return 0, serr == nil && time.Since(info.ModTime()) > 5*time.Second
	}
	if pid == os.Getpid() {
		// Not held by this process (the map says so): left by a process
		// with this id before.
		return pid, true
	}
	return pid, !vaultProcessAlive(pid)
}

// vaultRekeyLeft are the parts a rekey of vault v that has not finished left
// beside the vault: its commit record, its new folder, keys and public half,
// and WritePrivate's .new temporaries of them.
func vaultRekeyLeft(v string) []string {
	var left []string
	for _, p := range vaultRekeyPartPaths(v) {
		if Exists(p) {
			left = append(left, p)
		}
	}
	return left
}

// vaultRekeyPartPaths are every path a rekey of v writes before its swap
// ends, with the .new temporaries WritePrivate makes of them.
func vaultRekeyPartPaths(v string) []string {
	key := KeyPath(v)
	sealed := WrappedPath(v)
	paths := []string{
		filepath.Join(KeyDir(), v+".rekey-commit"),
		DataDir(v) + ".rekey-new",
	}
	for _, p := range []string{key + ".rekey-new", sealed + ".rekey-new", PubPath(v) + ".rekey-new", key + ".old.rekey-new"} {
		paths = append(paths, p, p+".new")
	}
	return paths
}
