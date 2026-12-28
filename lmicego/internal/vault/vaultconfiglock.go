package vault

// One change of vault.toml at a time: vault.toml.lock beside it.
//
// Why: vault.toml holds every vault's agents policy in one file, and each
// writer reads it, changes one thing and writes it whole. A vault's own
// lock (vaultlock.go) does not cover another vault's writer: a rekey of
// several vaults setting work's policy to never while `lmice vault agents
// personal ask` runs would each write what it read, and one change would be
// lost; both also write through the same vault.toml.new. So every writer
// goes through ConfigUpdate, which takes this lock, reads vault.toml
// as it is now and writes the change to that. Readers take no lock: the
// write is a rename, so a reader sees the file before or after it.
//
// The lock is a file made with O_EXCL holding the process's id, as a
// vault's: a lock whose process is gone is taken over. A change of
// vault.toml is short, so a writer waits for another's a few seconds
// rather than refusing. Within one process a mutex keeps two goroutines
// (the GUI's requests) apart; the lock is not re-entrant, and no change
// takes it twice.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// vaultConfigLockPath is vault.toml's lock file.
func vaultConfigLockPath() string { return ConfigPath() + ".lock" }

// vaultConfigLockWait is how long a change of vault.toml waits for
// another's (a variable: a test waits less).
var vaultConfigLockWait = 10 * time.Second

var vaultConfigMu sync.Mutex

// vaultConfigLock takes vault.toml's lock; the returned func lets it go.
func vaultConfigLock() (func(), error) {
	vaultConfigMu.Lock()
	path := vaultConfigLockPath()
	fail := func(err error) (func(), error) {
		vaultConfigMu.Unlock()
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fail(err)
	}
	deadline := time.Now().Add(vaultConfigLockWait)
	for {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, werr := f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			cerr := f.Close()
			if werr != nil || cerr != nil {
				_ = os.Remove(path)
				return fail(fmt.Errorf("vault.toml's lock %s could not be written: %v", path, errors.Join(werr, cerr)))
			}
			return func() {
				_ = os.Remove(path)
				vaultConfigMu.Unlock()
			}, nil
		}
		if errors.Is(err, os.ErrPermission) && time.Now().Before(deadline) {
			// On Windows a lock just removed while a scanner still holds
			// it refuses to be made again for a moment.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !errors.Is(err, os.ErrExist) {
			return fail(fmt.Errorf("vault.toml's lock %s could not be made: %v", path, err))
		}
		pid, stale := vaultLockStale(path)
		if time.Now().After(deadline) {
			return fail(fmt.Errorf("vault.toml is being changed by another lmice (process %d); nothing was changed: run this again once it has finished (if no lmice runs, remove %s)", pid, path))
		}
		if stale {
			_ = os.Remove(path)
			continue
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ConfigUpdate changes vault.toml under its lock: change gets what
// vault.toml holds now (readErr when it could not be read, c then as far
// as it was read) and says whether to write it. Every write of vault.toml
// goes through here.
func ConfigUpdate(change func(c *Config, readErr error) (bool, error)) error {
	unlock, err := vaultConfigLock()
	if err != nil {
		return err
	}
	defer unlock()
	c, readErr := ReadConfig()
	write, err := change(&c, readErr)
	if err != nil || !write {
		return err
	}
	return writeVaultConfig(c)
}

// linuxConfigUpdate serializes Linux vault.toml updates under vault.toml.lock
// while keeping saveLinuxConfig's exact on-disk formatting.
func linuxConfigUpdate(change func(c *Config) error) error {
	unlock, err := vaultConfigLock()
	if err != nil {
		return err
	}
	defer unlock()
	c, err := linuxConfig()
	if err != nil {
		return err
	}
	if err := change(&c); err != nil {
		return err
	}
	return saveLinuxConfig(c)
}

// vaultConfigSetNever sets vault v's agents policy to never (a sealed
// vault's), leaving the rest of vault.toml as it is now.
func vaultConfigSetNever(v string) error {
	return ConfigUpdate(func(c *Config, readErr error) (bool, error) {
		if readErr != nil {
			return false, readErr
		}
		if c.Agents[v] == "never" {
			return false, nil
		}
		if c.Agents == nil {
			c.Agents = map[string]string{}
		}
		c.Agents[v] = "never"
		return true, nil
	})
}
