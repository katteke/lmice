package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"linuxmice/lmicego/internal/vault"
)

// main's own copies of the vault's test helpers (internal/vault's
// vault_test.go and vaultbroker_test.go), for main's tests that need a
// vault: the release, setup copy, agents box, private and reach tests. A
// package's tests cannot share another's, so each keeps its copy; keep the
// two alike.

// vaultTestSetup gives the vault a home of its own, a stand-in for the age
// program (hex, not encryption: the test reads what was written), a change
// log of its own, and says whether a person asks.
func vaultTestSetup(t *testing.T, person bool) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", filepath.Join(home, "no-fleet"))
	vaultTestStubs(t, home, person)
	return home
}

// vaultTestStubs: the stand-ins alone, in the home a test has already.
func vaultTestStubs(t *testing.T, home string, person bool) {
	t.Helper()
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	// lmice's state under the test's home (a rekey drops the kept kex answer).
	t.Setenv("XDG_STATE_HOME", "")
	for _, name := range []string{"CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "LMICE_VIA"} {
		if _, ok := os.LookupEnv(name); ok {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
	}
	age, keygen, recipient, person0 := vault.Age, vault.Keygen, vault.Recipient, vault.Person
	t.Cleanup(func() { vault.Age, vault.Keygen, vault.Recipient, vault.Person = age, keygen, recipient, person0 })
	vault.Age = func(args []string, input []byte) ([]byte, error) {
		if len(args) == 4 && args[0] == "-d" && args[1] == "-i" {
			if _, err := os.Stat(args[2]); err != nil {
				return nil, errors.New("age: no identity")
			}
			raw, err := os.ReadFile(args[3])
			if err != nil {
				return nil, err
			}
			body, ok := strings.CutPrefix(string(raw), "test-age\n")
			if !ok {
				return nil, errors.New("age: not an age file")
			}
			return hex.DecodeString(body)
		}
		if len(args) < 2 || args[0] != "-r" {
			return nil, fmt.Errorf("age: unexpected %v", args)
		}
		return []byte("test-age\n" + hex.EncodeToString(input)), nil
	}
	vault.Keygen = func(path string) error { return os.WriteFile(path, []byte("AGE-SECRET-KEY-1TEST\n"), 0o600) }
	vault.Recipient = func(string) (string, error) { return "age1testrecipient", nil }
	vault.Person = func() bool { return person }
}

func vaultCmd(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	name, opts, err := cli.ParseExecAware(append([]string{"vault"}, args...))
	if err != nil || name != "vault" {
		t.Fatalf("parse %v: %q %v", args, name, err)
	}
	var out bytes.Buffer
	err = vault.Run(opts, strings.NewReader(stdin), &out)
	return out.String(), err
}

// vaultAddTestSecret makes work/NAME as the owner would.
func vaultAddTestSecret(t *testing.T, name, value string, flags ...string) {
	t.Helper()
	person := vault.Person
	vault.Person = func() bool { return true }
	defer func() { vault.Person = person }()
	if _, err := vaultCmd(t, "", "init", "-y"); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, value+"\n", append([]string{"add", "work/" + name, "-y"}, flags...)...); err != nil {
		t.Fatal(err)
	}
}

// brokerSignKey, when set, is the release key brokerOwner keeps as
// work/release (a signing secret that asks first) and starts the broker
// with open (serve --sign work/release).
var brokerSignKey *minisign.Key

// testReleaseKey is a release key from fixed bytes.
func testReleaseKey(t *testing.T, seed byte) minisign.Key {
	t.Helper()
	k, err := minisign.NewKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 40)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testChecksum(file string) []byte {
	sum := sha256.Sum256([]byte("archive " + file))
	return []byte(hex.EncodeToString(sum[:]) + "  " + file + "\n")
}

// TestVaultBrokerHelperServes is the broker brokerOwner starts: this test
// binary again, in the vault owner's home, as a person who said yes.
func TestVaultBrokerHelperServes(t *testing.T) {
	socket := os.Getenv("LMICE_BROKER_SOCKET")
	if socket == "" {
		t.Skip("started by brokerOwner")
	}
	// The test binary gives itself a home of its own; the owner's is this.
	setTestHome(t, os.Getenv("LMICE_BROKER_HOME"))
	vaultTestStubs(t, os.Getenv("LMICE_BROKER_HOME"), true)
	if err := vault.Serve(cli.Options{Yes: true}, socket, os.Getenv("LMICE_BROKER_SIGN"), os.Stdout); err != nil {
		t.Fatal(err)
	}
}

// socketDir is a folder for a test's socket: short (a socket's path has
// 108 bytes at most), in TEMP or LMICE_TEST_SOCKETS. A process of a
// packaged app (a coding agent's desktop app) cannot bind or connect a
// socket in AppData, which Windows redirects for it: there the test is
// skipped unless LMICE_TEST_SOCKETS names a folder outside AppData.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("LMICE_TEST_SOCKETS"), "lmb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// TEMP may let a group in (a coding agent's sandbox users), which the
	// broker rightly refuses: the folder is closed to all but this account
	// and SYSTEM, as its fix says.
	if runtime.GOOS == "windows" {
		me, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v %s", err, out)
		}
	}
	probe := filepath.Join(dir, "probe.sock")
	ln, err := net.Listen("unix", probe)
	if err == nil {
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.Close()
			}
		}()
		var c net.Conn
		if c, err = net.Dial("unix", probe); err == nil {
			c.Close()
		}
	}
	if err != nil {
		t.Skipf("a Unix socket does not work in %s (%v): run with LMICE_TEST_SOCKETS set to a folder outside AppData", dir, err)
	}
	ln.Close()
	os.Remove(probe)
	return dir
}

// brokerOwner makes the owner's vault in a home of its own and starts the
// broker there; the test goes on as the agent, in another home.
func brokerOwner(t *testing.T) (owner, agent, socket string) {
	t.Helper()
	owner = vaultTestSetup(t, true)
	vaultAddTestSecret(t, "pc1", "s3cret-Value!", "--user", "admin")
	var extra []string
	if brokerSignKey != nil {
		if err := vault.Store("work", "release", vault.Payload{Password: brokerSignKey.Secret()}, vault.Meta{Kind: "signing", Ask: true}); err != nil {
			t.Fatal(err)
		}
		extra = append(extra, "LMICE_BROKER_SIGN=work/release")
	}
	socket = filepath.Join(socketDir(t), "vault.sock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestVaultBrokerHelperServes$")
	cmd.Env = append(os.Environ(), "HOME="+owner, "USERPROFILE="+owner, "LMICE_BROKER_SOCKET="+socket, "LMICE_BROKER_HOME="+owner, "LINUXMICE_AUDIT_LOG="+filepath.Join(owner, "audit.jsonl"))
	cmd.Env = append(cmd.Env, extra...)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		if conn, err := net.Dial("unix", socket); err == nil {
			conn.Close()
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("the broker did not start:\n%s", log.String())
		}
	}
	agent = t.TempDir()
	setTestHome(t, agent)
	vault.Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "broker", socket, "-y"); err != nil {
		t.Fatal(err)
	}
	return owner, agent, socket
}
