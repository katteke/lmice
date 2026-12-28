package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// The ops a store step may name: each op's tunnel, checked; anything else
// is refused before the store is touched.
func TestServerJoinStoreOpsAreChecked(t *testing.T) {
	for _, ops := range [][]string{nil, {"ready:lmice0"}, {"new"}, {"new:"}, {"new:a;b"}, {"replace:../x"}, {"delete:lmice0"}, {"restore:lmice0", "bogus"}} {
		if _, err := serverJoinStoreParse(ops); err == nil {
			t.Errorf("%q accepted", ops)
		}
	}
	got, err := serverJoinStoreParse([]string{"ready", "new:lmice0", "drop-old:lmice0"})
	if err != nil || len(got) != 3 || got[1] != [2]string{"new", "lmice0"} {
		t.Errorf("%v %v", got, err)
	}
}

// The task runs as Local System with the highest run level, no trigger,
// and no battery condition; its command is the copy in the step's folder
// with the run's arguments. Task Scheduler reads it in UTF-16 with a byte
// order mark.
func TestServerJoinStoreTaskXML(t *testing.T) {
	dir := `C:\ProgramData\lmice-join-0123456789abcdef`
	b, err := serverJoinStoreTaskXML(dir+`\lmice.exe`, dir, []string{"new:lmice0"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 2 || b[0] != 0xFF || b[1] != 0xFE || len(b)%2 != 0 {
		t.Fatalf("not UTF-16 with a byte order mark: % x", b[:min(len(b), 4)])
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 2; i < len(b); i += 2 {
		units = append(units, uint16(b[i])|uint16(b[i+1])<<8)
	}
	x := string(utf16.Decode(units))
	for _, want := range []string{
		"<UserId>S-1-5-18</UserId>",
		"<RunLevel>HighestAvailable</RunLevel>",
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"<Command>" + dir + `\lmice.exe</Command>`,
		"<Arguments>server join --system-store " + dir + " --ops new:lmice0</Arguments>",
	} {
		if !strings.Contains(x, want) {
			t.Errorf("no %q in:\n%s", want, x)
		}
	}
	if strings.Contains(x, "<Triggers") || strings.Contains(x, "LogonType") {
		t.Errorf("a trigger or a logon type in:\n%s", x)
	}
}

// The ops stop at the first failure and say which were done; a store
// that holds the tunnel already refuses "new" before it writes anything.
func TestServerJoinStoreOpsStopAtAFailure(t *testing.T) {
	f := newJoinFakes(t)
	// Nothing kept aside: the restore fails, and the ops after it do not run.
	res := serverJoinStoreRunOps("", []string{"ready", "restore:lmice0", "drop-old:lmice0"})
	if res.Error == "" || len(res.Done) != 1 || res.Done[0] != "ready" {
		t.Errorf("restore with no kept file: %+v", res)
	}
	// A tunnel in the store already: a new one is refused before any write.
	store := filepath.Join(f.dir, "Data", "Configurations")
	os.WriteFile(filepath.Join(store, "lmice0.conf.dpapi"), []byte("sealed"), 0o600)
	res = serverJoinStoreRunOps("[Interface]\n", []string{"new:lmice0"})
	if !strings.Contains(res.Error, "already") || len(res.Done) != 0 || fileThere(filepath.Join(store, "lmice0.conf")) {
		t.Errorf("new over a tunnel: %+v", res)
	}
}

// The result file holds no key: it has the ops done and the first failure's
// words, and nothing of the text the ops took.
func TestServerJoinStoreResultHoldsNoKey(t *testing.T) {
	f := newJoinFakes(t)
	f.manager = true
	secret := "PRIVATE-KEY-MARKER-0123"
	res := serverJoinStoreRunOps("[Interface]\nPrivateKey = "+secret+"\n", []string{"ready", "new:lmice0"})
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), secret) {
		t.Errorf("a key in the result: %s", raw)
	}
	if res.Schema != serverJoinStoreSchema {
		t.Errorf("schema %q", res.Schema)
	}
}

// The tunnel's file takes an MTU of 1280 (serverJoinConf's comment says why).
func TestServerJoinConfSetsTheMTU(t *testing.T) {
	c := serverJoinConf(joinPrivate, "", serverJoinHub{hubKey: testHubKey, address: "10.78.0.2", endpoint: "192.0.2.10:51820", allowed: "10.78.0.0/24"})
	if !strings.Contains(c, "[Interface]\nPrivateKey = "+joinPrivate+"\nAddress = 10.78.0.2/32\nMTU = 1280\n\n[Peer]\n") {
		t.Errorf("no MTU in the [Interface]:\n%s", c)
	}
}
