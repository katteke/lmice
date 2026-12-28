package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestAgentsVoiceWAV(t *testing.T) {
	b := make([]byte, maxVoiceBytes)
	copy(b, "RIFF")
	copy(b[8:], "WAVEfmt ")
	copy(b[36:], "data")
	for i, v := range map[int]uint32{4: maxVoiceBytes - 8, 16: 16, 20: 65537, 24: 16000, 28: 32000, 32: 16<<16 | 2, 40: maxVoiceBytes - 44} {
		binary.LittleEndian.PutUint32(b[i:], v)
	}
	if !voiceWAV(b) {
		t.Fatal("valid minute rejected")
	}
	for i := range b[:44] {
		b[i] ^= 1
		if voiceWAV(b) {
			t.Fatalf("accepted corrupted field at %d", i)
		}
		b[i] ^= 1
	}
	for _, raw := range [][]byte{nil, b[:44], b[:45], append(b, 0, 0)} {
		if voiceWAV(raw) {
			t.Fatal("invalid length accepted")
		}
	}
}

func TestAgentsVoiceSetup(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	src := filepath.Join(home, "fixture")
	if err := os.WriteFile(src, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))
	dir := filepath.Join(home, ".local", "share", "linuxmice", "voice")
	args := []string{src, sum, src, "bad"}
	if installVoice(dir, args) == nil {
		t.Fatal("accepted wrong model")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("left partial installation")
	}
	args[3] = sum
	if err := installVoice(dir, args); err != nil {
		t.Fatal(err)
	}
	if installVoice(dir, args) == nil {
		t.Fatal("overwrote installation")
	}
	for _, arg := range [][]string{{"voice", "transcribe", "xx"}, {"voice", "transcribe", "en"}, {"voice", "setup"}} {
		if runAgentsVoice(cli.Options{Rest: arg}, bytes.NewReader([]byte("invalid")), io.Discard) == nil {
			t.Fatal("accepted invalid request")
		}
	}
	if runAgentsVoice(cli.Options{Rest: []string{"voice"}, Fleet: true}, unreadableChat{}, io.Discard) == nil {
		t.Fatal("accepted fleet")
	}
}
