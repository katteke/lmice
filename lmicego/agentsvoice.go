package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
)

const agentsVoiceHelp = `lmice agents voice
lmice agents voice setup ENGINE ENGINE_SHA256 MODEL MODEL_SHA256 -n|-y
lmice agents voice transcribe auto|en|nl < speech.wav

Report local dictation readiness. Setup installs a trusted standalone whisper-cli and a multilingual model once on Linux. Verify their sources before providing their SHA-256 digests. Transcribe takes at most one minute of 16 kHz mono 16-bit PCM WAV on stdin. The recognizer runs without network or home access. No audio or transcript is saved by this command.
`

const maxVoiceBytes = 44 + 60*32000

func agentsVoiceAsked(name string, rest []string) bool {
	return name == "agents" && len(rest) > 0 && rest[0] == "voice"
}

func voiceWAV(b []byte) bool {
	if len(b) <= 44 || len(b) > maxVoiceBytes || len(b)%2 != 0 {
		return false
	}
	u := binary.LittleEndian
	return string(b[:4]) == "RIFF" && int(u.Uint32(b[4:])) == len(b)-8 && string(b[8:16]) == "WAVEfmt " && u.Uint32(b[16:]) == 16 && u.Uint16(b[20:]) == 1 && u.Uint16(b[22:]) == 1 && u.Uint32(b[24:]) == 16000 && u.Uint32(b[28:]) == 32000 && u.Uint16(b[32:]) == 2 && u.Uint16(b[34:]) == 16 && string(b[36:40]) == "data" && int(u.Uint32(b[40:])) == len(b)-44
}

func voiceCopy(src, dst, digest string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
		return errors.New("expected a nonempty regular file")
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != digest {
		return errors.New("voice file checksum mismatch")
	}
	return closeErr
}

func installVoice(dir string, args []string) error {
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		return errors.New("voice destination already exists or is inaccessible")
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".voice-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := voiceCopy(args[0], filepath.Join(tmp, "whisper-cli"), args[1], 0500); err != nil {
		return err
	}
	if err := voiceCopy(args[2], filepath.Join(tmp, "model.bin"), args[3], 0400); err != nil {
		return err
	}
	return os.Rename(tmp, dir)
}

func runAgentsVoice(opts cli.Options, in io.Reader, out io.Writer) error {
	args := opts.Rest[1:]
	if cli.WantsHelp(args, true) {
		_, err := io.WriteString(out, agentsVoiceHelp)
		return err
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("voice runs on this machine")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".local", "share", "linuxmice", "voice")
	engine, model := filepath.Join(dir, "whisper-cli"), filepath.Join(dir, "model.bin")
	bw, err := exec.LookPath("bwrap")
	supported := runtime.GOOS == "linux" && err == nil
	if len(args) == 5 && args[0] == "setup" {
		if !supported {
			return errors.New("local voice requires Linux with bubblewrap")
		}
		if err := cli.Approve(opts, "Install the verified voice engine and model in "+dir+"?"); err != nil {
			return err
		}
		if err := installVoice(dir, args[1:]); err != nil {
			return err
		}
		args = nil
	}
	e, eErr := os.Lstat(engine)
	m, mErr := os.Lstat(model)
	ready := supported && eErr == nil && mErr == nil && e.Mode().IsRegular() && e.Mode()&0111 != 0 && m.Mode().IsRegular() && m.Size() > 0
	if len(args) == 0 {
		if opts.JSON {
			return json.NewEncoder(out).Encode(map[string]bool{"ready": ready})
		}
		if !ready {
			_, err = fmt.Fprintln(out, "Local voice unavailable. See lmice agents voice --help.")
			return err
		}
		_, err = fmt.Fprintln(out, "Local voice ready. Open Voice in the GUI to dictate.")
		return err
	}
	if len(args) != 2 || args[0] != "transcribe" || (args[1] != "auto" && args[1] != "en" && args[1] != "nl") {
		return cli.UsageError(agentsVoiceHelp)
	}
	if opts.DryRun {
		return cli.Approve(opts, "Transcribe up to one minute locally?")
	}
	if !ready {
		return errors.New("local voice is unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxVoiceBytes+1))
	if err != nil || !voiceWAV(raw) {
		return errors.New("expected up to one minute of mono 16 kHz PCM WAV")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bw, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--ro-bind", "/usr/lib", "/usr/lib", "--symlink", "usr/lib", "/lib", "--ro-bind-try", "/usr/lib64", "/usr/lib64", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", engine, "/recognizer", "--ro-bind", model, "/model", "--", "/recognizer", "-m", "/model", "-f", "-", "-l", args[1], "-nt", "-np", "-otxt", "-t", "2", "-ng")
	cmd.Stdin = bytes.NewReader(raw)
	result, err := cmd.Output()
	if err != nil {
		return errors.New("local speech recognition failed")
	}
	text := strings.TrimSpace(string(result))
	if opts.JSON {
		return json.NewEncoder(out).Encode(map[string]string{"text": text})
	}
	_, err = fmt.Fprintln(out, text)
	return err
}
