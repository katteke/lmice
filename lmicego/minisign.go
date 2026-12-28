package main

// minisign signatures checked in-process (crypto/ed25519 and an in-house
// BLAKE2b-512 from RFC 7693), so a release's signature is checked wherever
// lmice-go runs, with or without the minisign program: a check that passed
// because minisign was not installed was no check (a head's install site
// built on a Debian server, which has no minisign).
// The same format and rules as the Rust verifier
// (crates/lmice/src/security/release_signature.rs): a public key is
// "Ed" + key id (8) + Ed25519 key (32); a signature line is "ED" (the
// file's BLAKE2b-512 signed, minisign's default and what the release host
// makes) + key id + signature (64); the trusted comment is signed with the
// signature by the global signature. The legacy "Ed" form (the file itself
// signed) is refused: minisign's format says "support for the legacy one is
// optional and should not be done by default".

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"os"
	"path/filepath"
	"strings"
)

const toolsVerifySchema = "linuxmice.tools.verify.v1"

// toolsVerifyReport is what lmice tools verify says. Checked: "ok" (the
// release key signed this build), "refused" (it did not, or the file does
// not match its checksum) or "unread" (a file is not there to check).
type toolsVerifyReport struct {
	Schema  string `json:"schema_version"`
	File    string `json:"file"`
	Checked string `json:"checked"`
	Detail  string `json:"detail"`
}

// toolsVerify is lmice tools verify FILE: FILE (a release archive) against
// FILE.sha256 beside it and that checksum's signature, FILE.sha256.minisig,
// against lmice's release key, here in-process. The install line's
// PowerShell asks the lmice.exe in use for it before it installs an update
// (Windows PowerShell has no Ed25519). Read-only; exit 0 only for "ok".
func toolsVerify(opts cli.Options, words []string, out io.Writer) error {
	if len(words) != 1 || strings.HasPrefix(words[0], "-") {
		return cli.UsageError("usage: lmice tools verify FILE (a release archive, with FILE.sha256 and FILE.sha256.minisig beside it) [-o json]")
	}
	path, err := filepath.Abs(words[0])
	if err != nil {
		return err
	}
	dir, file := filepath.Dir(path), filepath.Base(path)
	tool, _, _ := strings.Cut(file, "-")
	r := toolsVerifyReport{Schema: toolsVerifySchema, File: path, Checked: "ok", Detail: "its checksum and its signature by lmice's release key checked"}
	for _, part := range []string{"", ".sha256", ".sha256.minisig"} {
		if _, err := os.Stat(filepath.Join(dir, file+part)); err != nil {
			r.Checked, r.Detail = "unread", fmt.Sprintf("%s%s is not there to check", file, part)
		}
	}
	if r.Checked == "ok" {
		if err := checkRelease(dir, tool, file); err != nil {
			r.Checked, r.Detail = "refused", err.Error()
		}
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "%s %s: %s\n", r.Checked, file, r.Detail)
	}
	if r.Checked != "ok" {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

// releaseSignatureCheck: CHECKSUM (a .sha256 file's text) is signed by KEY
// for exactly FILE (trusted comment "lmice release FILE", as lmice tools
// publish signs) and names FILE.
func releaseSignatureCheck(key, file string, checksum []byte, sig string) error {
	comment, err := minisign.Verify(key, checksum, sig)
	if err != nil {
		return err
	}
	if comment != "lmice release "+file {
		return fmt.Errorf("the signature is for %q, not %s", comment, file)
	}
	if f := strings.Fields(string(checksum)); len(f) != 2 || f[1] != file {
		return fmt.Errorf("the checksum file names another file than %s", file)
	}
	return nil
}
