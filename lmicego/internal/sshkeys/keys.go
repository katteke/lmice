// Package sshkeys lists and protects a person's own SSH private keys (lmice
// keys, lmice keys protect).
//
// Listing reads each private key file in ~/.ssh: its type, its public
// fingerprint (SHA256), whether a passphrase is needed, and the Host blocks
// of ~/.ssh/config that name it. Nothing of the key itself is returned.
//
// Protecting (protect.go) rewrites an unprotected key file with a passphrase
// in place, after checking the new file opens with it and has the same
// public key. The plain key is never kept as a copy by lmice.
package sshkeys

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Key is one private key file, as lmice keys shows it.
type Key struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	Type        string   `json:"type,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Protected   bool     `json:"protected"`
	Hosts       []string `json:"hosts"`
	Error       string   `json:"error,omitempty"`
}

// maxKeyFile is the largest file lmice reads as a key.
const maxKeyFile = 1 << 20

var headerRE = regexp.MustCompile(`^-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----$`)

// skipName: files of ~/.ssh that are never a private key.
func skipName(name string) bool {
	lower := strings.ToLower(name)
	// .NAME.protect-*: a copy Protect writes beside a key and renames over it;
	// one is left only when it stopped halfway
	return strings.HasSuffix(lower, ".pub") || strings.HasPrefix(lower, "known_hosts") ||
		strings.Contains(lower, ".protect-") ||
		lower == "config" || lower == "authorized_keys" || lower == "environment"
}

// isPrivateKeyFile: the first line is an OpenSSH or PEM private key header.
func isPrivateKeyFile(data []byte) bool {
	first, _, _ := bytes.Cut(data, []byte("\n"))
	return headerRE.MatchString(strings.TrimSpace(string(first)))
}

// Find lists the private keys in dir, ~/.ssh (not recursive), each with the Host
// blocks of its config that name it; home expands ~ in IdentityFile lines.
// A missing folder or config is no error.
func Find(dir, home string) ([]Key, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	hosts := IdentityHosts(filepath.Join(dir, "config"), dir, home)
	var keys []Key
	for _, e := range entries {
		// A link is not followed: protecting it in place would replace the
		// link and leave the key it points to plain.
		if e.IsDir() || e.Type()&fs.ModeSymlink != 0 || skipName(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := readKeyFile(path)
		if err != nil || !isPrivateKeyFile(data) {
			continue
		}
		k := Key{Name: e.Name(), Path: path, Hosts: hostsOf(hosts, path)}
		inspect(&k, data)
		Wipe(data)
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b Key) int { return strings.Compare(a.Name, b.Name) })
	return keys, nil
}

// inspect fills k from the key's bytes: type, fingerprint, protected or not.
func inspect(k *Key, data []byte) {
	raw, err := ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		k.Protected = true
		if missing.PublicKey != nil {
			k.Type = missing.PublicKey.Type()
			k.Fingerprint = ssh.FingerprintSHA256(missing.PublicKey)
		}
		return
	}
	if err != nil {
		k.Error = "not a key lmice reads: " + err.Error()
		return
	}
	pub, err := publicOf(raw)
	if err != nil {
		k.Error = "not a key lmice reads: " + err.Error()
		return
	}
	k.Type = pub.Type()
	k.Fingerprint = ssh.FingerprintSHA256(pub)
}

// readKeyFile reads a regular file of at most maxKeyFile bytes.
func readKeyFile(path string) ([]byte, error) {
	if fi, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file (a link or a folder is not read)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxKeyFile {
		return nil, errors.New("not a regular file of a key's size")
	}
	return io.ReadAll(f)
}

// Wipe overwrites b with zeros.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Comment is the comment of an unencrypted OpenSSH-format private key's
// bytes. A PEM key has none and gives "".
func Comment(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return "", nil
	}
	const magic = "openssh-key-v1\x00"
	b := block.Bytes
	if !bytes.HasPrefix(b, []byte(magic)) {
		return "", errors.New("not an OpenSSH key")
	}
	b = b[len(magic):]
	var cipher, priv []byte
	var err error
	if cipher, b, err = sshString(b); err != nil {
		return "", err
	}
	// kdfname and kdfoptions, then the number of keys and the public key.
	for range 2 {
		if _, b, err = sshString(b); err != nil {
			return "", err
		}
	}
	if len(b) < 4 || binary.BigEndian.Uint32(b) != 1 {
		return "", errors.New("a file of one key is read; this one is not")
	}
	b = b[4:]
	if _, b, err = sshString(b); err != nil {
		return "", err
	}
	if priv, _, err = sshString(b); err != nil {
		return "", err
	}
	if string(cipher) != "none" {
		return "", errors.New("the key is encrypted")
	}
	// The private section: two equal check words, the key type, the key's
	// numbers, then the comment.
	if len(priv) < 8 || binary.BigEndian.Uint32(priv) != binary.BigEndian.Uint32(priv[4:]) {
		return "", errors.New("the private section is damaged")
	}
	rest := priv[8:]
	keyType, rest, err := sshString(rest)
	if err != nil {
		return "", err
	}
	n, ok := numberFields(string(keyType))
	if !ok {
		return "", fmt.Errorf("key type %q is not read here", keyType)
	}
	for range n {
		if _, rest, err = sshString(rest); err != nil {
			return "", err
		}
	}
	comment, _, err := sshString(rest)
	return string(comment), err
}

// numberFields is how many strings of key numbers follow the key type in
// an OpenSSH private section, before the comment.
func numberFields(keyType string) (int, bool) {
	switch {
	case keyType == "ssh-ed25519":
		return 2, true
	case keyType == "ssh-rsa":
		return 6, true
	case keyType == "ssh-dss":
		return 5, true
	case strings.HasPrefix(keyType, "ecdsa-sha2-"):
		return 3, true
	}
	return 0, false
}

// sshString reads one length-prefixed string.
func sshString(b []byte) (str, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("short key")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("short key")
	}
	return b[4 : 4+n], b[4+n:], nil
}
