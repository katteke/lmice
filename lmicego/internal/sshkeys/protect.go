package sshkeys

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// ErrAlreadyProtected is returned for a key that has a passphrase already.
var ErrAlreadyProtected = errors.New("the key has a passphrase already")

// Protect gives the unprotected private key at path a passphrase, in place,
// and returns the plain key (for the agent) and its comment.
//
// The key is marshalled with phrase in memory and written to a new file
// beside the original, which gets the original's permissions. The new file
// is read back with phrase and its public key compared with the original's;
// only then is it renamed over the original. On any failure the original is
// untouched and the new file is removed.
func Protect(path string, phrase []byte) (raw any, comment string, err error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, "", err
	}
	defer Wipe(data)
	if !isPrivateKeyFile(data) {
		return nil, "", errors.New("not a private key file")
	}
	raw, err = ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		return nil, "", ErrAlreadyProtected
	}
	if err != nil {
		return nil, "", fmt.Errorf("the key could not be read: %v", err)
	}
	orig, err := publicOf(raw)
	if err != nil {
		return nil, "", err
	}
	comment, err = Comment(data)
	if err != nil {
		return nil, "", fmt.Errorf("the key's comment could not be read, so it is not rewritten: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(raw, comment, phrase)
	if err != nil {
		return nil, "", err
	}
	enc := pem.EncodeToMemory(block)
	defer Wipe(enc)

	tmp, err := writeBeside(path, enc)
	if err != nil {
		return nil, "", err
	}
	done := false
	defer func() {
		if !done {
			os.Remove(tmp)
		}
	}()
	if err := copyPerms(path, tmp); err != nil {
		return nil, "", fmt.Errorf("the permissions of %s could not be kept: %v", filepath.Base(path), err)
	}
	back, err := os.ReadFile(tmp)
	if err != nil {
		return nil, "", err
	}
	defer Wipe(back)
	check, err := ssh.ParseRawPrivateKeyWithPassphrase(back, phrase)
	if err != nil {
		return nil, "", fmt.Errorf("the protected copy does not open with the new passphrase: %v", err)
	}
	pub, err := publicOf(check)
	if err != nil || !bytes.Equal(pub.Marshal(), orig.Marshal()) {
		return nil, "", errors.New("the protected copy has another public key: the original is kept")
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, "", fmt.Errorf("the protected key could not replace the original: %v", err)
	}
	done = true
	return raw, comment, nil
}

// publicOf is the public key of a parsed private key.
func publicOf(raw any) (ssh.PublicKey, error) {
	s, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, err
	}
	return s.PublicKey(), nil
}

// writeBeside writes data to a new file in path's folder, synced, and
// returns its name.
func writeBeside(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".protect-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// Open reads the protected private key at path with phrase and returns it
// plain, for the agent. A key that does not open with phrase is an error
// that says so; the file is not changed.
func Open(path string, phrase []byte) (any, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	defer Wipe(data)
	if !isPrivateKeyFile(data) {
		return nil, errors.New("not a private key file")
	}
	raw, err := ssh.ParseRawPrivateKeyWithPassphrase(data, phrase)
	if err != nil {
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, ErrWrongPassphrase
		}
		return nil, err
	}
	return raw, nil
}

// ErrWrongPassphrase: the key does not open with the passphrase given.
var ErrWrongPassphrase = errors.New("it does not open with this passphrase")
