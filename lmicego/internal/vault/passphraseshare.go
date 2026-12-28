package vault

// Exported views of the generated passphrase (vaultpassphrase.go and
// passphrasereveal.go), for lmice keys protect: the same wordlist, screen,
// reveal window and typing back, so a key's passphrase is made and shown
// exactly as a vault's. Nothing here changes what the vault does.

import "io"

// PassphraseDefaultWords is the words of a generated passphrase by default.
const PassphraseDefaultWords = passphraseDefaultWords

// NewPassphrase is n words of the EFF list from crypto/rand; the caller
// wipes it with Wipe.
func NewPassphrase(n int) ([]byte, error) { return newPassphrase(n) }

// PassphraseStrength says the strength of n words in one phrase.
func PassphraseStrength(n int) string { return passphraseStrength(n) }

// PassphraseKeepassHint names KeePassXC when it is installed here.
func PassphraseKeepassHint() string { return keepassHint() }

// SamePassphrase compares what was typed back with the phrase.
func SamePassphrase(typed string, phrase []byte) bool { return samePassphrase(typed, phrase) }

// PassphraseScreen is the terminal a generated passphrase may be shown on;
// ok is false in an agent's shell or without a terminal.
func PassphraseScreen() (screen io.Writer, typeBack func() (string, error), ok bool) {
	return passphraseScreen()
}

// PassphraseNoScreen is why a passphrase is not shown without a terminal.
const PassphraseNoScreen = passphraseNoScreen

// ShowPassphrase shows text, which holds a passphrase, once on the person's
// screen and clears it after Enter (passphrasereveal.go).
func ShowPassphrase(screen io.Writer, text []byte) error { return passphraseReveal(screen, text) }
