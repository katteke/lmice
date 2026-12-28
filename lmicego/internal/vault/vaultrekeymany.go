package vault

// lmice vault rekey VAULT VAULT... --pq [--generate], and --all: several
// vaults to post-quantum keys in one command, with one new passphrase.
//
// Why: each vault's key is sealed on its own, so a rekey of the work vault
// and a protect of the personal one were two commands, two new passphrases
// and up to seven prompts. Here age asks each sealed vault's current
// passphrase once (that cannot be fewer: only the person holds them, and
// each opens one key), then lmice makes one new passphrase, shows it once
// and has it typed back once, and seals every new key with it.
//
// With --generate a plain vault named is sealed too (as lmice vault protect
// would: its old plain key kept encrypted to the new one, then overwritten
// and removed, its agents policy never). The agents' vault is never sealed:
// named, it is refused; under --all it stays plain. A plain vault whose
// secrets agents use is refused before anything, as sealing it would cut
// them off; lmice vault protect moves those first.
//
// Each vault is rekeyed whole, or not at all, as a rekey of one is
// (vaultrekey.go), one after the other. Every check, every question and
// every current passphrase come before the first change: a wrong passphrase
// changes nothing anywhere. A failure in a later vault leaves the earlier
// ones done and says which, and what to type to finish.

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const vaultRekeyManySchema = "linuxmice.vault.rekey-many.v1"

// VaultRekeyManyReport is what a rekey of several vaults did.
type VaultRekeyManyReport struct {
	Schema string `json:"schema_version"`
	// Rekeyed: each vault done, as a rekey of one reports it.
	Rekeyed []VaultRekeyReport `json:"rekeyed"`
	// Skipped: a vault with nothing to do, and why.
	Skipped []string `json:"skipped"`
	// Failed: the vault that stopped the run, and NotStarted those after it.
	Failed     string   `json:"failed,omitempty"`
	NotStarted []string `json:"not_started"`
	Detail     string   `json:"detail"`
}

// vaultsWord names vaults in a sentence: "the work vault", "the work and
// personal vaults", "the a, b and c vaults".
func vaultsWord(vaults []string) string {
	switch len(vaults) {
	case 0:
		return "no vault"
	case 1:
		return "the " + vaults[0] + " vault"
	}
	return "the " + strings.Join(vaults[:len(vaults)-1], ", ") + " and " + vaults[len(vaults)-1] + " vaults"
}

// vaultsPossessive is vaultsWord's possessive: "the work vault's", "the work
// and personal vaults'".
func vaultsPossessive(vaults []string) string {
	if len(vaults) == 1 {
		return vaultsWord(vaults) + "'s"
	}
	return vaultsWord(vaults) + "'"
}

// vaultRekeyMany is `lmice vault rekey VAULT VAULT... --pq [--generate]` and
// `lmice vault rekey --all --pq [--generate]`.
func vaultRekeyMany(opts cli.Options, named []string, all, pq, generate bool, say io.Writer) (r VaultRekeyManyReport, err error) {
	r = VaultRekeyManyReport{Schema: vaultRekeyManySchema, Rekeyed: []VaultRekeyReport{}, Skipped: []string{}, NotStarted: []string{}}
	if !pq {
		return r, cli.UsageError("lmice vault rekey VAULT... --pq -n|-y: rekey makes a post-quantum key (--pq), the one kind it makes")
	}
	if all && len(named) > 0 {
		return r, cli.UsageError("--all is every vault: name vaults, or give --all, not both")
	}
	if generate && opts.JSON {
		return r, cli.UsageError("--generate shows the passphrase on this terminal, so it takes no -o json")
	}
	c, err := ReadConfig()
	if err != nil {
		return r, err
	}
	vaults := []string{}
	if all {
		vaults = slices.Clone(c.Vaults)
	}
	for _, v := range named {
		if !slices.Contains(c.Vaults, v) {
			return r, cli.UsageError(fmt.Sprintf("no vault %q; vaults: %s", v, strings.Join(c.Vaults, ", ")))
		}
		if !slices.Contains(vaults, v) {
			vaults = append(vaults, v)
		}
	}
	if len(vaults) == 0 {
		return r, cli.UsageError("lmice vault rekey VAULT... --pq | --all --pq: no vault named")
	}
	org := Org()

	// Who may: every vault's checks before any lock, question or prompt.
	type plan struct {
		v               string
		protected, seal bool
	}
	var plans []plan
	for _, v := range vaults {
		p := plan{v: v, protected: Protected(v)}
		p.seal = p.protected || generate && v != org
		if generate && v == org && !all {
			return r, cli.UsageError(fmt.Sprintf("the %s vault is the agents' vault and stays plain (agents use it), so --generate does not seal it: leave it out here, and rekey it on its own (lmice vault rekey %s --pq -y); nothing was changed", v, v))
		}
		switch {
		case p.protected && !Person():
			return r, fmt.Errorf("rekeying the protected %s vault is the owner's, at a terminal of this PC: age asks for its passphrase there, and lmice never gives it to an agent or a program; nothing was changed", v)
		case p.seal && !Person():
			return r, fmt.Errorf("sealing the %s vault with a passphrase is the owner's, at a terminal of this PC, and lmice never gives a passphrase to an agent or a program; nothing was changed", v)
		case !p.seal && !Person():
			// A plain vault's rekey opens every entry: an agent may do it
			// only where the owner lets agents use the vault without asking.
			switch vaultPolicy(v) {
			case "never":
				return r, fmt.Errorf("agents may not use the %s vault (the owner set it to never; lmice vault agents %s use|ask|never), so its rekey is the owner's, at a terminal; nothing was changed", v, v)
			case "ask":
				return r, fmt.Errorf("the %s vault asks before agents use it, and only a person at a terminal answers: run the rekey yourself in a terminal; nothing was changed", v)
			}
		}
		if p.seal && !p.protected {
			var used []string
			for _, name := range vaultSecretNames(v) {
				if vaultAgentsUse(v, ReadMeta(v, name)) {
					used = append(used, v+"/"+name)
				}
			}
			if len(used) > 0 {
				return r, fmt.Errorf("nothing was changed: agents use %s, and sealing the %s vault with a passphrase would cut them off; lmice vault protect %s --generate -y moves them to the agents' vault first and seals it, or leave %s out of this rekey", strings.Join(used, ", "), v, v, v)
			}
		}
		plans = append(plans, p)
	}

	// One writer at a time, each vault's lock (vaultlock.go): a lock held
	// elsewhere refuses at once, so no two runs wait on each other.
	for _, p := range plans {
		unlock, err := vaultLockRekey(p.v)
		if err != nil {
			return r, err
		}
		defer unlock()
	}

	// A swap that began finishes first, alone: it needs no passphrase, and
	// a vault finished so is post-quantum, so the run after skips it.
	var stopped []string
	for _, p := range plans {
		if Exists(vaultRekeyPaths(p.v).commit) {
			stopped = append(stopped, p.v)
		}
	}
	if len(stopped) > 0 {
		for _, v := range stopped {
			if vaultRekeySealing(v) && !Person() {
				return r, fmt.Errorf("the %s vault's rekey stopped during a swap that seals it with a passphrase, and changing a vault's protection is the owner's, at a terminal of this PC; nothing was changed", v)
			}
		}
		question := fmt.Sprintf("Finish the rekey of %s that stopped during its swap: the renames each recorded in its VAULT.rekey-commit are done (the old folder and key kept as it named them), and nothing else is changed (the same command again after does the rest)?", vaultsWord(stopped))
		if err := cli.Approve(opts, question); err != nil {
			return r, err
		}
		defer func() { changes.RecordApproved("vault.rekey", question, err) }()
		for _, v := range stopped {
			if err := vaultRekeyFinish(v, vaultRekeyPaths(v)); err != nil {
				return r, err
			}
			KexForget()
			done := VaultRekeyReport{Schema: vaultRekeySchema, Vault: v, EncryptedAgain: []string{}}
			done.PostQuantum, _ = PostQuantum(v)
			done.Detail = fmt.Sprintf("the %s vault's rekey is finished: its swap was done", v)
			r.Rekeyed = append(r.Rekeyed, done)
		}
		r.Detail = fmt.Sprintf("the rekey of %s is finished: its swap was done; open one entry of each to check it (lmice vault show VAULT/NAME), then run the same rekey again for the rest", vaultsWord(stopped))
		return r, nil
	}

	// What each vault needs.
	var jobs []vaultRekeyJob
	date := time.Now().Format("2006-01-02")
	for _, p := range plans {
		v := p.v
		parts := vaultRekeyPaths(v)
		if Exists(KeyPath(v)) && Exists(WrappedPath(v)) {
			return r, fmt.Errorf("the %s vault has a plain key and a sealed one: a lmice vault protect %s has not finished; run it again first, then this; nothing was changed", v, v)
		}
		if !Exists(parts.key) {
			return r, fmt.Errorf("no key for the %s vault: lmice vault init; nothing was changed", v)
		}
		already, err := vaultDonePQ(v)
		if err != nil {
			return r, fmt.Errorf("the %s vault: %v; nothing was changed", v, err)
		}
		// A plain vault to be sealed gets a new key all the same: its plain
		// one was readable by every program of this account.
		if already && !(p.seal && !p.protected) {
			why := "post-quantum already"
			if generate && p.protected {
				why = "post-quantum already; its passphrase stays as it is"
			}
			r.Skipped = append(r.Skipped, fmt.Sprintf("%s: %s", v, why))
			continue
		}
		if p.seal && !p.protected {
			parts.newKey = WrappedPath(v) + ".rekey-new"
		}
		jobs = append(jobs, vaultRekeyJob{v: v, protected: p.protected, seal: p.seal, parts: parts, names: vaultSecretNames(v), oldData: BakName(parts.data + ".bak-" + date), oldKey: vaultKeyBakName(v, date)})
	}
	if len(jobs) == 0 {
		r.Detail = "nothing to do: " + strings.Join(r.Skipped, "; ")
		return r, nil
	}
	if err := vaultAgePQReady(); err != nil {
		return r, err
	}
	// The backup key must be of the same kind: age encrypts no file to an
	// X25519 and a post-quantum recipient together.
	if c.BackupRecipient != "" && !KeepsDataHere() && !agefile.RecipientPQ(c.BackupRecipient) {
		return r, fmt.Errorf("nothing was changed: vault.toml's backup_recipient is X25519 (age1...), and age encrypts no file to it and a post-quantum key together, as the X25519 one would leave each entry open to a quantum computer; make the backup key post-quantum first (age-keygen -pq where it is kept, its age1pq1... public half as backup_recipient), then run this again")
	}

	// The question: the plan is all of it up to its first "?" (approve).
	var each, current, sealing []string
	for _, j := range jobs {
		switch {
		case j.protected:
			current = append(current, j.v)
			each = append(each, fmt.Sprintf("%s (%d secret(s); sealed now: its old sealed key kept as it is as %s)", j.v, len(j.names), filepath.Base(j.oldKey)))
		case j.seal:
			each = append(each, fmt.Sprintf("%s (%d secret(s); plain now: sealed with the new passphrase, its old plain key kept encrypted to the new one as %s, then overwritten and removed; agents can no longer open it, and each use asks for the passphrase)", j.v, len(j.names), filepath.Base(j.oldKey)))
		default:
			each = append(each, fmt.Sprintf("%s (%d secret(s); the plain vault agents use: its new key stays plain, the old one kept encrypted to it as %s)", j.v, len(j.names), filepath.Base(j.oldKey)))
		}
		if j.seal {
			sealing = append(sealing, j.v)
		}
	}
	how := "no passphrase is asked"
	if len(current) > 0 {
		how = fmt.Sprintf("age asks on this terminal for the current passphrase of %s, once each, before anything changes (a wrong one changes nothing)", vaultsWord(current))
	}
	if len(sealing) > 0 {
		if generate {
			how += fmt.Sprintf("; then lmice makes one new passphrase (%s) for %s, shows it once to store in your password manager and asks it typed back once, and age takes it without asking", passphraseStrength(passphraseDefaultWords), vaultsWord(sealing))
		} else {
			how += fmt.Sprintf("; then age asks for each new passphrase twice and once more to check it, for %s in turn (with --generate: one new passphrase for all, typed back once)", vaultsWord(sealing))
		}
	}
	skipped := ""
	if len(r.Skipped) > 0 {
		skipped = "; left as they are: " + strings.Join(r.Skipped, ", ")
	}
	question := fmt.Sprintf("Rekey %s to post-quantum keys (age1pq1..., ML-KEM-768 + X25519), one vault after the other: %s. In each, every secret is decrypted to memory and encrypted again to a new key into VAULT.rekey-new, never written plain, then the folder swapped in whole (the old one kept as VAULT.bak-%s until you check it) and VAULT.pub replaced last; a failure in one leaves the ones before it done and that one as it was; %s%s?", vaultsWord(jobNames(jobs)), strings.Join(each, ", "), date, how, skipped)
	if err := cli.Approve(opts, question); err != nil {
		return r, err
	}
	defer func() { changes.RecordApproved("vault.rekey", question, err) }()

	for _, j := range jobs {
		if err := vaultRekeyClear(j.v); err != nil {
			return r, err
		}
	}

	// 1. Every current passphrase, before anything changes.
	n := 0
	for i := range jobs {
		j := &jobs[i]
		if !j.protected {
			j.old = vaultIdentity{file: j.parts.key}
			continue
		}
		n++
		lead := "First"
		if len(current) > 1 {
			lead = fmt.Sprintf("Vault %d of %d:", n, len(current))
		}
		key, err := vaultRekeyOpenOld(j.v, j.parts.key, lead, say)
		if err != nil {
			return r, err
		}
		defer Wipe(key)
		j.old = vaultIdentity{key: key}
	}

	// The one new passphrase, made and typed back before any work.
	sealer := vaultSealer{}
	if generate && len(sealing) > 0 {
		if sealer, err = vaultGeneratedSealer(sealing...); err != nil {
			return r, err
		}
		defer sealer.done()
	}

	// 2. Each vault in turn, whole or not at all.
	for i, j := range jobs {
		done, err := vaultRekeyRun(j, sealer, c, say)
		if err != nil {
			r.Failed = j.v
			for _, rest := range jobs[i+1:] {
				r.NotStarted = append(r.NotStarted, rest.v)
			}
			return r, vaultRekeyManyFailed(r, j, done, generate, err)
		}
		r.Rekeyed = append(r.Rekeyed, done)
	}
	var lines []string
	for _, done := range r.Rekeyed {
		lines = append(lines, done.Detail)
	}
	r.Detail = strings.Join(lines, "\n")
	if len(sealing) > 0 && generate {
		r.Detail += fmt.Sprintf("\n%s new passphrase is the one shown, the same for each", vaultsPossessive(sealing))
	}
	return r, nil
}

// jobNames are the jobs' vaults.
func jobNames(jobs []vaultRekeyJob) []string {
	var names []string
	for _, j := range jobs {
		names = append(names, j.v)
	}
	return names
}

// vaultRekeyManyFailed says what a run that stopped in vault j did: the
// vaults before it done, j and those after it as they were (or j's swap to
// finish, when it stopped there), and what to type for each.
func vaultRekeyManyFailed(r VaultRekeyManyReport, j vaultRekeyJob, swapped VaultRekeyReport, generate bool, err error) error {
	var done []string
	for _, d := range r.Rekeyed {
		done = append(done, d.Vault)
	}
	var b strings.Builder
	if len(done) > 0 {
		fmt.Fprintf(&b, "%s rekeyed (done, and kept so); ", vaultsWord(done))
	}
	switch {
	case Exists(j.parts.commit):
		fmt.Fprintf(&b, "the %s vault stopped during its swap: %v. Run lmice vault rekey %s --pq -y to finish it (no passphrase)", j.v, err, j.v)
	case swapped.OldData != "":
		// Swapped in, then its check failed: the error names where the old
		// vault is kept.
		fmt.Fprintf(&b, "the %s vault was swapped to its new key, but its check failed: %v", j.v, err)
	default:
		fmt.Fprintf(&b, "the %s vault was not changed: %v", j.v, err)
		if generate && j.seal {
			fix := fmt.Sprintf("lmice vault rekey %s --pq -y", j.v)
			if !j.protected {
				fix = fmt.Sprintf("lmice vault protect %s -y", j.v)
			}
			if len(done) > 0 {
				fmt.Fprintf(&b, ". To seal it with the same new passphrase: %s, and type that passphrase at age's prompts", fix)
			}
		}
	}
	if len(r.NotStarted) > 0 {
		fmt.Fprintf(&b, "; not started, as they were: %s (run the same rekey again for them)", strings.Join(r.NotStarted, ", "))
	}
	return errors.New(b.String())
}

// vaultRekeyManyText is a rekey of several vaults' answer for a person.
func vaultRekeyManyText(r VaultRekeyManyReport) string {
	text := r.Detail
	if len(r.Skipped) > 0 && !strings.HasPrefix(text, "nothing to do") {
		text += "\nleft as they are: " + strings.Join(r.Skipped, "; ")
	}
	return text
}
