package main

// A fleet's own releases, built and signed on its Windows PC, for a fleet
// with no release host of lmice's (releases.md):
//
//   - `lmice tools release-key VAULT/NAME -y` makes the fleet's release key:
//     its secret straight into lmice's vault (never shown, asking before
//     each use, so only a person at a terminal signs unless the owner lets
//     agents: lmice vault uses VAULT/NAME sign), its public half in the
//     fleet folder as release-signing.pub. A key there already is never
//     replaced. An agent signs with a key in a vault it cannot open (a
//     protected one) through the vault broker its owner started with that
//     key open (lmice vault serve --sign VAULT/NAME), never holding it.
//   - `lmice tools publish lmice --key VAULT/NAME -y` builds a release of the
//     checkout's commit as the release host's publish does (the same
//     archives, names, checksums and signatures), with this key built in:
//     the commit is taken out with git archive into a folder of its own, the
//     key in its three places there (lmicego/release-signing.pub,
//     install.sh, install.ps1) becomes the fleet's, and everything is built
//     from that copy, so every lmice of this release, and its install
//     scripts, trusts the fleet's key alone, as lmice's own builds trust
//     lmice's. Linux's archive holds lmice (Go), lmice-go linked to lmice,
//     libexec/lmice-root and the integrations' data; Windows' lmice.exe and
//     lmicew.exe; micedale's Linux build. The release check runs first
//     (owner-words, go vet and the Go tests of lmicego and micedale). Each
//     signature is checked against the public key before the release is kept,
//     in ~/.local/share/linuxmice/releases (--out DIR), with the keyed
//     install scripts beside it; lmice github push --releases copies it to
//     the fleet's GitHub releases repository (githubreleasecopy.go).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

// releaseKeyName is the public key's file in the fleet folder.
const releaseKeyName = "release-signing.pub"

// The places of lmice's own release key in a checkout, which a fleet's
// release replaces with its own.
var releaseKeyFiles = []string{"lmicego/release-signing.pub", "lmicego/install.sh", "lmicego/install.ps1"}

// releaseFolder is where lmice tools publish --key keeps a fleet's releases
// (TOOL/VERSION/FILE, with the keyed install scripts and the public key
// beside them), which lmice github push --releases copies to GitHub.
func releaseFolder(home string) string {
	return filepath.Join(home, ".local", "share", "linuxmice", "releases")
}

func fleetReleaseKeyPath() (string, error) {
	file, err := nativeFleetFile()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(file), releaseKeyName), nil
}

// runReleaseKey is lmice tools release-key VAULT/NAME.
func runReleaseKey(opts cli.Options, words []string, out io.Writer) (err error) {
	if len(words) != 1 {
		return cli.UsageError("lmice tools release-key VAULT/NAME [-n|-y]: the fleet's own release key, its secret into the vault as VAULT/NAME, its public half in the fleet folder")
	}
	v, name, _, err := vault.Spec(words[0])
	if err != nil || strings.Contains(words[0], ":") {
		return cli.UsageError("lmice tools release-key VAULT/NAME: a vault and a name (lmice vault lists the vaults)")
	}
	if !vault.Here() || !slices.Contains(vault.Names(), v) {
		return fmt.Errorf("no vault %s here (lmice vault; lmice vault init -y makes the vault)", v)
	}
	secret, _ := vault.Files(v, name)
	if _, err := os.Stat(secret); err == nil {
		return fmt.Errorf("%s/%s holds a secret already; a release key is never replaced (a new one is a decision: other machines trust the old one)", v, name)
	}
	pub, err := fleetReleaseKeyPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(pub); err == nil {
		return fmt.Errorf("the fleet has a release key already (%s); a release key is never replaced", pub)
	}
	question := fmt.Sprintf("Make this fleet's release key: its secret into the vault as %s/%s (never shown; each use asks a person at a terminal), its public half as %s?", v, name, pub)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.release-key", question, err) }()
	k, err := minisign.NewKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now().Format("2006-01-02")
	payload := vault.Payload{Password: k.Secret(), Note: "lmice release key " + k.IDText() + " (lmice tools release-key); its public half: " + pub}
	if err := vault.WritePrivate(pub, []byte(k.PublicFile())); err != nil {
		return err
	}
	if err := vault.Store(v, name, payload, vault.Meta{Kind: "signing", Added: now, Changed: now, Ask: true}); err != nil {
		// The public half made by this run goes again: no key is left half made.
		os.Remove(pub)
		return err
	}
	payload.Password = ""
	fmt.Fprintf(out, "Made release key %s: the secret is %s/%s in the vault, the public key %s.\nNext: lmice tools publish lmice --key %s/%s -y (at a terminal: the key asks before each use)\n", k.IDText(), v, name, pub, v, name)
	return nil
}

// releaseKeyFromVault reads the release key for signing: a use of the
// secret, approved as the vault approves one.
func releaseKeyFromVault(opts cli.Options, spec, purpose string) (minisign.Key, error) {
	v, name, _, err := vault.Spec(spec)
	if err != nil || strings.Contains(spec, ":") {
		return minisign.Key{}, cli.UsageError("--key VAULT/NAME: the release key lmice tools release-key made")
	}
	meta := vault.ReadMeta(v, name)
	mustAsk, err := vault.Check(v, name, "sign")
	if err != nil {
		return minisign.Key{}, err
	}
	if err := vault.Approve(opts, v+"/"+name, purpose, mustAsk || meta.Ask); err != nil {
		return minisign.Key{}, err
	}
	p, err := vault.Decrypt(v, name)
	if err != nil {
		return minisign.Key{}, err
	}
	k, err := minisign.ParseSecret(p.Password)
	vault.Wipe([]byte(p.Password))
	if err != nil {
		return minisign.Key{}, err
	}
	if err := changes.Append(changes.Path(), "vault.sign", "lmice tools publish --key "+spec, fmt.Sprintf("%s/%s signed %s, by %s", v, name, purpose, vault.Who()), platform.DeviceName(""), nil, time.Now()); err != nil {
		return minisign.Key{}, fmt.Errorf("not signed: the use could not be written to the change log (%v)", err)
	}
	return k, nil
}

// releaseSigner signs a release's checksum lines: the key itself
// (minisign.Key), or the vault broker that holds it (releaseBrokerSigner).
type releaseSigner interface {
	IDText() string
	PublicLine() string
	PublicFile() string
	Sign(data []byte, trusted string) (string, error)
}

// releaseSignerFor is what signs a release: the key from the vault, or, for
// an agent whose key is in a vault it cannot open (protected, or another
// account's), the vault broker its owner started with that key open. pub
// is the fleet's public key file; the broker must hold that key.
func releaseSignerFor(opts cli.Options, spec, purpose, pub string) (releaseSigner, error) {
	v, name, _ := strings.Cut(spec, "/")
	if !vault.Plain(v) || !vault.Plain(name) {
		return nil, cli.UsageError("--key VAULT/NAME: the release key lmice tools release-key made")
	}
	// A person, or an agent with a vault of this account it may open: the
	// key itself, through the vault's own gates. An agent and a protected
	// vault, or a vault this account has not got: the broker.
	if vault.Person() || !vault.Protected(v) && vault.Local(v) {
		return releaseKeyFromVault(opts, spec, purpose)
	}
	broker := vault.Broker()
	if broker == "" {
		return nil, fmt.Errorf("%s is in the %s vault, which an agent cannot open: an agent signs through the vault broker its owner starts with the key open (the owner, at a terminal: lmice vault serve --socket PATH --sign %s -y; then here: lmice vault broker PATH -y)", spec, v, spec)
	}
	s, err := releaseBrokerSignerFor(broker, v+"/"+name, pub)
	if err != nil {
		return nil, err
	}
	if err := changes.Append(changes.Path(), "vault.sign", "lmice tools publish --key "+spec, fmt.Sprintf("%s signs %s through the vault broker, by %s", spec, purpose, vault.Who()), platform.DeviceName(""), nil, time.Now()); err != nil {
		return nil, fmt.Errorf("not signed: the use could not be written to the change log (%v)", err)
	}
	return s, nil
}

// releaseBrokerSigner signs through the vault broker, which holds the key.
type releaseBrokerSigner struct{ broker, spec, id, line, file string }

func (s releaseBrokerSigner) IDText() string     { return s.id }
func (s releaseBrokerSigner) PublicLine() string { return s.line }
func (s releaseBrokerSigner) PublicFile() string { return s.file }

func (s releaseBrokerSigner) Sign(data []byte, trusted string) (string, error) {
	r, err := vault.BrokerCall(s.broker, vault.BrokerRequest{Op: "sign", Secret: s.spec, Data: string(data), Trusted: trusted}, vault.BrokerWait)
	return r.Sig, err
}

// releaseBrokerSignerFor asks the broker first whether it holds spec's key
// and that key is pub's, so a release is not built for minutes only to find
// no signer.
func releaseBrokerSignerFor(broker, spec, pub string) (releaseBrokerSigner, error) {
	pub = strings.ReplaceAll(pub, "\r\n", "\n")
	lines := minisign.Lines(pub)
	var pk []byte
	if len(lines) >= 2 && strings.HasPrefix(lines[0], "untrusted comment:") {
		pk, _ = base64.StdEncoding.DecodeString(lines[1])
	}
	if len(pk) != 42 || string(pk[:2]) != "Ed" {
		return releaseBrokerSigner{}, errors.New("the fleet's release key file is not a minisign public key")
	}
	s := releaseBrokerSigner{broker: broker, spec: spec, id: fmt.Sprintf("%016X", binary.LittleEndian.Uint64(pk[2:10])), line: lines[1], file: pub}
	r, err := vault.BrokerCall(broker, vault.BrokerRequest{Op: "held", Secret: spec}, 30*time.Second)
	if err != nil {
		return s, err
	}
	if r.KeyID != s.id {
		return s, fmt.Errorf("the vault broker holds %s as key %s, not the fleet's release key %s: nothing built", spec, r.KeyID, s.id)
	}
	return s, nil
}

// releaseBuild is what a publish makes, before it is signed.
type releaseBuild struct {
	tool, target, file string
	raw                []byte
}

// releasePublishStdin is where --passphrase-stdin reads one passphrase line;
// a variable so tests can supply stdin cleanly.
var releasePublishStdin io.Reader = os.Stdin

// releasePublishRunner is publishReleaseWithSigner; a variable for tests.
var releasePublishRunner = publishReleaseWithSigner

// releasePublishInfo is `lmice tools publish --info -o json` (read-only,
// no secrets): used by the desktop app's Operator tab.
type releasePublishInfo struct {
	Schema           string                 `json:"schema_version"`
	Device           string                 `json:"device"`
	Fleet            string                 `json:"fleet"`
	Version          string                 `json:"lmice_version"`
	Checkout         string                 `json:"checkout"`
	CheckoutVersion  string                 `json:"checkout_version,omitempty"`
	CheckoutBranch   string                 `json:"checkout_branch,omitempty"`
	CheckoutDirty    bool                   `json:"checkout_dirty,omitempty"`
	CheckoutError    string                 `json:"checkout_error,omitempty"`
	AlreadyPublished bool                   `json:"already_published,omitempty"`
	GitHubRepo       string                 `json:"github_repo,omitempty"`
	SigningKeys      []vault.SigningKeyInfo `json:"signing_keys"`
}

func releaseGitHubRepo(home string) string {
	if v := strings.TrimSpace(os.Getenv("LMICE_GITHUB_RELEASES")); v != "" {
		return v
	}
	if v := strings.TrimSpace(fleetSettings()["github_releases"]); v != "" {
		return v
	}
	if raw, err := os.ReadFile(githubReleasesRecord(home)); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

func runReleasePublishInfo(opts cli.Options, dir string, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	checkout := strings.TrimSpace(dir)
	if checkout == "" {
		checkout = readLmiceSource(home)
	}
	if checkout == "" {
		if cwd, err := os.Getwd(); err == nil {
			if top, err := lmiceCheckout(cwd); err == nil {
				checkout = top
			}
		}
	}
	fleet := platform.OwnFleetName()
	if chosenFleet != nil {
		fleet = chosenFleet.Name
	}
	info := releasePublishInfo{
		Schema:      "linuxmice.tools.publish.info.v1",
		Device:      platform.DeviceName(""),
		Fleet:       fleet,
		Version:     Version,
		Checkout:    checkout,
		GitHubRepo:  releaseGitHubRepo(home),
		SigningKeys: vault.SigningKeys(),
	}
	if checkout != "" {
		if top, err := lmiceCheckout(checkout); err != nil {
			info.CheckoutError = err.Error()
		} else {
			info.Checkout = top
			if ver, _, err := checkoutVersion(top); err == nil {
				info.CheckoutVersion = ver
				outDir := releaseFolder(home)
				if _, err := os.Stat(filepath.Join(outDir, "lmice", ver)); err == nil {
					info.AlreadyPublished = true
				}
			} else {
				info.CheckoutError = err.Error()
			}
			if b, err := exec.Command("git", "-C", top, "rev-parse", "--abbrev-ref", "HEAD").Output(); err == nil {
				info.CheckoutBranch = strings.TrimSpace(string(b))
			}
			if s, err := exec.Command("git", "-C", top, "status", "--porcelain").Output(); err == nil {
				info.CheckoutDirty = strings.TrimSpace(string(s)) != ""
			}
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, info)
	}
	fmt.Fprintf(out, "device: %s\ncheckout: %s (%s)\ngithub_repo: %s\nsigning_keys: %d\n",
		info.Device, info.Checkout, info.CheckoutVersion, info.GitHubRepo, len(info.SigningKeys))
	return nil
}

func readPassphraseLine(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		vault.Wipe(raw)
		return nil, err
	}
	line := raw
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	trimmed := bytes.TrimRight(line, "\r\n")
	out := append([]byte(nil), trimmed...)
	vault.Wipe(raw)
	return out, nil
}

// runReleasePublish is lmice tools publish lmice on lmice.exe.
func runReleasePublish(opts cli.Options, words []string, out io.Writer) (err error) {
	key, outDir, dir := "", "", ""
	infoOnly, passStdin := false, false
	var rest []string
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--info":
			infoOnly = true
		case words[i] == "--passphrase-stdin":
			passStdin = true
		case words[i] == "--key" && i+1 < len(words):
			i++
			key = words[i]
		case words[i] == "--out" && i+1 < len(words):
			i++
			outDir = words[i]
		case words[i] == "--from-source" && i+1 < len(words):
			i++
			dir = words[i]
		default:
			rest = append(rest, words[i])
		}
	}
	if infoOnly {
		return runReleasePublishInfo(opts, dir, out)
	}
	if len(rest) != 1 || rest[0] != "lmice" || key == "" {
		return cli.UsageError("lmice tools publish lmice --key VAULT/NAME [--from-source CHECKOUT] [--out DIR] [--passphrase-stdin] [-n|-y]: a release of lmice (Linux, Windows) and micedale (Linux), signed with the fleet's own key")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if outDir == "" {
		outDir = releaseFolder(home)
	}
	if dir == "" {
		if dir = readLmiceSource(home); dir == "" {
			dir = "."
		}
	}
	top, err := lmiceCheckout(dir)
	if err != nil {
		return err
	}
	version, committed, err := checkoutVersion(top)
	if err != nil {
		return err
	}
	pubPath, err := fleetReleaseKeyPath()
	if err != nil {
		return err
	}
	pubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		return fmt.Errorf("the fleet has no release key (%s): lmice tools release-key VAULT/NAME -y makes it", pubPath)
	}
	for _, tool := range []string{"lmice", "micedale"} {
		if _, err := os.Stat(filepath.Join(outDir, tool, version)); err == nil {
			return fmt.Errorf("%s %s is published already in %s: a release is never replaced (machines may have checked it); a new commit makes a new version", tool, version, filepath.Join(outDir, tool, version))
		}
	}
	question := fmt.Sprintf("Build and sign lmice %s (Linux and Windows) and micedale (Linux) from %s with this fleet's release key (%s), into %s?", version, top, key, outDir)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.publish", question, err) }()

	var k releaseSigner
	if passStdin {
		if who := cli.AgentShell(); who != "" {
			return fmt.Errorf("--passphrase-stdin is refused inside an agent session (%s): sign from your own terminal or lmice-app", who)
		}
		v, name, _, specErr := vault.Spec(strings.TrimSpace(key))
		if specErr != nil || strings.Contains(key, ":") {
			return cli.UsageError("lmice tools publish --key VAULT/NAME: pick a signing key")
		}
		if kind := vault.ReadMeta(v, name).Kind; kind != "signing" {
			return fmt.Errorf("%s/%s is not a release signing key (kind %q)", v, name, kind)
		}
		if !vault.Protected(v) {
			// Unprotected vault: enforce the standard vault policy and approval
			// path rather than bypassing vault.Check / vault.Approve.
			mk, vkErr := releaseKeyFromVault(opts, key, "lmice "+version)
			if vkErr != nil {
				return vkErr
			}
			defer mk.Wipe()
			if mk.PublicFile() != strings.ReplaceAll(string(pubRaw), "\r\n", "\n") {
				return fmt.Errorf("%s in the vault is not the key of %s: nothing built", key, pubPath)
			}
			k = mk
		} else {
			passBytes, readErr := readPassphraseLine(releasePublishStdin)
			if readErr != nil {
				return fmt.Errorf("reading passphrase from stdin: %w", readErr)
			}
			defer vault.Wipe(passBytes)
			payload, decErr := vault.DecryptWithPassphrase(v, name, passBytes)
			if decErr != nil {
				return decErr
			}
			mk, parseErr := minisign.ParseSecret(payload.Password)
			payload.Password = ""
			if parseErr != nil {
				return fmt.Errorf("invalid minisign key in %s/%s: %w", v, name, parseErr)
			}
			defer mk.Wipe()
			if mk.PublicFile() != strings.ReplaceAll(string(pubRaw), "\r\n", "\n") {
				return fmt.Errorf("%s in the vault is not the key of %s: nothing built", key, pubPath)
			}
			if err := changes.Append(changes.Path(), "vault.sign", "lmice tools publish --key "+v+"/"+name,
				fmt.Sprintf("%s/%s started signing lmice %s", v, name, version),
				platform.DeviceName(""), nil, time.Now()); err != nil {
				return fmt.Errorf("could not record signing in audit log: %w", err)
			}
			k = mk
		}
	} else {
		k, err = releaseSignerFor(opts, key, "lmice "+version, string(pubRaw))
		if err != nil {
			return err
		}
		if mk, ok := k.(minisign.Key); ok {
			defer mk.Wipe()
		}
		if k.PublicFile() != strings.ReplaceAll(string(pubRaw), "\r\n", "\n") {
			return fmt.Errorf("%s in the vault is not the key of %s: nothing built", key, pubPath)
		}
	}
	return releasePublishRunner(k, home, top, version, committed, outDir, pubPath, pubRaw, out)
}

// publishReleaseWithSigner builds, checks, signs, verifies, and writes a
// release of lmice (Linux, Windows) and micedale (Linux) using signer k.
func publishReleaseWithSigner(k releaseSigner, home, top, version, committed, outDir, pubPath string, pubRaw []byte, out io.Writer) error {
	work, err := os.MkdirTemp("", "lmice-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	fmt.Fprintf(out, "lmice %s from %s, signed with release key %s\n", version, top, k.IDText())
	src := filepath.Join(work, "src")
	if err := gitArchiveTo(top, src); err != nil {
		return err
	}
	if err := withReleaseKey(src, k.PublicLine(), k.PublicFile()); err != nil {
		return err
	}
	fmt.Fprintln(out, "  the release check: owner-words, go vet and the Go tests (a few minutes)")
	if err := releaseCheck(src, top, out); err != nil {
		return err
	}
	fmt.Fprintln(out, "  building: Linux (lmice, lmice-root), Windows (lmice.exe, lmicew.exe), micedale for Linux")
	builds, err := releaseBuilds(src, home, version, committed, work)
	if err != nil {
		return err
	}
	// Every archive is signed and checked first; then each tool's version
	// folder is written once, whole (lmice has two archives in one).
	var tools []string
	files := map[string][]releaseFile{}
	for _, b := range builds {
		sum := sha256.Sum256(b.raw)
		checksum := []byte(hex.EncodeToString(sum[:]) + "  " + b.file + "\n")
		sig, err := k.Sign(checksum, "lmice release "+b.file)
		if err != nil {
			return err
		}
		if err := releaseSignatureCheck(string(pubRaw), b.file, checksum, sig); err != nil {
			return fmt.Errorf("%s: its signature does not check against %s: %v", b.file, pubPath, err)
		}
		if _, seen := files[b.tool]; !seen {
			tools = append(tools, b.tool)
		}
		files[b.tool] = append(files[b.tool], releaseFile{b.file, b.raw}, releaseFile{b.file + ".sha256", checksum}, releaseFile{b.file + ".sha256.minisig", []byte(sig)})
	}
	for _, tool := range tools {
		folder := filepath.Join(outDir, tool, version)
		if err := releaseWriteFiles(folder, files[tool]); err != nil {
			return err
		}
		for _, f := range files[tool] {
			if strings.HasSuffix(f.name, ".tar.gz") {
				fmt.Fprintf(out, "  %s (%d KB), signed and checked\n", filepath.Join(folder, f.name), len(f.data)/1024)
			}
		}
	}
	for _, f := range []string{"install.sh", "install.ps1", "uninstall.ps1"} {
		data, err := os.ReadFile(filepath.Join(src, "lmicego", f))
		if err != nil {
			return err
		}
		if err := releaseReplace(filepath.Join(outDir, f), data); err != nil {
			return err
		}
	}
	if err := releaseReplace(filepath.Join(outDir, releaseKeyName), pubRaw); err != nil {
		return err
	}
	fmt.Fprintf(out, "  %s, install.ps1 and %s beside them: the install lines of this fleet, which trust its key alone\n", filepath.Join(outDir, "install.sh"), releaseKeyName)
	fmt.Fprintln(out, "To GitHub: lmice github push --releases -n, then -y.")
	return nil
}

type releaseFile struct {
	name string
	data []byte
}

// releaseWriteFiles writes one version folder of a tool whole: into
// FOLDER.part first, then renamed into place, so a failure leaves no
// archive without its checksum or signature. A folder there already is
// refused (a published release is never replaced).
func releaseWriteFiles(folder string, files []releaseFile) error {
	if _, err := os.Stat(folder); err == nil {
		return fmt.Errorf("%s is published already: a release is never replaced", folder)
	}
	part := folder + ".part"
	if err := os.MkdirAll(part, 0o755); err != nil {
		return err
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(part, f.name), f.data, 0o644); err != nil {
			os.RemoveAll(part)
			return err
		}
	}
	if err := renameSettled(part, folder); err != nil {
		os.RemoveAll(part)
		return err
	}
	return nil
}

// releaseReplace writes a file beside the releases (an install script, the
// public key), the one there kept aside first when it differs.
func releaseReplace(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil {
		if bytes.Equal(old, data) {
			return nil
		}
		if _, err := keepAside(path, time.Now()); err != nil {
			return fmt.Errorf("%s: keeping it aside: %v", path, err)
		}
	}
	return os.WriteFile(path, data, 0o644)
}

// gitArchiveTo writes the checkout's HEAD, its tracked files alone, into to.
func gitArchiveTo(top, to string) error {
	cmd := exec.Command("git", "-C", top, "archive", "--format=tar", "HEAD")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git archive: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(h.Name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("git archive holds %q, outside the folder", h.Name)
		}
		path := filepath.Join(to, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(path, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				return err
			}
			if err := os.WriteFile(path, data, 0o644); err != nil {
				return err
			}
		}
	}
}

// withReleaseKey puts the fleet's key in place of lmice's own in the copy.
func withReleaseKey(src, line, file string) error {
	old, err := os.ReadFile(filepath.Join(src, releaseKeyFiles[0]))
	if err != nil {
		return err
	}
	lines := minisign.Lines(string(old))
	if len(lines) < 2 {
		return errors.New("lmicego/release-signing.pub is not a minisign public key")
	}
	oldLine := lines[1]
	for i, rel := range releaseKeyFiles {
		path := filepath.Join(src, filepath.FromSlash(rel))
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		if i == 0 {
			text = file
		} else {
			if !strings.Contains(text, oldLine) {
				return fmt.Errorf("%s does not hold lmice's release key, so it cannot hold the fleet's", rel)
			}
			text = strings.ReplaceAll(text, oldLine, line)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// releaseCheck is the release check in the copy: the owner's words, then go
// vet and the Go tests of lmicego and micedale. The copy is git archive's,
// without .git, so owner-words reads the checkout it came from (top), whose
// tracked files are what it lists. On Windows the tests run with Git for
// Windows' own tools first on the PATH (releaseTestEnv). Step progress and
// tool output stream live to out when non-nil.
var releaseCheck = func(src, top string, out io.Writer) error {
	testEnv, err := releaseTestEnv(runtime.GOOS, agentsGitPath(), os.Getenv("PATH"))
	if err != nil {
		return fmt.Errorf("the release check cannot run, so nothing was built: %v", err)
	}
	steps := []struct {
		dir  string
		env  []string
		args []string
	}{
		{"lmicego", nil, []string{"run", "./cmd/owner-words", top}},
		{"lmicego", nil, []string{"vet", "./..."}},
		{"lmicego", []string{"GOOS=linux"}, []string{"vet", "./..."}},
		{"lmicego", testEnv, []string{"test", "-count=1", "-timeout", "15m", "./..."}},
		{"micedale", nil, []string{"vet", "./..."}},
		{"micedale", testEnv, []string{"test", "-count=1", "./..."}},
	}
	for i, s := range steps {
		if out != nil {
			fmt.Fprintf(out, "    [%d/%d] %s: go %s\n", i+1, len(steps), s.dir, strings.Join(s.args, " "))
		}
		raw, err := goRunStream(filepath.Join(src, s.dir), s.env, out, s.args...)
		if err != nil {
			detail := strings.TrimSpace(raw)
			if len(s.args) > 0 && s.args[0] == "test" {
				detail = summarizeGoTestFailure(raw)
			}
			return fmt.Errorf("the release check failed, so nothing was built: go %s: %v: %s", strings.Join(s.args, " "), err, detail)
		}
	}
	return nil
}

// summarizeGoTestFailure extracts `--- FAIL:`, `FAIL\t`, `FAIL `, and panic
// lines (plus short indented details right after `--- FAIL:`) so audit logs
// and operators see the actual test failure first instead of hundreds of
// passing dry-run lines.
func summarizeGoTestFailure(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var picked []string
	detailLeft := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "--- FAIL:"):
			picked = append(picked, trimmed)
			detailLeft = 4
		case strings.HasPrefix(trimmed, "FAIL\t"), strings.HasPrefix(trimmed, "FAIL "), strings.HasPrefix(trimmed, "panic:"):
			picked = append(picked, trimmed)
			detailLeft = 0
		case detailLeft > 0:
			if trimmed == "" || strings.HasPrefix(trimmed, "=== RUN") || strings.HasPrefix(trimmed, "--- PASS:") || strings.HasPrefix(trimmed, "ok\t") {
				detailLeft = 0
				continue
			}
			picked = append(picked, "  "+trimmed)
			detailLeft--
		}
	}
	if len(picked) > 0 {
		return strings.Join(picked, "\n")
	}
	// Build or vet failure inside `go test`: keep the tail lines rather than
	// noisy leading dry-run lines.
	var nonEmpty []string
	for _, line := range lines {
		if t := strings.TrimSpace(line); t != "" {
			nonEmpty = append(nonEmpty, t)
		}
	}
	if len(nonEmpty) > 12 {
		nonEmpty = nonEmpty[len(nonEmpty)-12:]
	}
	return strings.Join(nonEmpty, "\n")
}

// releaseTestEnv is what the release check's Go tests add to the
// environment. On Windows they run as in Git Bash, with Git for Windows' own
// tools (ROOT\usr\bin: sh and its ssh) first on the PATH: the tests start sh
// scripts and read ssh's options, and a PowerShell window has neither sh nor
// that ssh on its PATH. git is the git on the PATH, as gitBundledSSH reads it.
func releaseTestEnv(goos, git, path string) ([]string, error) {
	if goos != "windows" {
		return nil, nil
	}
	ssh := gitBundledSSH(git)
	if ssh == "" {
		return nil, errors.New(`its Go tests need Git for Windows' sh (ROOT\usr\bin beside git), and the git on the PATH has none; install Git for Windows (winget install Git.Git) and open a new window`)
	}
	return []string{"PATH=" + filepath.Dir(ssh) + string(os.PathListSeparator) + path}, nil
}

// releaseBuilds builds the release's archives from the copy src.
var releaseBuilds = func(src, home, version, committed, work string) ([]releaseBuild, error) {
	var builds []releaseBuild
	ldflags := "-s -w -X main.Version=" + version
	// Linux: lmice (Go), lmice-go linked to lmice, lmice-root and the integrations' data.
	linux := filepath.Join(work, "linux")
	linuxGo := []string{"GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"}
	if err := goRun(filepath.Join(src, "lmicego"), linuxGo, "build", "-trimpath", "-ldflags="+ldflags+" -X main.Committed="+committed, "-o", filepath.Join(linux, "bin", "lmice"), "."); err != nil {
		return nil, err
	}
	if err := goRun(filepath.Join(src, "lmicego"), linuxGo, "build", "-trimpath", "-ldflags="+ldflags, "-o", filepath.Join(linux, "libexec", "lmice-root"), "./cmd/lmice-root"); err != nil {
		return nil, err
	}
	// Windows: lmice.exe with its version resource, as lmice.exe's own build,
	// and lmicew.exe, the tasks' launcher, beside it.
	windows := filepath.Join(work, "windows")
	if err := goRun(filepath.Join(src, "lmicego"), nil, "run", "./cmd/winres", "-version", version, "-o", filepath.Join(src, "lmicego", "rsrc_windows_amd64.syso")); err != nil {
		return nil, err
	}
	if err := goRun(filepath.Join(src, "lmicego"), windowsGo, "build", "-trimpath", "-ldflags="+ldflags+" -X main.Committed="+committed, "-o", filepath.Join(windows, "bin", "lmice.exe"), "."); err != nil {
		return nil, err
	}
	if err := buildTaskLauncher(filepath.Join(src, "lmicego"), filepath.Join(src, "lmicego"), version, filepath.Join(windows, "bin", taskLauncherName)); err != nil {
		return nil, err
	}
	components, err := filepath.Glob(filepath.Join(src, "components", "*.toml"))
	if err != nil {
		return nil, err
	}
	for _, c := range components {
		for _, pack := range []string{linux, windows} {
			if err := copyFile(c, filepath.Join(pack, "share", "linuxmice", "components", filepath.Base(c))); err != nil {
				return nil, err
			}
		}
	}
	// micedale for Linux.
	micedale := filepath.Join(work, "micedale")
	guiModule, err := moduleOf(filepath.Join(src, "micedale"))
	if err != nil {
		return nil, fmt.Errorf("micedale/go.mod names no module: %v", err)
	}
	if err := goRun(filepath.Join(src, "micedale"), linuxGo, "build", "-trimpath", "-ldflags=-s -w -X "+guiModule+"/internal/gui.Version="+version, "-o", filepath.Join(micedale, "bin", "micedale"), "."); err != nil {
		return nil, err
	}
	frontDoorLink := map[string]string{"bin/lmice-go": "lmice"}
	for _, p := range []struct {
		tool, target, dir string
		links             map[string]string
	}{{"lmice", "linux-x86_64", linux, frontDoorLink}, {"lmice", "windows-x86_64", windows, nil}, {"micedale", "linux-x86_64", micedale, nil}} {
		raw, err := releaseTarGz(p.dir, p.links)
		if err != nil {
			return nil, err
		}
		builds = append(builds, releaseBuild{tool: p.tool, target: p.target, file: p.tool + "-" + version + "-" + p.target + ".tar.gz", raw: raw})
	}
	return builds, nil
}

// releaseTarGz packs a release folder as the release host's tar does, with
// the modes a Unix system needs whatever this system wrote: bin/ and
// libexec/ executable, the rest readable, folders searchable; the entries
// in name order, so the same files pack the same. links are symbolic links
// to add after them (name: target), which a Windows PC that builds the
// release need not be able to make on its disk.
func releaseTarGz(dir string, links map[string]string) ([]byte, error) {
	var names []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type().IsRegular() {
			names = append(names, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range names {
		path := filepath.Join(dir, filepath.FromSlash(name))
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		h := &tar.Header{Name: "./" + name, ModTime: info.ModTime().UTC().Truncate(time.Second), Format: tar.FormatPAX}
		switch {
		case info.IsDir():
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, h.Name+"/", 0o755
		case strings.HasPrefix(name, "bin/") || strings.HasPrefix(name, "libexec/"):
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o755, info.Size()
		default:
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o644, info.Size()
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	linked := make([]string, 0, len(links))
	for name := range links {
		linked = append(linked, name)
	}
	sort.Strings(linked)
	for _, name := range linked {
		h := &tar.Header{Name: "./" + name, Typeflag: tar.TypeSymlink, Linkname: links[name], Mode: 0o777, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
