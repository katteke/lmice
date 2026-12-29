package gui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LinuxMice integration: the /fleet page shows `lmice` views by running the
// CLI and passing its JSON through unchanged, so everything the page shows
// or does is one lmice command an operator or agent can run directly.
// LinuxMice stays optional; without an lmice binary views report
// available=false.
//
// Read-only views are GET requests. Plans and changes run as background jobs
// because a sync can take minutes. Changes (sync or carry with -y,
// integration opt-outs) also need MICEDALE_ACTIONS=1 on the server, and
// only one change runs at a time.

const (
	linuxmiceTimeout  = 3 * time.Minute
	linuxmiceCacheTTL = 60 * time.Second
	// A view read from a record (Attention's last run) counts for 10 s.
	linuxmiceRecordTTL = 10 * time.Second
	// The map visits every fleet device and takes about a minute.
	linuxmiceMapCacheTTL = 5 * time.Minute
	linuxmiceOutputLimit = 8 << 20
	linuxmicePlanTimeout = 20 * time.Minute
	linuxmiceRunTimeout  = 6 * time.Hour
	linuxmiceJobsKept    = 20
	// A refresh that failed is tried again a minute later at the soonest;
	// the last answer is shown until then, with the failure beside it.
	linuxmiceRetryAfter = time.Minute
)

// linuxmiceViews maps each view to fixed, read-only lmice arguments.
var linuxmiceViews = map[string][]string{
	"map":          {"workspace", "map", "--format", "json"},
	"integrations": {"integrations", "--fleet", "--format", "json"},
	"selfhost":     {"selfhost", "--format", "json"},
	"devices":      {"fleet", "status", "--format", "json"},
	// lmice find (Go): every self-hosted service, device and server with
	// where it lives; the page's search reads it once and matches as you
	// type.
	"find":     {"find", "--format", "json"},
	"rescue":   {"rescue", "status", "--format", "json"},
	"health":   {"health", "--fleet", "--format", "json"},
	"tools":    {"tools", "--fleet", "--format", "json"},
	"upkeep":   {"upkeep", "--format", "json"},
	"agents":   {"agents", "--format", "json"},
	"projects": {"projects", "--format", "json"},
	"space":    {"space", "--fleet", "--format", "json"},
	"backups":  {"backups", "--format", "json"},
	"org":      {"org", "--format", "json"},
	"changes":  {"changes", "--format", "json"},
	// Attention as its last regular run recorded it (lmice attention last,
	// about 40 ms), with whether a run is going on: the list itself asks
	// every device and takes a minute or more, so it runs only on its
	// 30-minute timer or the page's Check now (the attention-notify job).
	"attention": {"attention", "last", "--format", "json"},
	// Attention's logbook (Go, lmicego/attentionlog.go): what appeared and
	// was resolved in the last 30 days, every severity.
	"attentionlog": {"attention", "log", "--since", "30d", "--format", "json"},
	"https":        {"https", "--format", "json"},
	"hardware":     {"hardware", "compare", "--format", "json"},
	"fleetfile":    {"fleet", "file", "--format", "json"},
	"modules":      {"modules", "--format", "json"},
	"net":          {"net", "--format", "json"},
	"tailnet":      {"tailnet", "--format", "json"},
	"cve":          {"cve", "--format", "json"},
	"lan":          {"lan", "--format", "json"},
	"checkouts":    {"checkouts", "--format", "json"},
	"flows":        {"flows", "--format", "json"},
	"browsers":     {"browsers", "--fleet", "--format", "json"},
	"github":       {"github", "--format", "json"},
	// lmice github status (Go, lmicego/githubpush.go): the working
	// repositories on Forgejo against GitHub (exit 4 with its JSON when one
	// has something to push); the GitHub page asks it on a click.
	"githubpush": {"github", "status", "--format", "json"},
	"servers":    {"servers", "--format", "json"},
	"tests":      {"tests", "--format", "json"},
	"apps":       {"app", "list", "--format", "json"},
	"identity":   {"identity", "--format", "json"},
	"fleetdiff":  {"fleet", "diff", "--format", "json"},
	// lmice fleet standalone (Go): whether this machine has a fleet file,
	// what it does for the others, and the integrations it could run; the
	// page's Start a fleet reads it.
	"standalone": {"fleet", "standalone", "--format", "json"},
	// lmice fleet asked (Go): the machines that asked to join with a join
	// code, waiting for Let it in.
	"asked": {"fleet", "asked", "--format", "json"},
	// lmice services --fleet (Go): what runs where, grouped by service, and
	// a service running on more than one device (exit 4 with its JSON).
	"servicesfleet": {"services", "--fleet", "--format", "json"},
	// Not served as a view: names this node for the page (lmice gui, about
	// 50 ms; lmice integrations, used before 2026-12-02, took about 3 s).
	"local":  {"gui", "--format", "json"},
	"harden": {"harden", "--fleet", "--format", "json"},
	// lmice root (Go, ADR 0108): where lmice-root is installed; kept and not
	// installed since ADR 0123.
	"root": {"root", "--fleet", "--format", "json"},
	// lmice rootuse (Go, ADR 0123): which commands sudo ran as root in the
	// last 7 days on every Linux device and server, program names only.
	"rootuse": {"rootuse", "--fleet", "--format", "json"},
	// lmice link (Go): the PCs that reach the fleet one way and answer
	// this device through their link (a work laptop).
	"links": {"link", "--format", "json"},
	// lmice watch (Go): which device watches which, so someone is told when
	// one stops answering (exit 4 with its JSON while one is down), and
	// whether any device watches this one.
	"watch": {"watch", "--fleet", "--format", "json"},
	// lmice standby (Go): which device stands by for the controller with
	// its essentials, how fresh its copy is, and whether it has taken over
	// (exit 4 with its JSON while a takeover stands).
	"standby": {"standby", "--fleet", "--format", "json"},
	// lmice lost (Go): the devices out of our hands (intrusion/lost.toml in the fleet
	// folder) and where their tailnet nodes stand; read from this node's
	// own Tailscale, no device asked.
	"lost": {"lost", "--format", "json"},
	// lmice vpn --fleet (Go, ADR 0135): each device with lmice's VPN, its
	// state and each check of the ways beside it (exit 4 with its JSON
	// when one is broken); ?device=D reads one device again.
	"vpn": {"vpn", "--fleet", "--format", "json"},
	// lmice signins (Go): other tools' sign-in files a third-party
	// program's built files may not name, and the programs allowed one by
	// name; the adapters' build and install checks ask the same list.
	"signins": {"signins", "--format", "json"},
	// lmice egress (an integration, components/): what leaves each device
	// for an outside host, by program, against the allow list in the fleet
	// folder, one entry per device. Each read samples every device for a
	// few seconds.
	"egress": {"egress", "--fleet", "--format", "json"},
	// lmice privacy (an integration, components/): each device's privacy
	// items with their fixes (what leaves, the apps' reports, the coding
	// agents' telemetry, Tailscale's logs, DNS, package downloads) and its
	// egress read, one entry per device, so the page samples the devices
	// once for both panels.
	"privacy": {"privacy", "--fleet", "--format", "json"},
	// Runtimes and downloaded browser builds past end of life or behind.
	"eol": {"eol", "--fleet", "--format", "json"},
	// lmice inbox (Go): what arrived by Taildrop, and whether the receiver runs.
	"inbox": {"inbox", "--format", "json"},
	// What happened in the last day, counted from each device's journal.
	"events": {"events", "--fleet", "--format", "json"},
	// lmice intrusion (Go): signs of a break-in, every Linux machine.
	"intrusion": {"intrusion", "--fleet", "--format", "json"},
	// lmice ssh (Go): every Linux machine's SSH servers, who can reach them
	// and who may log in (exit 4 with its JSON when there is a finding).
	"ssh": {"ssh", "--fleet", "--format", "json"},
	// lmice drill (Go): which machine holds a rebuild drill's copy, kept
	// on purpose or not, and what its teardown takes down (exit 4 with its
	// JSON for a copy not kept).
	"drill": {"drill", "--fleet", "--format", "json"},
	// lmice deps (Go): third-party packages against the advisory lists,
	// every Linux machine (exit 4 when something is found, with its JSON).
	"deps": {"deps", "--fleet", "--format", "json"},
	// lmice router (an integration, components/, ADR 0119): the home router
	// now, read-only, and the last 24 hours its watch kept.
	"router": {"router", "--format", "json"},
	// lmice malware (Go, a trial): the daily scan of the folders where
	// files arrive, read from its record (exit 4 with its JSON when there
	// is something to act on).
	"malware": {"malware", "--format", "json"},
	// lmice pages (Go, ADR 0129): the pages the fleet file declares, each
	// copy's size and age and the last fetch (exit 4 with its JSON when
	// one is old or failed); the copies themselves come from /v1/pages/.
	"pages": {"pages", "--format", "json"},
	// lmice tools installer (Go): the lines that install lmice on
	// another machine, from the folder this micedale serves at /install/.
	"installer": {"tools", "installer", "--format", "json"},
	// lmice tools roll --pending -n (Go): the approved rolls that missed a
	// device, each device with why and since when, read from the pending
	// file and the fleet list without contacting a device (the Tools page).
	"rollspending": {"tools", "roll", "--pending", "--dry-run", "--format", "json"},
	// lmice inventory runtimes (Go): every runtime on every device and its
	// version (the Inventory page; lmice eol judges them on Advisories).
	"runtimes": {"inventory", "runtimes", "--fleet", "--format", "json"},
	// lmice steps (Go): the integrations' one-time steps on every device,
	// done or waiting, each with its job (the Integrations page).
	"steps": {"steps", "--fleet", "--format", "json"},
	// lmice conversations (an integration answers it): where the conversation history is
	// kept, its copies and the last copy runs (the Agents page).
	"conversations": {"conversations", "--format", "json"},
	// lmice router history: what the router watch kept in the last 7 days
	// (the Router page shows the last 24 hours from lmice router).
	"routerhistory": {"router", "history", "--since", "7d", "--format", "json"},
}

// linuxmicePersonJobs are the job kinds only a person signed in with the
// password and the authenticator app starts, with what each does: one uses
// a vault secret; server-member-add and server-member-remove hand a key the
// way into a server's own WireGuard network (lmice server members), or take
// it away.
var linuxmicePersonJobs = map[string]string{
	"ssh-keys-only-sudo":   "this step uses a secret from the vault, so it",
	"server-member-add":    "letting a key into a server's network",
	"server-member-remove": "taking a key out of a server's network",
	"server-member-move":   "changing which location's sites a member reaches",
	"server-setup-head":    "changing who may log in to a server and how its owner becomes root",
}

// linuxmiceSignedInJobs are the job kinds only a browser session signed in
// to the GUI (s.signedIn) starts: setting up a server as root (ufw, sshd:
// lmice server setup), letting a machine into the fleet, refusing
// its ask and starting a fleet; the join code itself is handed out by
// handleFleetCode, to such a session only. The API's bearer token and a
// request from this machine without a session are refused. Such a session
// is not proof of a person: this device's token (POST /auth/token) and a
// local process (POST /v1/session/link, then GET /auth/link/CODE) can start
// one, as a local process can run lmice fleet code -y itself. Once a
// person's sign-in (password and authenticator) is set up, s.person(r) is
// the stricter gate to use here (lmicego/joincode.go says the same).
// server-member-add and server-member-remove change who reaches a server
// over its own WireGuard network (lmice server members): a person's too
// (linuxmicePersonJobs).
var linuxmiceSignedInJobs = map[string]bool{"fleet-let-in": true, "fleet-refuse": true, "fleet-start": true, "fleet-code-cancel": true, "server-setup": true, "server-setup-head": true, "server-member-add": true, "server-member-remove": true, "server-member-move": true}

var (
	// An integration's step (lmice steps): COMPONENT/STEP.
	linuxmiceStepPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}/[a-z0-9][a-z0-9-]{0,40}$`)
	// lmice heat's window and moment.
	linuxmiceHeatSince = regexp.MustCompile(`^([1-9][0-9]{0,2}h|[1-9][0-9]?d)$`)
	linuxmiceHeatAt    = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	// linuxmiceConfigPart is a part of lmice's settings (lmice config PART).
	linuxmiceConfigPart = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)
	// Device names start alphanumeric so they can never read as flags.
	linuxmiceDevicePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// A new device name as lmice fleet rename takes it (Windows' limit).
	linuxmiceNewDeviceName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,13}[a-z0-9])?$`)
	// lmice egress allow's host and program (lmice checks them again).
	linuxmiceEgressHost    = regexp.MustCompile(`^(\*|(\*\.)?[a-z0-9][a-z0-9.-]{0,252}|[0-9a-f:.]{2,45}(/[0-9]{1,3})?)$`)
	linuxmiceEgressProgram = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	// How long an egress watch from the GUI lasts (lmice egress watch
	// --for). A short one runs inside lmice's call to the device (the egress
	// word's timeout, 150 s); a longer one is detached: the product registers
	// it with the device's own scheduler (Task Scheduler, a systemd user unit)
	// and returns, so it outlives the call. true means detached.
	linuxmiceEgressWindowFor = map[string]bool{"1m": false, "2m": false, "1h": true, "8h": true, "20h": true}
	// A tweak item as lmice tweaks note takes it: one word, * allowed; a
	// path may also have single spaces between its parts (a Mac's
	// ~/Library/Application Support). lmice checks them again.
	linuxmiceTweakItem = regexp.MustCompile(`^!?[A-Za-z0-9_./~*@+:=,-]{1,200}$`)
	linuxmiceTweakPath = regexp.MustCompile(`^!?[A-Za-z0-9_./~*@+:=,-]+( [A-Za-z0-9_./~*@+:=,-]+)*$`)
	// A Windows item (ADR 0122): KIND:PATTERN as the Windows reader prints
	// it, spaces and \ allowed (it is one argument, never in a shell).
	linuxmiceWindowsItem = regexp.MustCompile(`^(policy|service|task|startup|feature|file):[^\x00-\x1f\x7f]{1,300}$`)
	// How long a hold lasts (lmice hold --for): minutes, hours or days.
	linuxmiceHoldLength = regexp.MustCompile(`^[0-9]{1,3}[mhd]$`)
	// A key's fingerprint as ssh-keygen -l prints it (lmice intrusion known).
	linuxmiceFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	// An administrator's account as lmice intrusion lists it (DOMAIN\name
	// and spaces on Windows): one argument, never in a shell.
	linuxmiceAdminAccount = regexp.MustCompile(`^[^\x00-\x1f\x7f|-][^\x00-\x1f\x7f|]{0,255}$`)
	// A project's or tool's path for lmice deps unused: ~/... or /..., one
	// argument, never in a shell.
	linuxmiceUnusedPath = regexp.MustCompile(`^~?/[^\x00-\x1f\x7f|]{1,500}$`)
	// A tweak's name, as lmice-go's plainName takes it.
	linuxmiceTweakName = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$`)
	// A program name for lmice remove (lmice refuses the ones that keep a
	// device reachable).
	linuxmiceProgramPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	linuxmiceLocationPattern = regexp.MustCompile(`^~/[^\x00-\x1f]+$`)
	linuxmiceIDPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// A fleet's name: one plain word (lmice checks it again).
	linuxmiceFleetNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// An app's name as lmice ios takes it (letters, digits, - . _).
	linuxmiceIOSApp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// A CVE id for lmice cve.
	linuxmiceCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	// An advisory's id for lmice deps fix (lmice deps' own pattern).
	linuxmiceAdvisoryPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{1,80}$`)
	// A language runtime's name for lmice deps fix --runtime (lmice deps'
	// own pattern).
	linuxmiceRuntimePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	// A GitHub advisory's page, which lmice deps reads and keeps when
	// GitHub's database (and so OSV) has not got it yet.
	linuxmiceAdvisoryLink = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories/GHSA(-[A-Za-z0-9]{4}){3}/?$`)
	// lmice changes --since: a date or a span back from now.
	linuxmiceSincePattern = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,5}[mhdw])$`)
	// lmice changes --search: one line of text (passed as --search=TEXT).
	linuxmiceSearchPattern = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,200}$`)
	// An absolute or home path, no control characters, not a flag.
	linuxmicePathPattern = regexp.MustCompile(`^(/|~/)[^\x00-\x1f]{0,1000}$`)
	// A WireGuard public key (base64 of 32 bytes).
	linuxmiceWireGuardKeyPattern = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
	// A member of a server's own WireGuard network (lmice server members).
	linuxmiceServerMemberPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,31}$`)
	// A location on that network (lmice server members --location, ADR 0130).
	linuxmiceServerLocationPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// The head's account on a server (lmice server setup --head), and its
	// reach key: one OpenSSH public key line (lmice-go checks it again).
	linuxmiceServerHeadPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	linuxmiceSSHPublicKey      = regexp.MustCompile(`^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/]+={0,3}( [A-Za-z0-9@._-]{0,100})?$`)
	// A tool or application name (lmice tools / app ids).
	linuxmiceToolPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	// USER@HOST for joining a device.
	linuxmiceTargetPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`)
	// A schedule's name: one plain word. Which names exist is lmice's own
	// list (lmice schedules on|off refuses any other before it asks).
	linuxmiceSchedulePattern = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
	// A browser profile's id: "Default", "Profile 1", Firefox's folder.
	linuxmiceProfilePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	linuxmiceServicePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$`)
	linuxmiceUpstreamPattern = regexp.MustCompile(`^http://[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5}$`)
	// A name a certificate holds (*.example.com, head.example.com), and a
	// secret's place in the vault (business/cloudflare-dns).
	linuxmiceCertNamePattern = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)
	linuxmiceSecretPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}/[A-Za-z0-9._-]{1,128}$`)
	// A folder or file for lmice files: ~, ~/..., /... or C:/... (Windows).
	linuxmiceFilesPathPattern = regexp.MustCompile(`^(~|~/[^\x00-\x1f]{0,1000}|/[^\x00-\x1f]{0,1000}|[A-Za-z]:/[^\x00-\x1f]{0,1000})$`)
	// A branch name.
	linuxmiceBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$`)
	// A repository for lmice github push: NAME or OWNER/NAME.
	linuxmiceRepoNamePattern = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,99}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

type LinuxMiceView struct {
	View        string          `json:"view"`
	Available   bool            `json:"available"`
	Command     string          `json:"command,omitempty"`
	GeneratedAt string          `json:"generated_at"`
	DurationMS  int64           `json:"duration_ms"`
	ExitCode    int             `json:"exit_code"`
	Data        json.RawMessage `json:"data,omitempty"`
	// Output is a change's own words when it answers in text and succeeds.
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
	Hint   string `json:"hint,omitempty"`
	// Stale marks a cached result shown while a fresh one is being made;
	// the page asks again shortly.
	Stale bool `json:"stale,omitempty"`
	// RefreshError is why the last refresh failed; the answer shown is
	// the one before it.
	RefreshError string `json:"refresh_error,omitempty"`
	// Updating: the kept answer is from an older lmice whose answer had
	// another schema, so it is not shown; the page waits for the new one.
	Updating bool `json:"updating,omitempty"`
}

// LinuxMiceJobRequest asks for one plan or change.
type LinuxMiceJobRequest struct {
	// plan-sync, plan-switch, plan-retire, plan-carry, execute-sync,
	// execute-switch, execute-carry, execute-upkeep, tool-update,
	// agents-start, agents-stop, agents-browser-on, agents-browser-off,
	// agents-desktop-open, agents-desktop-close (ID is the profile), backups-pull, backups-usb,
	// server-update, server-reboot (ID is the server), server-setup
	// (Device the server: lmice server setup's steps marked to do),
	// clean-emergency (Device the device), space-data-save (Device the
	// device), space-data-restore (Device where the data goes, B whose
	// data it is, A the device that holds the backup key or empty),
	// space-data-pull,
	// org-fix (ID is the policy, Device the device),
	// projects-tidy, tool-publish, tool-prune, tool-install, setup-check, setup-save,
	// setup-apply, integration-enable or integration-disable.
	Kind   string `json:"kind"`
	A      string `json:"a,omitempty"`
	B      string `json:"b,omitempty"`
	Device string `json:"device,omitempty"`
	ID     string `json:"id,omitempty"`
	// tweaks-note (ADR 0112): ID the tweak's name, Device the machine, A
	// what it does, B why (empty: not recorded), Items KIND:VALUE with KIND
	// path, unit, package, kernel, shell or windows (VALUE KIND:PATTERN).
	Items []string `json:"items,omitempty"`
}

type LinuxMiceJob struct {
	ID         string        `json:"id"`
	Kind       string        `json:"kind"`
	Command    string        `json:"command"`
	Changes    bool          `json:"changes"`
	State      string        `json:"state"`
	StartedAt  string        `json:"started_at"`
	FinishedAt string        `json:"finished_at,omitempty"`
	View       LinuxMiceView `json:"view"`
}

type linuxmiceCache struct {
	mu         sync.Mutex
	entries    map[string]linuxmiceCacheEntry
	jobs       map[string]*LinuxMiceJob
	refreshing map[string]bool
	warmSkip   map[string]time.Time
	// dir keeps each read-only view's last answer on disk, so a restart of
	// micedale (an update restarts it, often several times a day) does
	// not make the next visit of a page wait for every
	// device again: the page gets the last answer at once, with its time,
	// while a fresh one is made. Empty: kept in memory only.
	dir string
	// schemas is the schema each view answers with from the lmice
	// installed now, as its fresh answers showed it (warm.go).
	schemas map[string]string
	// ctx ends with the server: background refreshes stop with it. Nil:
	// they run to their own limit.
	ctx context.Context
}

// slowView: a view that asks every device and takes seconds to a minute
// (upkeep about 12 s, hardware compare about 3 s, the map about a minute):
// a fresh answer counts for 5 minutes instead of one.
func slowView(name string) bool {
	switch name {
	case "map", "space", "upkeep", "hardware", "disk", "describe", "eol", "events", "intrusion", "ssh", "deps", "advisory", "rootuse", "tweaks", "server", "handover":
		return true
	}
	return false
}

func linuxmiceTTL(name string) time.Duration {
	if slowView(name) {
		return linuxmiceMapCacheTTL
	}
	switch name {
	case "attention":
		// A record read in milliseconds: a run that ended shows soon.
		return linuxmiceRecordTTL
	case "local":
		// This node's own name, which seldom changes.
		return linuxmiceMapCacheTTL
	}
	return linuxmiceCacheTTL
}

// getAny returns a cached view even after it expired, and whether it is
// still fresh.
func (c *linuxmiceCache) getAny(key string) (LinuxMiceView, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		// An answer from before micedale restarted: shown as expired, so
		// it is refreshed in the background.
		view, kept := c.keptLocked(key)
		if !kept {
			return LinuxMiceView{}, false, false
		}
		if c.entries == nil {
			c.entries = map[string]linuxmiceCacheEntry{}
		}
		c.entries[key] = linuxmiceCacheEntry{view: view}
		return view, false, true
	}
	view := entry.view
	view.RefreshError = entry.refreshErr
	return view, time.Now().Before(entry.expires), true
}

// viewsDir is where views' last answers are kept: DATA_DIR/views, or
// nowhere without a data directory.
func viewsDir(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "views")
}

// keptView is a view's answer as kept on disk, with its key, so a
// file is only ever read back for the arguments it was made with.
type keptView struct {
	Key  string        `json:"key"`
	View LinuxMiceView `json:"view"`
	// The lmice build that made it and the schema it answered with.
	Build  string `json:"build,omitempty"`
	Schema string `json:"schema,omitempty"`
}

// keptPath is where a view's answer is kept: its arguments hashed, so no
// argument becomes part of a path.
func (c *linuxmiceCache) keptPath(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.dir, hex.EncodeToString(sum[:16])+".json")
}

// kept reads a view's answer kept on disk, whatever its age: the page
// says how old it is while a fresh one is made.
func (c *linuxmiceCache) kept(key string) (LinuxMiceView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keptLocked(key)
}

func (c *linuxmiceCache) keptLocked(key string) (LinuxMiceView, bool) {
	if c.dir == "" {
		return LinuxMiceView{}, false
	}
	data, err := os.ReadFile(c.keptPath(key))
	if err != nil {
		return LinuxMiceView{}, false
	}
	var stored keptView
	if json.Unmarshal(data, &stored) != nil || stored.Key != key || len(stored.View.Data) == 0 {
		return LinuxMiceView{}, false
	}
	// A failure kept by an older micedale is no answer to show.
	if _, _, failed := lmiceFailure(stored.View.Data); failed && stored.View.ExitCode != 0 {
		return LinuxMiceView{}, false
	}
	if _, err := time.Parse(time.RFC3339, stored.View.GeneratedAt); err != nil {
		return LinuxMiceView{}, false
	}
	stored.View.Stale, stored.View.RefreshError, stored.View.Updating = false, "", false
	// An answer from another lmice build is shown while the new one is
	// made, unless the build installed now is known to answer this view
	// with another schema: then the page says it is updating.
	if stored.Build == lmiceBuild() {
		c.learnSchemaLocked(stored.View.View, stored.Schema)
	} else if now, known := c.schemas[stored.View.View]; known && now != stored.Schema {
		stored.View.Data, stored.View.Updating = nil, true
	}
	return stored.View, true
}

// keep writes a view's answer to disk (0600, replaced whole); a failure
// only means the visit after the next restart waits again. A plan
// (remove-plan, lost-plan, uninstall-plan) is not kept: what a change would
// do is read when it is asked. Nor are the sign-in service's accounts and
// apps (identity, sso): they are read in under a second, kept in memory
// only, and a change to them forgets them (handleIdentityAction).
func (c *linuxmiceCache) keep(name, key string, view LinuxMiceView) {
	if c.dir == "" || strings.HasSuffix(name, "-plan") || name == "identity" || name == "sso" || len(view.Data) == 0 {
		return
	}
	data, err := json.Marshal(keptView{Key: key, View: view, Build: lmiceBuild(), Schema: viewSchema(view.Data)})
	if err != nil || os.MkdirAll(c.dir, 0o700) != nil {
		return
	}
	temp, err := os.CreateTemp(c.dir, ".view-*")
	if err != nil {
		return
	}
	_, werr := temp.Write(data)
	if cerr := temp.Close(); werr != nil || cerr != nil || os.Rename(temp.Name(), c.keptPath(key)) != nil {
		_ = os.Remove(temp.Name())
	}
}

// The background refresh and the views kept warm: warm.go.

type linuxmiceCacheEntry struct {
	view    LinuxMiceView
	expires time.Time
	// refreshErr: the last refresh failed; view is the answer before it.
	refreshErr string
	// sent is the view as last sent (writeKept), so a large view is not
	// encoded and compressed again for every visit.
	sent *sentView
}

// sentView is a view's answer encoded as sent, plain and gzipped, with
// what makes one sending differ from the next.
type sentView struct {
	generatedAt, refreshErr string
	stale, updating         bool
	body, gz                []byte
}

// writeKept sends a view from the cache. The encoded answer is kept beside
// it: Third-party packages' view is 1.6 MB of JSON (200 KB gzipped), which
// took 50 ms to encode and compress on an idle machine and over a second on
// a busy one, at every visit. A new answer, a failed refresh or the answer
// going stale is a new encoding.
func (c *linuxmiceCache) writeKept(w http.ResponseWriter, r *http.Request, key string, view LinuxMiceView) {
	c.mu.Lock()
	entry, ok := c.entries[key]
	sent := entry.sent
	c.mu.Unlock()
	if sent == nil || sent.generatedAt != view.GeneratedAt || sent.refreshErr != view.RefreshError || sent.stale != view.Stale || sent.updating != view.Updating {
		body, err := json.Marshal(view)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		sent = &sentView{generatedAt: view.GeneratedAt, refreshErr: view.RefreshError, stale: view.Stale, updating: view.Updating, body: body}
		if len(body) >= 1024 {
			sent.gz = gzipped(body, gzip.DefaultCompression)
		}
		if ok {
			c.mu.Lock()
			if current, still := c.entries[key]; still && current.view.GeneratedAt == view.GeneratedAt {
				current.sent = sent
				c.entries[key] = current
			}
			c.mu.Unlock()
		}
	}
	writeViewBody(w, r, sent.body, sent.gz)
}

func (s *Server) handleFleetPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Always the page of the micedale that runs now, not one a browser kept
	// from before an update.
	w.Header().Set("Cache-Control", "no-cache")
	// Its buttons change things: no other site may frame it.
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Add("Vary", "Accept-Encoding")
	page := fleetPageFor(s.fleetIdentity(r.Context()))
	w.Header().Set("ETag", page.etag)
	if r.Header.Get("If-None-Match") == page.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if acceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(page.gzip())
		return
	}
	_, _ = w.Write(page.body)
}

// acceptsGzip: the request's Accept-Encoding names gzip, without q=0.
func acceptsGzip(r *http.Request) bool {
	for _, field := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		coding, params, _ := strings.Cut(field, ";")
		if strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			q, set := strings.CutPrefix(strings.ReplaceAll(params, " ", ""), "q=")
			weight, err := strconv.ParseFloat(q, 64)
			return !set || err == nil && weight > 0
		}
	}
	return false
}

// The embedded HTML is immutable. Only the fleet band can change between
// requests. Keep one version, including its validator, for repeat visits.
type fleetPage struct {
	id   fleetIdentity
	body []byte
	etag string
	gzip func() []byte
}

var fleetPageCache struct {
	sync.Mutex
	page *fleetPage
}

func fleetPageFor(id fleetIdentity) *fleetPage {
	fleetPageCache.Lock()
	defer fleetPageCache.Unlock()
	if p := fleetPageCache.page; p != nil && p.id == id {
		return p
	}
	body := []byte(withFleetBand(fleetHTML, id))
	sum := sha256.Sum256(body)
	fleetPageCache.page = &fleetPage{
		id: id, body: body,
		etag: `W/"` + hex.EncodeToString(sum[:12]) + `"`,
		gzip: sync.OnceValue(func() []byte { return gzipped(body, gzip.BestCompression) }),
	}
	return fleetPageCache.page
}

// linuxmiceDeviceViewCommands are the views for one device whose lmice
// words are not the view's name (services is lmice services).
var linuxmiceDeviceViewCommands = map[string][]string{"egress-report": {"egress", "report"}, "windows-space": {"windows", "space"}, "disk": {"space"}, "describe": {"describe", "--with-text"}, "link-health": {"health"}, "link-power": {"power"}, "power-recover": {"power", "recover"}, "lost-plan": {"lost", "--dry-run"}, "server-members": {"server", "members"}, "server-backup": {"server", "backup"}, "uninstall-plan": {"uninstall", "--dry-run"}}

// linuxmiceViewCommands is each view's lmice command path ("power
// recover", flags left out): the page's search links a feature lmice find
// found (its command path) to the page whose view runs that command.
func linuxmiceViewCommands() map[string]string {
	out := map[string]string{}
	path := func(args []string) string {
		var words []string
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				break
			}
			words = append(words, a)
		}
		return strings.Join(words, " ")
	}
	for name, args := range linuxmiceViews {
		if name != "local" {
			out[name] = path(args)
		}
	}
	for name, args := range linuxmiceDeviceViewCommands {
		out[name] = path(args)
	}
	for _, name := range []string{"services", "ports", "display", "windows", "schedules", "inventory", "guard", "skills", "ios", "debloat", "server", "power", "config", "files"} {
		if _, exists := out[name]; !exists {
			out[name] = name
		}
	}
	out["compare"] = "inventory compare"
	out["logs"] = "services logs"
	return out
}

func (s *Server) handleLinuxMice(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/v1/linuxmice/")
	if name == "jobs" || strings.HasPrefix(name, "jobs/") {
		s.handleLinuxMiceJobs(w, r, strings.TrimPrefix(strings.TrimPrefix(name, "jobs"), "/"))
		return
	}
	if name == "fleet-code" {
		s.handleFleetCode(w, r)
		return
	}
	if strings.HasPrefix(name, "identity/") {
		s.handleIdentityAction(w, r, strings.TrimPrefix(name, "identity/"))
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	query := r.URL.Query()
	var args []string
	switch name {
	case "capabilities":
		// The fleet name LinuxMice uses for this node, which can differ from
		// micedale's device id (for example a DHCP hostname on macOS).
		device := s.localDeviceName()
		writeJSON(w, http.StatusOK, map[string]any{
			"available":       LinuxMiceBinary() != "",
			"actions_enabled": LinuxMiceActionsEnabled(),
			"device":          device,
			"local_device":    device,
			"os":              runtime.GOOS,
			"views":           linuxmiceViewCommands(),
		})
		return
	case "diff":
		location, a, b := query.Get("location"), query.Get("a"), query.Get("b")
		if len(location) > 1024 || !linuxmiceLocationPattern.MatchString(location) || !linuxmiceDevicePattern.MatchString(a) || !linuxmiceDevicePattern.MatchString(b) {
			writeError(w, http.StatusBadRequest, errors.New("diff needs location=~/PATH, a=DEVICE and b=DEVICE"))
			return
		}
		args = []string{"workspace", "diff", location, "--between", a, b}
		if query.Get("patch") == "1" {
			args = append(args, "--patch")
		}
		args = append(args, "--format", "json")
	case "services", "ports", "display", "windows", "schedules", "inventory", "windows-space", "guard", "skills", "disk", "describe", "tweaks", "ios", "link-health", "link-power", "lost-plan", "server", "server-members", "server-backup", "power", "power-recover", "uninstall-plan", "debloat", "egress-report":
		// Without a device, lmice answers for the machine micedale runs on.
		// describe: the page shows lmice's own text view (ADR 0105).
		// link-health, link-power: a linked PC's answer through its link.
		// lost-plan: what lmice lost would do for a device or tailnet node
		// (a dry run: it reads every machine's keys and changes nothing).
		// server: lmice server's steps for one machine, read-only.
		// server-members: who is in a server's own WireGuard network.
		// server-backup: a fleet head's own backup (no device: micedale
		// runs on the head as its account, where the copies are).
		// uninstall-plan: what lmice added to a machine and what lmice
		// uninstall would take off or keep there (its plan, which changes
		// nothing; the removal is a command run at the machine).
		// egress-report: the newest egress watch's report on a device (lmice
		// egress report; exit 4 with its JSON when it has findings).
		command := linuxmiceDeviceViewCommands[name]
		if command == nil {
			command = []string{name}
		}
		args = append(append([]string{}, command...), "--format", "json")
		if device := query.Get("device"); device != "" {
			if !linuxmiceDevicePattern.MatchString(device) {
				writeError(w, http.StatusBadRequest, errors.New("invalid device"))
				return
			}
			args = append(append([]string{}, command...), "--device", device, "--format", "json")
		}
	case "config":
		// lmice config [PART]: every part and its source, or one part's
		// settings (read-only; lmice hides a secret's value).
		args = []string{"config", "--format", "json"}
		if part := query.Get("name"); part != "" {
			if !linuxmiceConfigPart.MatchString(part) {
				writeError(w, http.StatusBadRequest, errors.New("invalid part"))
				return
			}
			args = []string{"config", part, "--format", "json"}
		}
	case "rename-plan":
		// What lmice fleet rename OLD NEW would change (-n: it reads the
		// records and the machine's names, and changes nothing).
		from, to := query.Get("device"), query.Get("name")
		if !linuxmiceDevicePattern.MatchString(from) || !linuxmiceNewDeviceName.MatchString(to) {
			writeError(w, http.StatusBadRequest, errors.New("rename-plan needs device=OLD and name=NEW (small letters, digits and hyphens, 15 at most)"))
			return
		}
		args = []string{"fleet", "rename", from, to, "-n", "--format", "json"}
	case "logs":
		device, unit := query.Get("device"), query.Get("name")
		if !linuxmiceDevicePattern.MatchString(device) || !linuxmiceServicePattern.MatchString(unit) {
			writeError(w, http.StatusBadRequest, errors.New("logs needs device=DEVICE and name=SERVICE"))
			return
		}
		args = []string{"services", "logs", unit, "--device", device, "--lines", "200", "--format", "json"}
	case "identity", "sso", "handover":
		// identity and sso read the sign-in service's store, which needs
		// write access even to read (SQLite's journal, a lock file); the
		// handover status hashes every file once (minutes on a large
		// folder) and keeps its cache in ~/.local/state. This sandboxed
		// service can write neither, so they run through the user manager
		// like a change (userManagerView); they change nothing. Their last
		// answer is shown at once like any view's and made again in the
		// background.
		args = []string{name, "--format", "json"}
	case "remove-plan":
		// Only the plan: --dry-run, so lmice remove changes nothing and
		// exits 0 (without it, a plan waiting for approval exits 3).
		program := query.Get("name")
		if !linuxmiceProgramPattern.MatchString(program) {
			writeError(w, http.StatusBadRequest, errors.New("name a program, like opencode"))
			return
		}
		args = []string{"--dry-run", "remove", program}
		for _, device := range query["device"] {
			if !linuxmiceDevicePattern.MatchString(device) {
				writeError(w, http.StatusBadRequest, errors.New("invalid device"))
				return
			}
			args = append(args, "--device", device)
		}
		if query.Get("data") == "1" {
			args = append(args, "--with-data")
		}
		args = append(args, "--format", "json")
	case "files":
		device, path := query.Get("device"), query.Get("path")
		if !linuxmiceDevicePattern.MatchString(device) || !linuxmiceFilesPath(path) {
			writeError(w, http.StatusBadRequest, errors.New("files needs device=DEVICE and path=~, ~/PATH or an absolute path"))
			return
		}
		if local := s.localDeviceName(); local != "" && strings.EqualFold(device, local) && !s.isRemoteFleetDevice(device) {
			home, err := os.UserHomeDir()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			writeView(w, r, listLocalFilesAt(device, path, home))
			return
		}
		args = []string{"files", "--device", device, path, "--format", "json"}
	case "compare":
		a, b := query.Get("a"), query.Get("b")
		if !linuxmiceDevicePattern.MatchString(a) || !linuxmiceDevicePattern.MatchString(b) {
			writeError(w, http.StatusBadRequest, errors.New("compare needs a=DEVICE and b=DEVICE"))
			return
		}
		args = []string{"inventory", "compare", a, b, "--format", "json"}
	case "cve":
		// Without an id: the CVEs attention.toml watches.
		args = []string{"cve", "--format", "json"}
		if id := strings.ToUpper(query.Get("id")); id != "" {
			if !linuxmiceCVEPattern.MatchString(id) {
				writeError(w, http.StatusBadRequest, errors.New("a CVE id looks like CVE-YYYY-NNNNN"))
				return
			}
			args = []string{"cve", id, "--format", "json"}
		}
	case "advisory":
		// One advisory in every device's own packages (lmice deps
		// --advisory): an id other than a CVE (GHSA, GO, PYSEC ...), or a
		// GitHub advisory's page.
		id := strings.TrimSpace(query.Get("id"))
		if !linuxmiceAdvisoryPattern.MatchString(id) && !linuxmiceAdvisoryLink.MatchString(id) {
			writeError(w, http.StatusBadRequest, errors.New("an advisory is its id, such as GHSA-xxxx-xxxx-xxxx, or its page on https://github.com/OWNER/REPO/security/advisories/"))
			return
		}
		args = []string{"deps", "--fleet", "--advisory", id, "--format", "json"}
	case "selfhost":
		args = []string{"selfhost", "--format", "json"}
		if device := query.Get("device"); device != "" {
			if !linuxmiceDevicePattern.MatchString(device) {
				writeError(w, http.StatusBadRequest, errors.New("invalid device"))
				return
			}
			args = []string{"selfhost", "--device", device, "--format", "json"}
		}
	case "lan":
		// The local network as one device sees it, next to the router's table (lmice lan).
		args = []string{"lan", "--format", "json"}
		if device := query.Get("device"); device != "" {
			if !linuxmiceDevicePattern.MatchString(device) {
				writeError(w, http.StatusBadRequest, errors.New("invalid device"))
				return
			}
			args = []string{"lan", "--device", device, "--format", "json"}
		}
	case "changes":
		// The change log; since= and search= find older records in it
		// (lmice changes --since WHEN --search TEXT).
		args = []string{"changes"}
		since, search := query.Get("since"), query.Get("search")
		if since != "" {
			if !linuxmiceSincePattern.MatchString(since) {
				writeError(w, http.StatusBadRequest, errors.New("since is a date (2026-11-01) or a span (30m, 12h, 3d, 2w)"))
				return
			}
			args = append(args, "--since="+since)
		}
		if search != "" {
			if len(search) > 200 || !linuxmiceSearchPattern.MatchString(search) {
				writeError(w, http.StatusBadRequest, errors.New("search is one line of text, up to 200 characters"))
				return
			}
			args = append(args, "--search="+search)
		}
		args = append(args, "--format", "json")
	case "heat":
		// lmice heat (Go): what made a device hot, from its minute record;
		// device=D (another device), since=24h|7d, at=HH:MM (the minutes
		// around a moment); now=1 what uses the CPU now; fleet=1 one line
		// per device (what uses the CPU now on each). Nothing else.
		args = []string{"heat"}
		now, fleet, device := query.Get("now"), query.Get("fleet"), query.Get("device")
		window := query.Get("since") != "" || query.Get("at") != ""
		switch {
		case now != "" && now != "1", fleet != "" && fleet != "1":
			writeError(w, http.StatusBadRequest, errors.New("now and fleet are 1 or absent"))
			return
		case fleet == "1" && (device != "" || now != "" || window), now == "1" && window:
			writeError(w, http.StatusBadRequest, errors.New("fleet and now show what uses the CPU now; since and at read one device's record"))
			return
		case device != "" && !linuxmiceDevicePattern.MatchString(device):
			writeError(w, http.StatusBadRequest, errors.New("device is a device's name"))
			return
		}
		if fleet == "1" {
			args = append(args, "--fleet")
		}
		if now == "1" {
			args = append(args, "--now")
		}
		if device != "" {
			args = append(args, "--device", device)
		}
		if since := query.Get("since"); since != "" {
			if !linuxmiceHeatSince.MatchString(since) {
				writeError(w, http.StatusBadRequest, errors.New("since is hours or days: 24h, 7d"))
				return
			}
			args = append(args, "--since", since)
		}
		if at := query.Get("at"); at != "" {
			if !linuxmiceHeatAt.MatchString(at) {
				writeError(w, http.StatusBadRequest, errors.New("at is HH:MM"))
				return
			}
			args = append(args, "--at", at)
		}
		args = append(args, "--format", "json")
	case "vpn":
		// The fleet's VPNs, or one device read again (lmice vpn -d D).
		args = linuxmiceViews[name]
		if device := query.Get("device"); device != "" {
			if !linuxmiceDevicePattern.MatchString(device) {
				writeError(w, http.StatusBadRequest, errors.New("invalid device"))
				return
			}
			args = []string{"vpn", "--device", device, "--format", "json"}
		}
	default:
		fixed, ok := linuxmiceViews[name]
		if !ok || name == "local" {
			writeError(w, http.StatusNotFound, errors.New("unknown lmice view"))
			return
		}
		args = fixed
	}
	key := strings.Join(args, "\x00")
	if query.Get("refresh") == "" {
		if view, fresh, ok := s.linuxmice.getAny(key); ok {
			// Show the last result at once; an expired one is refreshed in
			// the background and the page asks again.
			if !fresh {
				s.linuxmice.refresh(name, key, args)
				view.Stale = true
			}
			view = s.normalizeLinuxMiceView(view)
			s.linuxmice.writeKept(w, r, key, view)
			return
		}
	} else {
		s.linuxmice.clearWarmSkip(key)
	}
	view := RunLinuxMiceView(r.Context(), name, args, viewTimeout(name))
	if name == "files" && view.Error != "" {
		if local := s.localDeviceName(); local != "" && strings.EqualFold(query.Get("device"), local) && (strings.Contains(view.Error, "unknown") || strings.Contains(view.Error, "not in")) {
			if home, err := os.UserHomeDir(); err == nil {
				view = listLocalFilesAt(query.Get("device"), query.Get("path"), home)
			}
		}
	}
	view = s.normalizeLinuxMiceView(view)
	if view.Error == "" {
		s.linuxmice.put(key, view, linuxmiceTTL(name))
		s.linuxmice.keep(name, key, view)
	}
	writeView(w, r, view)
}

func (s *Server) handleLinuxMiceJobs(w http.ResponseWriter, r *http.Request, id string) {
	switch {
	case r.Method == http.MethodGet && id == "":
		writeJSON(w, http.StatusOK, s.linuxmice.listJobs())
	case r.Method == http.MethodGet:
		job, ok := s.linuxmice.job(id)
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("unknown job"))
			return
		}
		writeJSON(w, http.StatusOK, job)
	case r.Method == http.MethodPost && id == "":
		if !sameOriginJSON(r) {
			writeError(w, http.StatusForbidden, errors.New("lmice jobs need a same-origin JSON request"))
			return
		}
		var req LinuxMiceJobRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		args, changes, err := linuxmiceJobArgs(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// A job that uses a secret from the vault is a person's, as the
		// vault itself is (ADR 0107): never a device session's.
		if what, ok := linuxmicePersonJobs[req.Kind]; ok {
			if _, person := s.person(r); !person {
				writeError(w, http.StatusForbidden, s.notPerson(what))
				return
			}
		}
		if linuxmiceSignedInJobs[req.Kind] && !s.signedIn(r) {
			writeError(w, http.StatusForbidden, errors.New("this needs a browser session signed in to the lmice GUI (this device's token or a local process can also start one; the API's bearer token and a request from this machine without a session are refused)"))
			return
		}
		if changes && !LinuxMiceActionsEnabled() {
			writeError(w, http.StatusForbidden, errors.New("changes are turned off on this node; set MICEDALE_ACTIONS=1 to allow them, or run the command in a terminal"))
			return
		}
		job, err := s.linuxmice.start(req.Kind, args, changes)
		if err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, http.StatusAccepted, job)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// linuxmiceJobArgs turns a request into fixed lmice arguments; it reports
// whether the command changes anything.
func linuxmiceJobArgs(req LinuxMiceJobRequest) ([]string, bool, error) {
	pair := func() error {
		if !linuxmiceDevicePattern.MatchString(req.A) || !linuxmiceDevicePattern.MatchString(req.B) || req.A == req.B {
			return errors.New("pick two different devices (a and b)")
		}
		return nil
	}
	switch req.Kind {
	case "plan-sync", "execute-sync":
		if err := pair(); err != nil {
			return nil, false, err
		}
		args := []string{"workspace", "sync", req.A, req.B, "--format", "json"}
		if req.Kind == "execute-sync" {
			return append(args, "-y"), true, nil
		}
		return args, false, nil
	case "plan-switch", "execute-switch":
		if err := pair(); err != nil {
			return nil, false, err
		}
		args := []string{"workspace", "switch", req.B, "--from", req.A, "--format", "json"}
		if req.Kind == "execute-switch" {
			return append(args, "-y"), true, nil
		}
		return args, false, nil
	case "plan-retire":
		if err := pair(); err != nil {
			return nil, false, err
		}
		return []string{"workspace", "retire", "-d", req.A, "--to", req.B, "--format", "json"}, false, nil
	case "plan-carry", "execute-carry":
		if err := pair(); err != nil {
			return nil, false, err
		}
		args := []string{"workspace", "carry", "-d", req.A, "--to", req.B, "--format", "json"}
		if req.Kind == "execute-carry" {
			return append(args, "-y"), true, nil
		}
		return args, false, nil
	case "execute-upkeep":
		return []string{"upkeep", "--yes", "--format", "json"}, true, nil
	case "projects-tidy":
		return []string{"projects", "tidy", "--yes", "--format", "json"}, true, nil
	case "agents-start", "agents-stop", "agents-browser-on", "agents-browser-off", "agents-desktop-on", "agents-desktop-off", "agents-park", "agents-park-back":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		action := map[string][]string{
			"agents-start":       {"start"},
			"agents-stop":        {"stop"},
			"agents-browser-on":  {"browser", "on"},
			"agents-browser-off": {"browser", "off"},
			"agents-desktop-on":  {"desktop", "on"},
			"agents-desktop-off": {"desktop", "off"},
			"agents-park":        {"park"},
			"agents-park-back":   {"park", "back"},
		}[req.Kind]
		args := append([]string{"agents"}, action...)
		return append(args, "--device", req.Device, "--yes", "--format", "json"), true, nil
	case "agents-desktop-open", "agents-desktop-close":
		if !linuxmiceIDPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a profile and a device")
		}
		action := strings.TrimPrefix(req.Kind, "agents-desktop-")
		return []string{"agents", "desktop", action, req.ID, "--device", req.Device, "--yes", "--format", "json"}, true, nil
	case "server-update", "server-reboot":
		if !linuxmiceIDPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a server")
		}
		return []string{"servers", strings.TrimPrefix(req.Kind, "server-"), "-d", req.ID, "--yes", "--format", "json"}, true, nil
	case "server-setup":
		// The steps lmice server marks to do; it refuses the firewall while
		// lmice comes in another way, and an account (--admin) is the CLI's.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a server")
		}
		return []string{"--yes", "server", "setup", "--device", req.Device, "--format", "json"}, true, nil
	case "server-setup-head":
		// The server as the fleet's head (lmice server setup --head): ID the
		// head's account, A its reach key (optional). It moves every login's
		// keys into root's files and ends the owner's sudo without a
		// password, so a person's job (linuxmicePersonJobs).
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceServerHeadPattern.MatchString(req.ID) || req.ID == "root" || (req.A != "" && !linuxmiceSSHPublicKey.MatchString(req.A)) {
			return nil, false, errors.New("give the server, the head's account (such as lmice) and, optionally, its reach key (one public key line)")
		}
		args := []string{"--yes", "server", "setup", "--device", req.Device, "--head", req.ID}
		if req.A != "" {
			args = append(args, "--head-key", req.A)
		}
		return append(args, "--format", "json"), true, nil
	case "server-member-add":
		// ID the member's name, A the public key its device made, B its role:
		// "" (a person), "admin" (SSH too), "site" or "site:CIDR" (a device at
		// a company's location, the network behind it), then ":LOCATION" for a
		// site's or a person's location ("site:CIDR:north", "site::north",
		// "::north"). A phone's key is made on the server and shown as a QR
		// code in a terminal only, never here.
		role, rest, _ := strings.Cut(req.B, ":")
		lan, location := rest, ""
		if i := strings.LastIndex(rest, ":"); i >= 0 && !strings.Contains(rest[i+1:], "/") {
			// (an IPv6 network keeps its colons and is refused below)
			lan, location = rest[:i], rest[i+1:]
		}
		if location != "" && (!linuxmiceServerLocationPattern.MatchString(location) || location == "none" || role == "admin") {
			return nil, false, errors.New("a location is a plain lower-case word such as north, for a site or a person (an admin reaches every location)")
		}
		if lan != "" {
			// A private network only (lmice server members checks it again,
			// and against the server's own networks).
			p, err := netip.ParsePrefix(lan)
			// (100.64.0.0/10 is Tailscale's: a person's device that also runs
			// it would send the site's traffic there.)
			private := err == nil && p.Addr().Is4() && slices.ContainsFunc([]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, func(r string) bool {
				q := netip.MustParsePrefix(r)
				return q.Bits() <= p.Bits() && q.Contains(p.Addr())
			})
			if !private {
				return nil, false, errors.New("a site's network is a private IPv4 network (in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16) such as 192.168.10.0/24")
			}
		}
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceServerMemberPattern.MatchString(req.ID) || !linuxmiceWireGuardKeyPattern.MatchString(req.A) || (role != "" && role != "admin" && role != "site") || (lan != "" && role != "site") {
			return nil, false, errors.New("give the server, the member's name and the public key its device made")
		}
		args := []string{"--yes", "server", "members", "add", req.ID, "--key", req.A, "--device", req.Device, "--format", "json"}
		switch role {
		case "admin":
			args = append(args, "--admin")
		case "site":
			args = append(args, "--site")
			if lan != "" {
				args = append(args, "--lan", lan)
			}
		}
		if location != "" {
			args = append(args, "--location", location)
		}
		return args, true, nil
	case "server-member-move":
		// ID the member, A its new location, or none.
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceServerMemberPattern.MatchString(req.ID) || !linuxmiceServerLocationPattern.MatchString(req.A) {
			return nil, false, errors.New("pick a server, a member and a location (a plain lower-case word, or none)")
		}
		return []string{"--yes", "server", "members", "move", req.ID, "--location", req.A, "--device", req.Device, "--format", "json"}, true, nil
	case "server-member-remove":
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceServerMemberPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a server and a member")
		}
		return []string{"--yes", "server", "members", "remove", req.ID, "--device", req.Device, "--format", "json"}, true, nil
	case "backups-pull":
		return []string{"backups", "pull", "--yes", "--format", "json"}, true, nil
	case "space-data-save":
		// A device's data no rebuild brings back, encrypted to the backup
		// key into Backups on this machine.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"space", "data", "save", "--device", req.Device, "--yes", "--format", "json"}, true, nil
	case "space-data-restore":
		// B's newest data backup onto Device, opened where the backup key
		// is (A, or this machine), what is there kept as .pre-restore-DATE.
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceDevicePattern.MatchString(req.B) || req.A != "" && !linuxmiceDevicePattern.MatchString(req.A) {
			return nil, false, errors.New("pick the device the data goes on, whose data it is, and where the backup key is")
		}
		args := []string{"space", "data", "restore", "--device", req.Device, "--from", req.B}
		if req.A != "" {
			args = append(args, "--key-on", req.A)
		}
		return append(args, "--yes", "--format", "json"), true, nil
	case "space-data-pull":
		// On the machine that holds the backup key: the device data
		// backups copied there, checked.
		return []string{"space", "data", "pull", "--yes", "--format", "json"}, true, nil
	case "server-backup-make":
		// A fleet head's backup now, encrypted to its owner (on the head).
		return []string{"server", "backup", "make", "--yes", "--format", "json"}, true, nil
	case "server-backup-pull":
		// The owner's machine takes the head's newest copy, checked.
		return []string{"server", "backup", "pull", "--yes", "--format", "json"}, true, nil
	case "clean-emergency":
		// A critical disk's rebuildable build output, oldest first, from
		// Attention's button (the scheduled run does it on its own).
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"clean", "--emergency", "--device", req.Device, "--yes", "--format", "json"}, true, nil
	case "org-fix":
		if req.ID != "screen-lock" && req.ID != "security-updates" {
			return nil, false, errors.New("only a screen lock or automatic security updates are fixed from here")
		}
		if !linuxmiceIDPattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"org", "fix", req.ID, "-d", req.Device, "--yes", "--format", "json"}, true, nil
	case "tool-publish":
		if !linuxmiceIDPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a tool")
		}
		return []string{"tools", "publish", req.ID, "--yes", "--format", "json"}, true, nil
	case "tool-prune":
		return []string{"tools", "prune", "--yes", "--format", "json"}, true, nil
	case "tool-install":
		if !linuxmiceIDPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a tool and a device")
		}
		return []string{"tools", "install", req.ID, "--device", req.Device, "--yes", "--format", "json"}, true, nil
	case "tool-update":
		if !linuxmiceIDPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a tool and a device")
		}
		return []string{"tools", "update", req.ID, "--device", req.Device, "--yes", "--format", "json"}, true, nil
	case "setup-check", "setup-save", "setup-apply":
		// Device is the device to check or change; B, when set, is the device
		// whose setup file it is compared with (--like).
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		args := []string{"setup"}
		switch req.Kind {
		case "setup-save":
			args = append(args, "save")
		case "setup-apply":
			args = append(args, "apply")
		}
		args = append(args, "--device", req.Device)
		if req.Kind != "setup-save" && req.B != "" && req.B != req.Device {
			if !linuxmiceDevicePattern.MatchString(req.B) {
				return nil, false, errors.New("invalid --like device")
			}
			args = append(args, "--like", req.B)
		}
		if req.Kind == "setup-check" {
			return append(args, "--format", "json"), false, nil
		}
		return append(args, "--yes", "--format", "json"), true, nil
	case "https-apply":
		return []string{"--yes", "https", "apply"}, true, nil
	case "module-on", "module-off":
		if !linuxmiceIDPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a module")
		}
		return []string{"--yes", "modules", strings.TrimPrefix(req.Kind, "module-"), req.ID}, true, nil
	case "service-restart":
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceServicePattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a device and a service")
		}
		return []string{"--yes", "services", "restart", req.ID, "--device", req.Device}, true, nil
	case "fleet-capture":
		return []string{"--yes", "fleet", "capture", "--commit"}, true, nil
	case "fleet-apply":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "fleet", "apply", "--device", req.Device}, true, nil
	case "github-mirror":
		return []string{"--yes", "--format", "json", "github", "mirror"}, true, nil
	case "github-schedule":
		return []string{"--yes", "github", "schedule", "on"}, true, nil
	case "github-push":
		// ID is the repository (empty: every one with something to push),
		// B a branch to send alone. Fast-forward only, through the push check.
		// A "releases": the signed release files the GitHub releases
		// repository lacks (lmice github push --releases), nothing else.
		if req.A == "releases" {
			if req.ID != "" || req.B != "" {
				return nil, false, errors.New("the releases go on their own")
			}
			return []string{"--yes", "--format", "json", "github", "push", "--releases"}, true, nil
		}
		if req.A != "" {
			return nil, false, errors.New("a push is a repository's or the releases'")
		}
		if req.ID == "" {
			if req.B != "" {
				return nil, false, errors.New("a branch goes with one repository")
			}
			return []string{"--yes", "--format", "json", "github", "push", "--all"}, true, nil
		}
		if !linuxmiceRepoNamePattern.MatchString(req.ID) {
			return nil, false, errors.New("name a repository")
		}
		args := []string{"--yes", "--format", "json", "github", "push", req.ID}
		if req.B != "" {
			if !linuxmiceBranchPattern.MatchString(req.B) || strings.Contains(req.B, "..") {
				return nil, false, errors.New("a branch name is letters, digits, . _ / -")
			}
			args = append(args, "--branch", req.B)
		}
		return args, true, nil
	case "remove":
		// ID is the program, Device the device, A is "data" to move its
		// settings and data aside too.
		if !linuxmiceProgramPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("name a program and a device")
		}
		args := []string{"--yes", "--format", "json", "remove", req.ID, "--device", req.Device}
		if req.A == "data" {
			args = append(args, "--with-data")
		}
		return args, true, nil
	case "browsers-add":
		// ID is the extension, Device the device, A the browser, B the
		// profile's id.
		if !linuxmiceToolPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceToolPattern.MatchString(req.A) || !linuxmiceProfilePattern.MatchString(req.B) {
			return nil, false, errors.New("pick an extension, a device, a browser and a profile")
		}
		return []string{"--yes", "--format", "json", "browsers", "add", req.ID, "--device", req.Device, "--browser", req.A, "--profile", req.B}, true, nil
	case "browsers-update":
		return []string{"--yes", "--format", "json", "browsers", "update", "--fleet"}, true, nil
	case "skills-install":
		// ID is a skill name, or "all" for every skill in every collection.
		if req.ID != "all" && !linuxmiceToolPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a skill, or all")
		}
		args := []string{"--yes", "--format", "json", "skills", "install"}
		if req.ID == "all" {
			args = append(args, "--all")
		} else {
			args = append(args, req.ID)
		}
		if req.Device != "" {
			if !linuxmiceDevicePattern.MatchString(req.Device) {
				return nil, false, errors.New("pick a device")
			}
			args = append(args, "--device", req.Device)
		}
		return args, true, nil
	case "guard-install", "guard-scan", "guard-actions":
		return linuxmiceGuardJobArgs(req)
	case "checkouts-update":
		if req.Device == "" {
			return []string{"--yes", "--format", "json", "checkouts", "update"}, true, nil
		}
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "--format", "json", "checkouts", "update", "--device", req.Device}, true, nil
	case "schedule-on", "schedule-off":
		// ID is the schedule, as lmice schedules -o json names it.
		if !linuxmiceSchedulePattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a schedule")
		}
		args := []string{"--yes", "schedules", strings.TrimPrefix(req.Kind, "schedule-"), req.ID}
		if req.Device != "" {
			if !linuxmiceDevicePattern.MatchString(req.Device) {
				return nil, false, errors.New("pick a device")
			}
			args = append(args, "--device", req.Device)
		}
		return args, true, nil
	case "files-copy":
		// A is DEVICE:PATH to bring, B is DEVICE:FOLDER it goes into; lmice
		// never overwrites (a taken name gets " (2)").
		for _, side := range []string{req.A, req.B} {
			device, path, ok := strings.Cut(side, ":")
			if !ok || !linuxmiceDevicePattern.MatchString(device) || !linuxmiceFilesPath(path) {
				return nil, false, errors.New("files-copy needs a=DEVICE:PATH and b=DEVICE:FOLDER")
			}
		}
		return []string{"--yes", "--format", "json", "files", "copy", req.A, req.B}, true, nil
	case "files-copy-plan":
		// The plan of a copy onto a device whose data stays on it (ADR
		// 0120): every file, its size and where it goes, shown before the
		// copy is approved; -n changes nothing.
		for _, side := range []string{req.A, req.B} {
			device, path, ok := strings.Cut(side, ":")
			if !ok || !linuxmiceDevicePattern.MatchString(device) || !linuxmiceFilesPath(path) {
				return nil, false, errors.New("files-copy-plan needs a=DEVICE:PATH and b=DEVICE:FOLDER")
			}
		}
		return []string{"--dry-run", "--format", "json", "files", "copy", req.A, req.B}, false, nil
	case "fleet-send", "fleet-fetch":
		// A is the path on this machine, B the path on Device; neither
		// command overwrites anything.
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmicePathPattern.MatchString(req.A) || !linuxmicePathPattern.MatchString(req.B) || strings.Contains(req.A+"/"+req.B, "/../") {
			return nil, false, errors.New("pick a device and two paths (absolute or ~/...)")
		}
		if req.Kind == "fleet-send" {
			return []string{"--yes", "fleet", "send", req.A, req.B, "-d", req.Device}, true, nil
		}
		return []string{"--yes", "fleet", "fetch", req.B, req.A, "-d", req.Device}, true, nil
	case "net-add":
		// ID is the name, A the WireGuard public key, B an optional address.
		if !linuxmiceDevicePattern.MatchString(req.ID) || !linuxmiceWireGuardKeyPattern.MatchString(req.A) || (req.B != "" && net.ParseIP(req.B).To4() == nil) {
			return nil, false, errors.New("give a name, the device's public key and optionally an address")
		}
		args := []string{"--yes", "net", "add", req.ID, "--key", req.A}
		if req.B != "" {
			args = append(args, "--address", req.B)
		}
		return args, true, nil
	case "net-policy":
		return []string{"--yes", "net", "policy"}, true, nil
	case "tools-roll":
		if !linuxmiceToolPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a tool")
		}
		return []string{"--yes", "--format", "json", "tools", "roll", req.ID}, true, nil
	case "tools-roll-pending":
		// The approved rolls finished on the devices reachable again; no
		// publish (lmice tools roll --pending).
		return []string{"--yes", "--format", "json", "tools", "roll", "--pending"}, true, nil
	case "tests-run":
		return []string{"--yes", "--format", "json", "tests", "run"}, true, nil
	case "app-update":
		if !linuxmiceToolPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick an application")
		}
		return []string{"--yes", "app", "update", req.ID}, true, nil
	case "sso-switch", "sso-rollback":
		// lmice sso (ADR 0125): an app to signing in through this device's
		// sign-in service, or back; ID is the app (its component file's name).
		if !linuxmiceToolPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick an app")
		}
		return []string{"--yes", "--format", "json", "sso", strings.TrimPrefix(req.Kind, "sso-"), req.ID}, true, nil
	case "tools-signing":
		// A Mac keeps its permissions (lmice tools signing, ADR 0128): a
		// macOS password dialog on that Mac's screen, once.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "--format", "json", "tools", "signing", "-d", req.Device}, true, nil
	case "ssh-keys-only-sudo":
		// SSH keys only where root needs the account's password: that
		// password from the vault, given to sudo there unseen (lmice vault
		// sudo). A person's only (linuxmicePersonJobs).
		// ID is the vault that holds it (lmice steps names it: the agents'
		// vault since ADR 0107 phase 1).
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceDevicePattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a device and the vault with its login password")
		}
		return []string{"--yes", "vault", "sudo", req.ID + "/" + req.Device + "-login", "-d", req.Device, "--", "lmice", "ssh", "keys-only", "-d", req.Device, "-y"}, true, nil
	case "steps-run":
		// An integration's setup step from its component file (lmice steps).
		if !linuxmiceStepPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a step and a device")
		}
		return []string{"--yes", "--format", "json", "steps", "run", req.ID, "-d", req.Device}, true, nil
	case "sso-gui":
		// This GUI's own password sign-in (lmice sso gui): its client, its
		// secret into its settings unseen, then micedale restarts, which ends
		// this job with it; the page asks /v1/session until it is on.
		return []string{"--yes", "--format", "json", "sso", "gui"}, true, nil
	case "backups-verify":
		return []string{"--yes", "--format", "json", "backups", "verify"}, true, nil
	case "backups-usb":
		// The newest backup onto the marked USB drive plugged into this
		// machine (lmice backups usb, lmice-go's).
		return []string{"backups", "usb", "--yes", "--format", "json"}, true, nil
	case "attention-notify":
		// The page's Check now: while the timer's run goes on, it waits
		// for that run's record instead of a second run.
		return []string{"--yes", "attention", "notify", "--wait"}, true, nil
	case "windows-ssh-open", "windows-ssh-lock":
		// Lock or unlock a Windows PC's LinuxMice access, by hand (ADR 0084).
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if req.Kind == "windows-ssh-lock" {
			return []string{"--yes", "windows", "ssh", "off", "--device", req.Device}, true, nil
		}
		return []string{"--yes", "windows", "ssh", "on", "--device", req.Device}, true, nil
	case "windows-ssh":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "windows", "ssh", "--device", req.Device}, true, nil
	case "signin-app", "signin-app-remove":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		args := []string{"--yes", "--format", "json", "signin", "app", "--on", req.Device}
		if req.Kind == "signin-app-remove" {
			args = append(args, "--remove")
		}
		return args, true, nil
	case "https-trust", "https-names":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "https", strings.TrimPrefix(req.Kind, "https-"), "--device", req.Device}, true, nil
	case "inbox-on":
		return []string{"--yes", "inbox", "on"}, true, nil
	case "pages-fetch":
		// Every declared page, or the one ID names (lmice checks it is
		// declared).
		args := []string{"--yes", "pages", "fetch"}
		if req.ID != "" {
			if !linuxmicePageName.MatchString(req.ID) {
				return nil, false, errors.New("a page's name is a plain lower-case word")
			}
			args = append(args, req.ID)
		}
		return append(args, "--format", "json"), true, nil
	case "tweaks-note":
		if !linuxmiceTweakName.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("give the tweak a plain name (letters, digits, - . _, at most 64) and pick a device")
		}
		if len(req.A) > 1000 || len(req.B) > 1000 || strings.ContainsAny(req.A+req.B, "\n\r") {
			return nil, false, errors.New("what and why are one line each, at most 1000 characters")
		}
		args := []string{"--yes", "tweaks", "note", req.ID, "--device", req.Device}
		if req.A != "" {
			args = append(args, "--what", req.A)
		}
		// An empty Why leaves a recorded reason as it is (it is never wiped).
		if req.B != "" {
			args = append(args, "--why", req.B)
		}
		for _, item := range req.Items {
			kind, value, ok := strings.Cut(item, ":")
			if kind == "windows" {
				if !linuxmiceWindowsItem.MatchString(value) {
					return nil, false, errors.New(strconv.Quote(item) + " is not a Windows tweak item (windows:KIND:PATTERN, KIND policy, service, task, startup, feature or file)")
				}
				args = append(args, "--windows", value)
				continue
			}
			fits := linuxmiceTweakItem.MatchString(value) || (kind == "path" && len(value) <= 300 && linuxmiceTweakPath.MatchString(value))
			if !ok || !fits || !map[string]bool{"path": true, "unit": true, "package": true, "kernel": true, "shell": true}[kind] {
				return nil, false, errors.New(strconv.Quote(item) + " is not a tweak item (path:, unit:, package:, kernel: or shell:, no quotes or shell characters; a path may have spaces)")
			}
			args = append(args, "--"+kind, value)
		}
		return append(args, "--format", "json"), true, nil
	case "hold", "hold-off":
		// Device the machine; A how long (30m, 4h, 2d) for a hold.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if req.Kind == "hold-off" {
			return []string{"--yes", "hold", "off", "--device", req.Device, "--format", "json"}, true, nil
		}
		if !linuxmiceHoldLength.MatchString(req.A) {
			return nil, false, errors.New("how long: 30m, 4h or 2d")
		}
		return []string{"--yes", "hold", "--device", req.Device, "--for", req.A, "--format", "json"}, true, nil
	case "deps-unused", "deps-used":
		// ID the project's or tool's path (~/... or /...), Device the one
		// device it is on or empty for every device, A who said it is
		// unused and when (deps-unused only).
		if !linuxmiceUnusedPath.MatchString(req.ID) || strings.HasSuffix(req.ID, "/") || strings.Contains(req.ID+"/", "/../") || strings.Contains(req.ID+"/", "/./") || strings.Contains(req.ID, "//") {
			return nil, false, errors.New("the path is ~/... or /..., the folder or file, without . or .. steps")
		}
		if req.Device != "" && !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device, or none for every device")
		}
		args := []string{"--yes", "deps", "used", req.ID}
		if req.Kind == "deps-unused" {
			why := strings.TrimSpace(req.A)
			if why == "" || len(why) > 300 || strings.ContainsAny(why, "\x00\n\r") {
				return nil, false, errors.New("say who said it is unused and when, in one line of at most 300 characters")
			}
			args = []string{"--yes", "deps", "unused", req.ID, "--why", why}
		}
		if req.Device != "" {
			args = append(args, "--device", req.Device)
		}
		return append(args, "--format", "json"), true, nil
	case "deps-fix":
		// ID the advisory (its id or an alias, as lmice deps names it),
		// Device the machine, B "major" when a later major version of a
		// container's image may be taken (a person's yes to that jump), B
		// "runtime" when ID is a language runtime's name (ruby, node), moved
		// to its branch's newest patch.
		if req.B == "runtime" {
			if !linuxmiceRuntimePattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
				return nil, false, errors.New("pick a device and the runtime (ruby, python, node, go, as lmice deps names it)")
			}
			return []string{"--yes", "deps", "fix", "--device", req.Device, "--runtime", req.ID, "--format", "json"}, true, nil
		}
		if !linuxmiceAdvisoryPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device and the advisory (CVE-YYYY-NNNNN, GHSA-..., GO-..., as lmice deps names it)")
		}
		if req.B != "" && req.B != "major" {
			return nil, false, errors.New("major and runtime are the only choices besides the plain fix")
		}
		args := []string{"--yes", "deps", "fix", "--device", req.Device, "--advisory", req.ID}
		if req.B == "major" {
			args = append(args, "--major")
		}
		return append(args, "--format", "json"), true, nil
	case "intrusion-known":
		// ID the key's fingerprint, A whose it is, B "anywhere" when it may
		// log in from outside the tailnet and the home network.
		if !linuxmiceFingerprint.MatchString(req.ID) {
			return nil, false, errors.New("that is not a key fingerprint (SHA256:... as lmice intrusion shows it)")
		}
		holder := strings.TrimSpace(req.A)
		if holder == "" || len(holder) > 200 || strings.ContainsAny(holder, "\x00\n\r") {
			return nil, false, errors.New("say whose the key is, in one line of at most 200 characters")
		}
		if req.B != "" && req.B != "anywhere" {
			return nil, false, errors.New("from is anywhere or left out")
		}
		args := []string{"--yes", "intrusion", "known", req.ID, "--holder", holder}
		if req.B == "anywhere" {
			args = append(args, "--anywhere")
		}
		return append(args, "--format", "json"), true, nil
	case "intrusion-admin-known":
		// ID the account, Device its machine, A whose it is, B "windows"
		// for the Windows a WSL device runs on.
		if !linuxmiceAdminAccount.MatchString(req.ID) {
			return nil, false, errors.New("that is not an account name as lmice intrusion lists it")
		}
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		holder := strings.TrimSpace(req.A)
		if holder == "" || len(holder) > 200 || strings.ContainsAny(holder, "\x00\n\r") {
			return nil, false, errors.New("say whose the account is, in one line of at most 200 characters")
		}
		if req.B != "" && req.B != "windows" {
			return nil, false, errors.New("the side is windows or left out")
		}
		args := []string{"--yes", "intrusion", "known", "--admin", req.ID, "--device", req.Device, "--holder", holder}
		if req.B == "windows" {
			args = append(args, "--windows")
		}
		return append(args, "--format", "json"), true, nil
	case "intrusion-threat-known":
		// ID Defender's name for the detection, Device its machine, A why
		// it happened, B when it was detected (as lmice intrusion lists
		// it), Items ["windows"] for the Windows a WSL device runs on.
		name, why := strings.TrimSpace(req.ID), strings.TrimSpace(req.A)
		if name == "" || len(name) > 200 || strings.ContainsAny(name, "\x00\n\r") {
			return nil, false, errors.New("that is not a detection's name as lmice intrusion lists it")
		}
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if _, err := time.Parse("2006-01-02 15:04", req.B); err != nil {
			return nil, false, errors.New("when it was detected: YYYY-MM-DD HH:MM, as lmice intrusion lists it")
		}
		if why == "" || len(why) > 300 || strings.ContainsAny(why, "\x00\n\r") {
			return nil, false, errors.New("say what it was, in one line of at most 300 characters")
		}
		args := []string{"--yes", "intrusion", "known", "--threat", name, "--device", req.Device, "--detected", req.B, "--why", why}
		switch {
		case len(req.Items) == 1 && req.Items[0] == "windows":
			args = append(args, "--windows")
		case len(req.Items) > 0:
			return nil, false, errors.New("the side is windows or left out")
		}
		return append(args, "--format", "json"), true, nil
	case "ssh-allow", "ssh-revoke", "ssh-keys-only":
		// Device the machine; ID the key's fingerprint (allow, revoke).
		// lmice ssh itself refuses a key keys.toml does not know (allow),
		// lmice's own key (revoke) and passwords off while still in use.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if req.Kind == "ssh-keys-only" {
			return []string{"--yes", "ssh", "keys-only", "--device", req.Device, "--format", "json"}, true, nil
		}
		if !linuxmiceFingerprint.MatchString(req.ID) {
			return nil, false, errors.New("that is not a key fingerprint (SHA256:... as lmice ssh shows it)")
		}
		return []string{"--yes", "ssh", strings.TrimPrefix(req.Kind, "ssh-"), req.ID, "--device", req.Device, "--format", "json"}, true, nil
	case "privacy-fix", "privacy-fix-plan":
		// Device the device, ID what: agents (the coding agents' telemetry),
		// brew (a Mac's Homebrew analytics) or env (DO_NOT_TRACK and the
		// tools' opt-outs in the login environment). No root: the privacy
		// integration on that device sets it; a root fix is the person's and
		// has no button.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if req.ID != "agents" && req.ID != "brew" && req.ID != "env" {
			return nil, false, errors.New("lmice privacy fixes agents, brew or env from here")
		}
		if req.Kind == "privacy-fix-plan" {
			return []string{"--dry-run", "privacy", "fix", req.ID, "--device", req.Device, "--format", "json"}, false, nil
		}
		return []string{"--yes", "privacy", "fix", req.ID, "--device", req.Device, "--format", "json"}, true, nil
	case "egress-allow", "egress-note":
		// ID the host (a name, *.suffix, an address or a CIDR), A why (one
		// line: why it may leave, or for a note what it is), B the program
		// (optional). lmice egress allow and note check each again and
		// refuse "*" without a program.
		host, why, program := strings.ToLower(strings.TrimSpace(req.ID)), strings.TrimSpace(req.A), strings.TrimSpace(req.B)
		if !linuxmiceEgressHost.MatchString(host) {
			return nil, false, errors.New("name the host: a name, *.suffix, an address or a CIDR")
		}
		if why == "" || len(why) > 300 || strings.ContainsAny(why, "\x00\n\r") {
			return nil, false, errors.New("say why, in one line of at most 300 characters")
		}
		args := []string{"--yes", "egress", strings.TrimPrefix(req.Kind, "egress-"), host, "--why", why}
		if program != "" {
			if !linuxmiceEgressProgram.MatchString(program) {
				return nil, false, errors.New("that is not a program's name")
			}
			args = append(args, "--program", program)
		}
		return append(args, "--format", "json"), true, nil
	case "egress-watch":
		// Device the device, A how long (linuxmiceEgressWindowFor): lmice
		// egress watch samples its outside connections every 10 s for that
		// long and writes one report there (the view egress-report reads it).
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if req.A == "off" {
			return []string{"--yes", "egress", "watch", "--off", "--device", req.Device, "--format", "json"}, true, nil
		}
		detach, ok := linuxmiceEgressWindowFor[req.A]
		if !ok {
			return nil, false, errors.New("a watch from here lasts 1m, 2m, 1h, 8h or 20h, or off stops one")
		}
		args := []string{"--yes", "egress", "watch", "--for", req.A}
		if detach {
			args = append(args, "--detach")
		}
		return append(args, "--device", req.Device, "--format", "json"), true, nil
	case "fleet-rename":
		// ID the device, A its new name, B why (optional, one line): lmice
		// fleet rename renames its records, its own name and its tailnet
		// name, and refuses the device it runs on.
		why := strings.TrimSpace(req.B)
		if !linuxmiceDevicePattern.MatchString(req.ID) || !linuxmiceNewDeviceName.MatchString(req.A) {
			return nil, false, errors.New("name the device and its new name: small letters, digits and hyphens, a letter first, 15 at most")
		}
		if len(why) > 300 || strings.ContainsAny(why, "\x00\n\r") {
			return nil, false, errors.New("say why in one line of at most 300 characters")
		}
		args := []string{"--yes", "fleet", "rename", req.ID, req.A}
		if why != "" {
			args = append(args, "--why", why)
		}
		return append(args, "--format", "json"), true, nil
	case "fleet-forget":
		// ID the device: lmice fleet forget comments its records out (the
		// fleet file, this device's list, keys.toml) and changes no
		// machine; it refuses the device it runs on.
		if !linuxmiceDevicePattern.MatchString(req.ID) {
			return nil, false, errors.New("name the device")
		}
		return []string{"--yes", "fleet", "forget", req.ID, "--format", "json"}, true, nil
	case "lost", "lost-found":
		// ID the device or tailnet node, by its name (as --device, so a
		// name like "found" is never read as the verb); A why (lost only,
		// one line). lmice lost itself refuses this node and a server.
		if !linuxmiceDevicePattern.MatchString(req.ID) {
			return nil, false, errors.New("name the device or tailnet node")
		}
		if req.Kind == "lost-found" {
			return []string{"--yes", "lost", "found", "--device", req.ID, "--format", "json"}, true, nil
		}
		args := []string{"--yes", "lost", "--device", req.ID}
		if why := strings.TrimSpace(req.A); why != "" {
			if len(why) > 300 || strings.ContainsAny(why, "\x00\n\r") {
				return nil, false, errors.New("why is one line of at most 300 characters")
			}
			args = append(args, "--why", why)
		}
		return append(args, "--format", "json"), true, nil
	case "drill-end":
		// Device the machine holding a rebuild drill's copy; lmice drill end
		// takes down only what the drill's record says it added.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "drill", "end", "--device", req.Device, "--format", "json"}, true, nil
	case "fleet-let-in", "fleet-refuse":
		// ID the machine that asked (lmice fleet asked let-in|refuse NAME).
		if !reachName.MatchString(req.ID) {
			return nil, false, errors.New("pick a machine that asked to join")
		}
		verb := map[string]string{"fleet-let-in": "let-in", "fleet-refuse": "refuse"}[req.Kind]
		return []string{"fleet", "asked", verb, req.ID, "-y", "-o", "json"}, true, nil
	case "fleet-code-cancel":
		// ID the code of a line this browser made and will not use.
		if !joinCodeFormat.MatchString(req.ID) {
			return nil, false, errors.New("no join code to cancel")
		}
		return []string{"fleet", "code", "cancel", req.ID, "-y", "-o", "json"}, true, nil
	case "fleet-start":
		// Start a fleet on this machine (lmice fleet standalone --name):
		// ID the fleet's name, Items its roles: gui, releases, runs:ID.
		if !linuxmiceFleetNamePattern.MatchString(req.ID) {
			return nil, false, errors.New("name the fleet with one plain word (letters, digits, . _ -)")
		}
		// --new: refused by lmice when this machine has a fleet file already.
		args := []string{"fleet", "standalone", "--new", "--name", req.ID}
		for _, item := range req.Items {
			id, runs := strings.CutPrefix(item, "runs:")
			switch {
			case item == "gui":
				args = append(args, "--gui")
			case item == "releases":
				args = append(args, "--releases")
			case runs && linuxmiceIDPattern.MatchString(id):
				args = append(args, "--runs", id)
			default:
				return nil, false, errors.New("a fleet's roles are gui, releases and runs:ID")
			}
		}
		return append(args, "-y", "-o", "json"), true, nil
	case "fleet-join":
		// ID is the new device's name, A its USER@HOST, B an optional jump.
		if !linuxmiceDevicePattern.MatchString(req.ID) || !linuxmiceTargetPattern.MatchString(req.A) || (req.B != "" && !linuxmiceDevicePattern.MatchString(req.B)) {
			return nil, false, errors.New("give a name and USER@HOST")
		}
		args := []string{"--yes", "fleet", "join", req.ID, "--target", req.A}
		if req.B != "" {
			args = append(args, "--via", req.B)
		}
		return args, true, nil
	case "net-join":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "net", "join", "--device", req.Device}, true, nil
	case "net-ssh-allow":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a network member")
		}
		return []string{"--yes", "net", "ssh-allow", req.Device}, true, nil
	case "net-remove":
		if !linuxmiceDevicePattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a member")
		}
		return []string{"--yes", "net", "remove", req.ID}, true, nil
	case "ios-build", "ios-build-install", "ios-build-link", "ios-install":
		// lmice ios (Go): an app received on a Mac built there with Xcode
		// in its signed-in session, and put on the paired iPhone.
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceIOSApp.MatchString(req.ID) {
			return nil, false, errors.New("pick a Mac and an app it has received")
		}
		switch req.Kind {
		case "ios-build":
			return []string{"--yes", "ios", "build", req.ID, "--device", req.Device}, true, nil
		case "ios-build-install":
			return []string{"--yes", "ios", "build", req.ID, "--device", req.Device, "--install"}, true, nil
		case "ios-build-link":
			// The app on the iPhone over Tailscale: an install link, tailnet
			// only, for 20 minutes or one download, shown in the job's
			// output (never pushed to the phone: no danger).
			return []string{"--yes", "ios", "build", req.ID, "--device", req.Device, "--link"}, true, nil
		}
		return []string{"--yes", "ios", "install", req.ID, "--device", req.Device}, true, nil
	case "vpn-kill-switch":
		// lmice vpn kill-switch on|off -d D: the kill switch alone on a VPN
		// lmice set up; the VPN restarts for a few seconds.
		if !linuxmiceDevicePattern.MatchString(req.Device) || (req.ID != "on" && req.ID != "off") {
			return nil, false, errors.New("pick a device and on or off")
		}
		return []string{"--yes", "vpn", "kill-switch", req.ID, "--device", req.Device, "--format", "json"}, true, nil
	case "vpn-off":
		// lmice vpn off -d D: the VPN stopped, its files kept; the internet
		// goes the direct way again (Attention's button when it broke).
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "vpn", "off", "--device", req.Device, "--format", "json"}, true, nil
	case "power-set":
		if !linuxmiceDevicePattern.MatchString(req.Device) || !slices.Contains([]string{"power-saver", "balanced", "performance"}, req.ID) {
			return nil, false, errors.New("pick a device and power-saver, balanced or performance")
		}
		return []string{"--yes", "power", "set", req.ID, "--device", req.Device}, true, nil
	case "power-recover":
		// lmice power recover on -d D: the parts that are off turned on
		// (the lockup panic, the hardware watchdog, the BIOS's power-on).
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "power", "recover", "on", "--device", req.Device}, true, nil
	case "power-lid", "power-sleep", "power-screen", "power-lock", "power-lowpower":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		switch req.Kind {
		case "power-lid":
			if req.ID != "stay-on" && req.ID != "sleep" {
				return nil, false, errors.New("closing the lid: stay-on or sleep")
			}
			return []string{"--yes", "power", "lid", req.ID, "--device", req.Device}, true, nil
		case "power-lock":
			if req.ID != "screen" && req.ID != "5" {
				return nil, false, errors.New("choose lock on screen off or after five minutes")
			}
			return []string{"--yes", "power", "lock", req.ID, "--device", req.Device}, true, nil
		case "power-sleep", "power-screen":
			// never, or 1 to 1440 minutes (lmice power refuses more).
			if minutes, err := strconv.Atoi(req.ID); req.ID != "never" && (err != nil || minutes < 1 || minutes > 1440 || strconv.Itoa(minutes) != req.ID) {
				return nil, false, errors.New("idle timer when plugged in: never, or 1 to 1440 minutes")
			}
			return []string{"--yes", "power", strings.TrimPrefix(req.Kind, "power-"), req.ID, "--device", req.Device}, true, nil
		}
		if (req.ID != "on" && req.ID != "off") || (req.A != "battery" && req.A != "always") {
			return nil, false, errors.New("Low Power Mode: on or off, on battery or always")
		}
		return []string{"--yes", "power", "lowpower", req.ID, "--" + req.A, "--device", req.Device}, true, nil
	case "debloat-apply-plan", "debloat-apply", "debloat-undo-plan", "debloat-undo":
		// lmice debloat (ADR 0131) on one Windows PC: ID one catalogue item,
		// or A every one (essential to apply, all to undo); the plan (-n,
		// nothing changed) first, then the change.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a Windows PC")
		}
		verb := "apply"
		if strings.HasPrefix(req.Kind, "debloat-undo") {
			verb = "undo"
		}
		var which []string
		switch {
		case req.A == "" && linuxmiceIDPattern.MatchString(req.ID):
			which = []string{req.ID}
		case req.ID == "" && verb == "apply" && req.A == "essential":
			which = []string{"--level", "essential"}
		case req.ID == "" && verb == "undo" && req.A == "all":
			which = []string{"--all"}
		default:
			return nil, false, errors.New("pick an item, or every one")
		}
		args := append(append([]string{"debloat", verb}, which...), "--device", req.Device)
		if strings.HasSuffix(req.Kind, "-plan") {
			return append([]string{"--dry-run", "--format", "json"}, args...), false, nil
		}
		return append([]string{"--yes", "--format", "json"}, args...), true, nil
	case "display-on", "display-off":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		return []string{"--yes", "display", "virtual", strings.TrimPrefix(req.Kind, "display-"), "--device", req.Device}, true, nil
	case "https-add":
		port, err := strconv.Atoi(req.A)
		if !linuxmiceIDPattern.MatchString(req.ID) || err != nil || port < 1024 || port > 65535 || !linuxmiceUpstreamPattern.MatchString(req.B) {
			return nil, false, errors.New("give a name, a port of 1024 or above and http://PRIVATE-IP:PORT")
		}
		return []string{"--yes", "https", "add", req.ID, "--port", strconv.Itoa(port), "--to", req.B}, true, nil
	case "https-remove":
		if !linuxmiceIDPattern.MatchString(req.ID) {
			return nil, false, errors.New("pick a site")
		}
		return []string{"--yes", "https", "remove", req.ID}, true, nil
	case "https-acme":
		// The certificate from Let's Encrypt: ID staging or production, A
		// the address, B the token's place in the vault, Items the names.
		// lmice checks them again and refuses until the zone answers.
		if (req.ID != "staging" && req.ID != "production") || !identityEmailPattern.MatchString(req.A) || !linuxmiceSecretPattern.MatchString(req.B) || len(req.Items) == 0 || len(req.Items) > 10 {
			return nil, false, errors.New("give the names, an address and the token's place in the vault (VAULT/NAME)")
		}
		args := []string{"--yes", "https", "acme"}
		for _, name := range req.Items {
			if !linuxmiceCertNamePattern.MatchString(name) {
				return nil, false, errors.New("a name is lowercase, like *.example.com or head.example.com")
			}
			args = append(args, name)
		}
		args = append(args, "--email", req.A, "--token", req.B)
		if req.ID == "staging" {
			args = append(args, "--staging")
		}
		return args, true, nil
	case "https-acme-off":
		return []string{"--yes", "https", "acme", "--off"}, true, nil
	case "integration-enable", "integration-disable":
		if !linuxmiceIDPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick an integration id and a device")
		}
		action := strings.TrimPrefix(req.Kind, "integration-")
		return []string{"--yes", "integrations", action, req.ID, "--device", req.Device, "--format", "json"}, true, nil
	case "harden-apply", "harden-off":
		// Device is a fleet device or a server; A "until-reboot" writes
		// nothing that lasts.
		if !linuxmiceDevicePattern.MatchString(req.Device) || (req.A != "" && req.A != "until-reboot") || (req.Kind == "harden-off" && req.A != "") {
			return nil, false, errors.New("pick a device (and until-reboot or nothing)")
		}
		args := []string{"--yes", "--format", "json", "harden", strings.TrimPrefix(req.Kind, "harden-"), "--device", req.Device}
		if req.A == "until-reboot" {
			args = append(args, "--until-reboot")
		}
		return args, true, nil
	case "skills-off", "skills-on":
		// ID is the skill, A the agent (an id from lmice's agent table, or
		// empty for every agent here). It acts on this node's agents; lmice
		// refuses an agent it does not know.
		if !linuxmiceToolPattern.MatchString(req.ID) || (req.A != "" && !linuxmiceToolPattern.MatchString(req.A)) {
			return nil, false, errors.New("pick a skill and an agent")
		}
		args := []string{"--yes", "--format", "json", "skills", strings.TrimPrefix(req.Kind, "skills-"), req.ID}
		if req.A != "" {
			args = append(args, "--agent", req.A)
		}
		return args, true, nil
	case "handover-pack", "handover-clear", "handover-purge":
		// ID is the handover, Device the device to act on, A (pack only)
		// the folder the package goes to.
		if !linuxmiceIDPattern.MatchString(req.ID) || !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a handover and a device")
		}
		args := []string{"--yes", "--format", "json", "handover", strings.TrimPrefix(req.Kind, "handover-"), req.ID, "--device", req.Device}
		if req.A != "" {
			if req.Kind != "handover-pack" || !linuxmicePathPattern.MatchString(req.A) || strings.Contains("/"+req.A+"/", "/../") {
				return nil, false, errors.New("the package folder is an absolute path or ~/FOLDER")
			}
			args = append(args, "--to", req.A)
		}
		return args, true, nil
	case "handover-checklist":
		// ID is the handover; the file goes to ~/handover/NAME on this node.
		if !linuxmiceIDPattern.MatchString(req.ID) || req.Device != "" || req.A != "" {
			return nil, false, errors.New("pick a handover")
		}
		return []string{"--yes", "--format", "json", "handover", "checklist", req.ID}, true, nil
	case "handover-receipt":
		// ID is the handover, A the receipt file on this node.
		if !linuxmiceIDPattern.MatchString(req.ID) || !linuxmicePathPattern.MatchString(req.A) || strings.Contains("/"+req.A+"/", "/../") {
			return nil, false, errors.New("pick a handover and the receipt file (~/PATH or an absolute path)")
		}
		file := req.A
		if strings.HasPrefix(file, "~/") {
			// The job runs lmice without a shell; lmice reads the path as given.
			if home, err := os.UserHomeDir(); err == nil {
				file = home + file[1:]
			}
		}
		return []string{"--yes", "--format", "json", "handover", "receipt", req.ID, file}, true, nil
	case "malware-run":
		// A scan now, as the daily timer runs it (lmice malware run).
		return []string{"--yes", "--format", "json", "malware", "run"}, true, nil
	case "clean-plan", "clean":
		// Old rebuildable build output on one device: the plan (--dry-run,
		// nothing removed) first, then the clean.
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick a device")
		}
		if req.Kind == "clean-plan" {
			return []string{"--dry-run", "--format", "json", "clean", "--device", req.Device}, false, nil
		}
		return []string{"--yes", "--format", "json", "clean", "--device", req.Device}, true, nil
	case "drill-keep":
		// A drill's copy kept on purpose; A is why (one line).
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceSearchPattern.MatchString(req.A) {
			return nil, false, errors.New("pick the drill's device and say in one line why it is kept")
		}
		return []string{"--yes", "--format", "json", "drill", "keep", "--device", req.Device, "--why", req.A}, true, nil
	case "watch-set":
		// Device watches ID, pushing to its own ntfy (never a public server).
		if !linuxmiceDevicePattern.MatchString(req.Device) || !linuxmiceDevicePattern.MatchString(req.ID) || req.ID == req.Device {
			return nil, false, errors.New("pick the watching device and another device it watches")
		}
		return []string{"--yes", "watch", "set", req.ID, "--push", "own", "--device", req.Device}, true, nil
	case "watch-test", "watch-schedule-on", "watch-schedule-off":
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("pick the watching device")
		}
		if req.Kind == "watch-test" {
			return []string{"--yes", "watch", "test", "--device", req.Device}, true, nil
		}
		return []string{"--yes", "watch", "schedule", strings.TrimPrefix(req.Kind, "watch-schedule-"), "--device", req.Device}, true, nil
	case "router-watch-on", "router-watch-off":
		return []string{"--yes", "router", "watch", strings.TrimPrefix(req.Kind, "router-watch-")}, true, nil
	case "conversations-copy":
		// Packs both devices of each pair and copies them to each other.
		return []string{"--yes", "--format", "json", "conversations", "copy"}, true, nil
	case "sync-plan", "sync":
		// The shared folders with the paired device (or Device): the plan
		// first, then the sync, newest copy wins, nothing deleted.
		args := []string{"--yes", "--format", "json", "sync"}
		changes := true
		if req.Kind == "sync-plan" {
			args, changes = []string{"--dry-run", "--format", "json", "sync"}, false
		}
		if req.Device != "" {
			if !linuxmiceDevicePattern.MatchString(req.Device) {
				return nil, false, errors.New("pick a device")
			}
			args = append(args, "--device", req.Device)
		}
		return args, changes, nil
	}
	return nil, false, errors.New("unknown job kind")
}

// linuxmiceLocal returns this node's LinuxMice device name, cached like a view.
// linuxmiceFilesPath: a path lmice files takes, without .. anywhere.
func linuxmiceFilesPath(path string) bool {
	return linuxmiceFilesPathPattern.MatchString(path) && !strings.Contains("/"+path+"/", "/../")
}

// It never waits for lmice (about 1.4 s, and the page's first drawing waits
// for capabilities): the last answer, kept across restarts, is used at
// once and an expired one made again in the background; before any answer
// the caller's own device name stands.
func (s *Server) linuxmiceLocal() string {
	name := "local"
	args := linuxmiceViews[name]
	key := strings.Join(args, "\x00")
	view, fresh, ok := s.linuxmice.getAny(key)
	if !fresh {
		s.linuxmice.refresh(name, key, args)
	}
	if !ok {
		return ""
	}
	var report struct {
		Device string `json:"device"`
	}
	if json.Unmarshal(view.Data, &report) != nil {
		return ""
	}
	return report.Device
}

func (s *Server) localDeviceName() string {
	if local := strings.TrimSpace(s.linuxmiceLocal()); local != "" {
		return local
	}
	if id := strings.TrimSpace(s.cfg.DeviceID); id != "" {
		return id
	}
	if host, err := os.Hostname(); err == nil {
		host, _, _ = strings.Cut(strings.TrimSpace(host), ".")
		return host
	}
	return ""
}

// sameOriginJSON rejects cross-site form posts: the body must be JSON, and a
// browser's Origin header must name this host.
func sameOriginJSON(r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	return err == nil && strings.EqualFold(parsed.Host, r.Host)
}

func LinuxMiceActionsEnabled() bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv("MICEDALE_ACTIONS")))
	return value == "1" || value == "true" || value == "yes"
}

// RunLinuxMiceView runs one lmice command and keeps its JSON. A view that
// must write where this sandboxed service cannot (userManagerView) runs
// through the user manager like a change; it changes nothing.
func RunLinuxMiceView(ctx context.Context, name string, args []string, timeout time.Duration) LinuxMiceView {
	return runLinuxMiceWith(ctx, LinuxMiceBinary(), name, args, timeout, userManagerView(name))
}

// userManagerView: a read-only view whose lmice command writes a journal,
// a lock or a cache of its own (identity, sso, handover).
func userManagerView(name string) bool {
	return name == "identity" || name == "sso" || name == "handover"
}

// viewTimeout is how long a view may take: the handover status hashes
// every file once, minutes on a large folder.
func viewTimeout(name string) time.Duration {
	if name == "handover" {
		return linuxmicePlanTimeout
	}
	return linuxmiceTimeout
}

// linuxmiceGuardJobArgs maps the Guard page's jobs to lmice guard words. The
// settings are per device: Device, when given, runs the command on that
// device's own lmice. Only the scan changes nothing; the rest are changes,
// approved by the button (--yes; lmice asks otherwise, ADR 0111).
func linuxmiceGuardJobArgs(req LinuxMiceJobRequest) ([]string, bool, error) {
	args := []string{"--format", "json", "guard"}
	if req.Kind != "guard-scan" && req.Kind != "guard-actions" {
		args = []string{"--yes", "--format", "json", "guard"}
	}
	if req.Device != "" {
		if !linuxmiceDevicePattern.MatchString(req.Device) {
			return nil, false, errors.New("invalid device")
		}
		args = append(args, "--device", req.Device)
	}
	switch req.Kind {
	case "guard-install":
		return append(args, "install"), true, nil
	case "guard-scan":
		return append(args, "scan"), false, nil
	case "guard-actions":
		// GitHub Actions locked to a commit (lmice guard actions, Go):
		// reads the device's repositories, changes nothing.
		return append(args, "actions"), false, nil
	}
	// A repository's rules are the rules integration's (ADR 0113): lmice
	// has no job that writes them.
	return nil, false, errors.New("unknown guard job")
}

// runLinuxMiceWith runs one lmice command with a binary chosen by the caller,
// so a background job keeps the binary it was started with.
func runLinuxMiceWith(ctx context.Context, binary, name string, args []string, timeout time.Duration, changes ...bool) LinuxMiceView {
	view := LinuxMiceView{View: name, GeneratedAt: time.Now().UTC().Format(time.RFC3339)}
	if binary == "" {
		view.Hint = "install lmice (the linuxmice-cli package, or into ~/.local/bin) to see fleet workspace views here"
		return view
	}
	view.Available = true
	view.Command = "lmice " + strings.Join(args, " ")
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	// Changes run through the user's systemd manager when micedale is sandboxed
	// (lmiceCommand); read-only views run directly.
	cmd := lmiceCommand(cctx, binary, args, len(changes) > 0 && changes[0])
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	release, err := takeLmiceSlot(cctx)
	if err != nil {
		view.Error = err.Error()
		view.Hint = "the GUI runs at most " + strconv.Itoa(cap(lmiceSlotChan())) + " lmice commands at once (" + lmiceAtOnceKey + ")"
		return view
	}
	err = cmd.Run()
	release()
	view.DurationMS = time.Since(start).Milliseconds()
	if cmd.ProcessState != nil {
		view.ExitCode = cmd.ProcessState.ExitCode()
	}
	if stdout.Len() > linuxmiceOutputLimit {
		view.Error = "lmice output exceeded the dashboard limit"
		return view
	}
	// Some lmice commands report a verdict through their exit status but
	// still print a complete JSON report; keep it.
	if json.Valid(stdout.Bytes()) && stdout.Len() > 0 {
		view.Data = json.RawMessage(stdout.Bytes())
		// A failure lmice answers as JSON ({"error": {code, message,
		// hint}}) is the view's error and hint too, so the page says what
		// happened and what to run instead of drawing an empty report. The
		// data stays for the parts that read it themselves.
		if message, hint, failed := lmiceFailure(view.Data); failed && err != nil {
			view.Error, view.Hint = message, hint
		}
		return view
	}
	// A change that answers in text and exits 0 succeeded: its stderr holds
	// notes (the --yes note, audit lines), not an error.
	if err == nil {
		view.Output = strings.TrimSpace(Shorten(stdout.String(), 64<<10))
		return view
	}
	view.Error = strings.TrimSpace(Shorten(stderr.String(), 4096))
	if view.Error == "" && err != nil {
		view.Error = err.Error()
	}
	if strings.Contains(view.Error, "unrecognized subcommand") || strings.Contains(view.Error, "unexpected argument") {
		view.Hint = "this lmice is older than the view; install a current build"
	}
	return view
}

// lmiceFailure reads lmice's own JSON failure, {"error": {"message": ...,
// "hint": ...}}.
func lmiceFailure(data []byte) (message, hint string, failed bool) {
	var answer struct {
		Error *struct{ Message, Hint string } `json:"error"`
	}
	if json.Unmarshal(data, &answer) != nil || answer.Error == nil || answer.Error.Message == "" {
		return "", "", false
	}
	return answer.Error.Message, answer.Error.Hint, true
}

// LinuxMiceBinary finds lmice: MICEDALE_LMICE, then PATH, then beside this
// executable, then the usual per-user and system locations (services run
// without a login PATH).
func LinuxMiceBinary() string {
	if path := strings.TrimSpace(os.Getenv("MICEDALE_LMICE")); path != "" {
		return path
	}
	if path, err := exec.LookPath("lmice"); err == nil {
		return path
	}
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	return findLinuxMiceBinary(runtime.GOOS, exe, home)
}

func findLinuxMiceBinary(goos, exePath, homeDir string) string {
	var candidates []string
	// Check trusted per-user and system install locations before falling back
	// to a sibling binary beside the executable.
	if goos == "windows" {
		if homeDir != "" {
			candidates = append(candidates, filepath.Join(homeDir, ".lmice", "lmice.exe"))
		}
	} else {
		if homeDir != "" {
			candidates = append(candidates, filepath.Join(homeDir, ".local", "bin", "lmice"))
		}
		candidates = append(candidates, "/usr/local/bin/lmice", "/usr/bin/lmice")
	}
	if exePath != "" && filepath.IsAbs(exePath) {
		name := "lmice"
		if goos == "windows" {
			name = "lmice.exe"
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(exePath), name))
	}
	for _, path := range candidates {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if goos == "windows" || info.Mode()&0o111 != 0 {
			return path
		}
	}
	return ""
}

func (c *linuxmiceCache) get(key string) (LinuxMiceView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || time.Now().After(entry.expires) {
		return LinuxMiceView{}, false
	}
	return entry.view, true
}

func (c *linuxmiceCache) put(key string, view LinuxMiceView, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]linuxmiceCacheEntry{}
	}
	c.entries[key] = linuxmiceCacheEntry{view: view, expires: time.Now().Add(ttl)}
	c.learnSchemaLocked(view.View, viewSchema(view.Data))
}

// start runs a job in the background. The same command while it still
// runs is that job (a second press of Check now waits for the first); a
// change is refused while another change is still running.
func (c *linuxmiceCache) start(kind string, args []string, changes bool) (LinuxMiceJob, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jobs == nil {
		c.jobs = map[string]*LinuxMiceJob{}
	}
	command := "lmice " + strings.Join(args, " ")
	for _, job := range c.jobs {
		if job.State == "running" && job.Kind == kind && job.Command == command {
			return *job, nil
		}
	}
	if changes {
		for _, job := range c.jobs {
			if job.Changes && job.State == "running" {
				return LinuxMiceJob{}, errors.New("another change is still running: " + job.Command)
			}
		}
	}
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	job := &LinuxMiceJob{
		ID:        hex.EncodeToString(raw),
		Kind:      kind,
		Command:   command,
		Changes:   changes,
		State:     "running",
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	c.jobs[job.ID] = job
	c.pruneLocked()
	timeout := linuxmicePlanTimeout
	if changes {
		timeout = linuxmiceRunTimeout
	}
	// Resolved now, not when the goroutine runs: the job must use the lmice
	// it was started with even if the environment changes meanwhile.
	binary := LinuxMiceBinary()
	go func() {
		// Changes must finish even if the browser goes away.
		view := runLinuxMiceWith(context.Background(), binary, kind, args, timeout, changes)
		c.mu.Lock()
		defer c.mu.Unlock()
		job.View = view
		job.State = "done"
		if view.Error != "" {
			job.State = "failed"
		}
		job.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		if changes {
			// Whatever the views showed may be stale now.
			c.entries = nil
		}
	}()
	return *job, nil
}

func (c *linuxmiceCache) pruneLocked() {
	if len(c.jobs) <= linuxmiceJobsKept {
		return
	}
	finished := make([]*LinuxMiceJob, 0, len(c.jobs))
	for _, job := range c.jobs {
		if job.State != "running" {
			finished = append(finished, job)
		}
	}
	sort.Slice(finished, func(i, j int) bool { return finished[i].StartedAt < finished[j].StartedAt })
	for _, job := range finished {
		if len(c.jobs) <= linuxmiceJobsKept {
			return
		}
		delete(c.jobs, job.ID)
	}
}

func (c *linuxmiceCache) job(id string) (LinuxMiceJob, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	job, ok := c.jobs[id]
	if !ok {
		return LinuxMiceJob{}, false
	}
	return *job, true
}

func (c *linuxmiceCache) listJobs() []LinuxMiceJob {
	c.mu.Lock()
	defer c.mu.Unlock()
	jobs := make([]LinuxMiceJob, 0, len(c.jobs))
	for _, job := range c.jobs {
		copy := *job
		copy.View.Data = nil
		jobs = append(jobs, copy)
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].StartedAt > jobs[j].StartedAt })
	return jobs
}

// handleFleetCode makes a join code (lmice fleet code) and gives it to the
// browser session that asked (signed in to the GUI, s.signedIn: see
// linuxmiceSignedInJobs for what that does and does not prove), and to no
// one else: it is not a job, so no job record keeps it.
//
//	POST /v1/linuxmice/fleet-code {"os": "linux"|"macos"|"windows"}
func (s *Server) handleFleetCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !sameOriginJSON(r) {
		writeError(w, http.StatusForbidden, errors.New("a join code needs a same-origin JSON request"))
		return
	}
	if !s.signedIn(r) {
		writeError(w, http.StatusForbidden, errors.New("a join code: this needs a browser session signed in to the lmice GUI (this device's token or a local process can also start one; the API's bearer token and a request from this machine without a session are refused)"))
		return
	}
	if !LinuxMiceActionsEnabled() {
		writeError(w, http.StatusForbidden, errors.New("changes are turned off on this node (MICEDALE_ACTIONS)"))
		return
	}
	var req struct {
		OS string `json:"os"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || (req.OS != "linux" && req.OS != "macos" && req.OS != "windows") {
		writeError(w, http.StatusBadRequest, errors.New(`send {"os": "linux"}, "macos" or "windows"`))
		return
	}
	out, errOut, err := runLmice(r.Context(), []string{"fleet", "code", "--os", req.OS, "-y", "-o", "json"}, nil, true, time.Minute)
	var answer struct {
		Code    string            `json:"code"`
		Expires string            `json:"expires"`
		Minutes int               `json:"minutes"`
		Lines   map[string]string `json:"lines"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &answer) != nil || !joinCodeFormat.MatchString(answer.Code) || answer.Lines[req.OS] == "" {
		writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"os": req.OS, "line": answer.Lines[req.OS], "expires": answer.Expires, "minutes": answer.Minutes})
}

// identityEmailPattern is an email address as lmice identity accepts it.
var identityEmailPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,253}$`)

// identityUsernamePattern is a username, what people sign in with.
var identityUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// identityPasswordMax is the longest password the sign-in service takes, in bytes;
// identityPasswordMin its shortest.
const (
	identityPasswordMin = 14
	identityPasswordMax = 4096
)

// identityPassword checks a new password before it goes anywhere: one line
// of 14 to 4096 bytes. The message never repeats it.
func identityPassword(password string) error {
	switch {
	case len(password) < identityPasswordMin:
		return fmt.Errorf("the password needs at least %d characters", identityPasswordMin)
	case len(password) > identityPasswordMax:
		return fmt.Errorf("the password is longer than %d bytes", identityPasswordMax)
	case strings.ContainsAny(password, "\r\n\x00"):
		return errors.New("the password is one line")
	}
	return nil
}

// signInFactor: the change sets or drops what makes a person (signin.go).
func signInFactor(action string) bool {
	switch action {
	case "password", "authenticator-on", "authenticator-confirm", "authenticator-off", "recovery-codes":
		return true
	}
	return false
}

// authenticatorOn: an account of the sign-in service here has its
// authenticator app on (lmice identity; read through the user manager like
// the Sign-in view, see handleLinuxMice).
func (s *Server) authenticatorOn(ctx context.Context) (bool, error) {
	out, errOut, err := runLmice(ctx, []string{"identity", "--format", "json"}, nil, true, time.Minute)
	var report struct {
		Users []struct {
			Authenticator string `json:"authenticator"`
		} `json:"users"`
	}
	if err != nil || json.Unmarshal(bytes.TrimSpace(out), &report) != nil {
		return false, lmiceError(errOut, err)
	}
	for _, user := range report.Users {
		if user.Authenticator == "on" {
			return true, nil
		}
	}
	return false, nil
}

// handleIdentityAction changes the sign-in service's accounts for a
// signed-in person: the password (it goes to lmice on standard input, never
// in a command line, URL, log or job), the authenticator app on (its setup
// key and QR code come back to this browser only, once), confirm, off, new
// recovery codes, and how long a sign-in is remembered. Secrets are never
// kept in a job or a log.
func (s *Server) handleIdentityAction(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !sameOriginJSON(r) {
		writeError(w, http.StatusForbidden, errors.New("sign-in changes need a same-origin JSON request"))
		return
	}
	if !s.signedIn(r) {
		writeError(w, http.StatusForbidden, errors.New("sign-in changes need a signed-in browser (a device token or a local request is not enough)"))
		return
	}
	// The password comes only from this GUI's own page in a browser: a
	// request without the page's Origin is refused.
	if action == "password" && r.Header.Get("Origin") == "" {
		writeError(w, http.StatusForbidden, errors.New("a new password is set from the lmice GUI's Sign-in page"))
		return
	}
	if !LinuxMiceActionsEnabled() {
		writeError(w, http.StatusForbidden, errors.New("changes are turned off on this node (MICEDALE_ACTIONS)"))
		return
	}
	var req struct {
		// The account: its username or email.
		Email       string `json:"email"`
		Code        string `json:"code"`
		NewEmail    string `json:"new_email"`
		NewUsername string `json:"new_username"`
		Name        string `json:"name"`
		Password    string `json:"password"`
		Hours       *int   `json:"hours"`
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10+identityPasswordMax)).Decode(&req); err != nil ||
		(action != "remember" && !(identityUsernamePattern.MatchString(req.Email) || identityEmailPattern.MatchString(req.Email))) {
		writeError(w, http.StatusBadRequest, errors.New("give the account's username"))
		return
	}
	// The password and the authenticator app make a person, who opens the
	// vault, so only a person changes them in a browser. A device session
	// (the device token, lmice signin, a 30-day device cookie) never does,
	// not even before the app is on: else whoever holds one would set both
	// and sign in as the person (ADR 0107's addendum). The first setup, and a lost phone, are a terminal
	// on this device: lmice identity password / authenticator.
	if signInFactor(action) {
		if _, person := s.person(r); !person {
			writeError(w, http.StatusForbidden, fmt.Errorf("%w: set it up in a terminal on this device: lmice identity password --user %s, then lmice identity authenticator on --user %s (a lost phone: lmice identity authenticator off --user %s)", s.notPerson("in a browser, this change"), req.Email, req.Email, req.Email))
			return
		}
	}
	var args []string
	var stdin []byte
	switch action {
	case "password":
		if err := identityPassword(req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		args = []string{"--yes", "identity", "password", "--user", req.Email}
		stdin = []byte(req.Password + "\n")
	case "remember":
		if req.Hours == nil || *req.Hours < 0 || *req.Hours > 720 {
			writeError(w, http.StatusBadRequest, errors.New("hours is 0 (the default, 8) up to 720 (30 days)"))
			return
		}
		args = []string{"--yes", "identity", "remember", "--hours", strconv.Itoa(*req.Hours)}
	case "authenticator-on":
		args = []string{"--yes", "--format", "json", "identity", "authenticator", "on", "--user", req.Email}
	case "authenticator-confirm":
		code := strings.ReplaceAll(req.Code, " ", "")
		if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			writeError(w, http.StatusBadRequest, errors.New("the code is the 6 digits your app shows now"))
			return
		}
		args = []string{"--yes", "identity", "authenticator", "confirm", "--user", req.Email, "--code", code}
	case "authenticator-off":
		args = []string{"--yes", "identity", "authenticator", "off", "--user", req.Email}
	case "recovery-codes":
		args = []string{"--yes", "--format", "json", "identity", "recovery-codes", "--user", req.Email}
	case "email":
		if !identityEmailPattern.MatchString(req.NewEmail) {
			writeError(w, http.StatusBadRequest, errors.New("give the new email address"))
			return
		}
		args = []string{"--yes", "identity", "email", "--user", req.Email, "--new-email", req.NewEmail}
		if name := strings.TrimSpace(req.Name); name != "" {
			if len(name) > 200 || strings.ContainsAny(name, "\n\r'") {
				writeError(w, http.StatusBadRequest, errors.New("a name is up to 200 characters on one line"))
				return
			}
			args = append(args, "--name", name)
		}
	case "username":
		if !identityUsernamePattern.MatchString(req.NewUsername) {
			writeError(w, http.StatusBadRequest, errors.New("a username is a-z, 0-9, '.', '_' and '-', starting with a letter or digit"))
			return
		}
		args = []string{"--yes", "identity", "username", "--user", req.Email, "--new", req.NewUsername}
	default:
		writeError(w, http.StatusNotFound, errors.New("unknown sign-in action"))
		return
	}
	out, errOut, err := runLmice(r.Context(), args, stdin, true, 60*time.Second)
	for i := range stdin {
		stdin[i] = 0
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
		return
	}
	s.linuxmice.mu.Lock()
	s.linuxmice.entries = nil
	s.linuxmice.mu.Unlock()
	if trimmed := bytes.TrimSpace(out); json.Valid(trimmed) && len(trimmed) > 0 && trimmed[0] == '{' {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(trimmed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"detail": strings.TrimSpace(string(out))})
}
