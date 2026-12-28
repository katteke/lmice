package main

// lmice ios: an iOS app built, signed and installed on an iPhone by a Mac's
// Xcode, from wherever its code is written: an agent develops
// the app on another machine, sends the code to the Mac, and the Mac builds
// it and puts it on an iPhone in developer mode.
//
// The code arrives with git over the SSH the device already lets in
// (`ios push` from a fleet device, the line `lmice guide` prints on a PC
// that reaches the fleet): only committed files, into a bare repository
// ~/Developer/lmice-ios/NAME.git on the Mac (~/Developer, because macOS
// guards ~/Documents with a consent a background job would wait on). A
// build checks it out beside it (~/Developer/lmice-ios/NAME), runs the
// project's own step before Xcode if one is given (--prepare), and runs
// xcodebuild in the Mac's signed-in session: a one-shot LaunchAgent in
// gui/UID, as tools signing's trust step does. Measured on a Mac: in an
// SSH session the login keychain is locked ("User interaction is not
// allowed", codesign errSecInternalComponent), so neither the signing key
// nor Xcode's Apple account can be used there; in the signed-in session both
// work, with no password typed or stored and nothing kept loaded. The build
// signs with the Mac's own team (Xcode's account, -allowProvisioningUpdates
// renews the profile), and an install hands the app to devicectl for the
// paired iPhone, in the same session. One job at a time (one label): a Mac
// may have little memory. Nothing here needs root, except Xcode's first-launch components
// after an Xcode update (`ios setup`, through lmice vault sudo).

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The Mac's folder for received code and its builds, as the scripts name it.
const iosRoot = `$HOME/Developer/lmice-ios`

// iosLabel is the one LaunchAgent label: one build or install at a time.
const iosLabel = "com.linuxmice.ios"

var (
	iosTeamPattern   = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	iosCommitPattern = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	// A bundle ID as Apple takes it: reverse-DNS words of letters, digits
	// and hyphens, each starting with a letter or digit, two words at least.
	iosBundlePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9][A-Za-z0-9-]*)+$`)
)

// iosMachine is the Mac -d names (a variable: tests never read the fleet).
var iosMachine = oneMachine

// iosRun runs a script on the Mac and returns its output (a variable: tests
// answer for the Mac).
var iosRun = func(m Machine, this, script string, timeout time.Duration) (string, error) {
	output, _, err := scriptOn(m, this, script, "", timeout)
	return output, err
}

// iosGit runs git here for push (a variable: tests never push).
var iosGit = func(env []string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// iosWithCommit is a commit of HEAD's files plus the folder with as it is
// now (added even when git ignores it), made with an index of its own: the
// checkout's branch, index and files stay as they are; only the push names
// the commit.
func iosWithCommit(top, with string) (string, error) {
	dir, err := os.MkdirTemp("", "lmice-ios-index-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	index := []string{"GIT_INDEX_FILE=" + filepath.Join(dir, "index")}
	if said, err := iosGit(index, "-C", top, "read-tree", "HEAD"); err != nil {
		return "", fmt.Errorf("git read-tree: %s", cmp.Or(said, err.Error()))
	}
	if said, err := iosGit(index, "-C", top, "add", "-f", "--", with); err != nil {
		return "", fmt.Errorf("git add %s: %s", with, cmp.Or(said, err.Error()))
	}
	tree, err := iosGit(index, "-C", top, "write-tree")
	if err != nil || !iosCommitPattern.MatchString(tree) {
		return "", fmt.Errorf("git write-tree: %s", cmp.Or(tree, fmt.Sprint(err)))
	}
	commit, err := iosGit(nil, "-C", top, "commit-tree", tree, "-p", "HEAD", "-m", "lmice ios: HEAD with "+with+" as built")
	if err != nil || !iosCommitPattern.MatchString(commit) {
		return "", fmt.Errorf("git commit-tree: %s", cmp.Or(commit, fmt.Sprint(err)))
	}
	return commit, nil
}

// iosAsRoot: lmice runs as root, which every verb but setup refuses (a
// variable: tests are not root).
var iosAsRoot = func() bool { return os.Geteuid() == 0 }

const iosOptions = `Options: -d/--device MAC (the Mac with Xcode; this machine when it is one), -o json, -y, -n
  push NAME: --from DIR (the checkout whose HEAD goes; this folder by default), --with PATH (a folder its build made, such as a web part, sent along even if git ignores it; the checkout itself is not changed)
  build NAME: --project PATH (the .xcworkspace or .xcodeproj, relative to the code; found when there is one), --scheme S (found when there is one), --prepare CMD (run in the code's folder before Xcode, in a login zsh: npm ci && npx cap sync ios), --team ID (the Apple team; the Mac's only one by default), --bundle-id ID (build it under this app ID, e.g. a development copy beside the store app; the project file stays as it is), --install (then install it on the iPhone), --phone ID (which iPhone; the only paired one by default)
  install NAME: --phone ID
A build waits up to 60 minutes, an install 5; a job past its time is stopped and says so.
`

// iosStatusScript reads what a build and an install need on the Mac.
const iosStatusScript = `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
root="` + iosRoot + `"
echo "macos=$(sw_vers -productVersion 2>/dev/null)"
v=$(xcodebuild -version 2>/dev/null | head -1); echo "xcode=${v#Xcode }"
xcodebuild -checkFirstLaunchStatus >/dev/null 2>&1; echo "first_launch=$?"
u=$(id -u)
launchctl print "gui/$u" >/dev/null 2>&1 && echo "session=yes" || echo "session=no"
launchctl print "gui/$u/` + iosLabel + `" >/dev/null 2>&1 && echo "busy=yes"
launchctl print "gui/$u/` + iosLinkLabel + `" 2>/dev/null | grep -q "state = running" && echo "link=$(cat "$root/.link/open" 2>/dev/null)"
echo "identities=$(security find-identity -v -p codesigning 2>/dev/null | grep -c '"Apple Development: ')"
t=$(mktemp -d "${TMPDIR:-/tmp}/lmice-ios.XXXXXX"); trap 'rm -rf "$t"' 0
security find-certificate -a -c "Apple Development" -p 2>/dev/null | awk -v d="$t" '/BEGIN CERTIFICATE/{n++} n{print > (d "/" n ".pem")}'
for f in "$t"/*.pem; do
  [ -s "$f" ] || continue
  ou=$(openssl x509 -in "$f" -noout -subject 2>/dev/null | sed -n 's/.*OU *= *\([A-Z0-9]*\).*/\1/p')
  echo "certificate=$ou|$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)"
done
echo "teams=$(defaults export com.apple.dt.Xcode - 2>/dev/null | plutil -extract IDEProvisioningTeamByIdentifier json -o - - 2>/dev/null | tr -d '\n')"
xcrun devicectl list devices --json-output "$t/d.json" >/dev/null 2>&1 </dev/null
echo "devices=$(tr -d '\n' < "$t/d.json" 2>/dev/null)"
for g in "$root"/*.git; do
  [ -d "$g" ] || continue
  n=${g##*/}; n=${n%.git}
  echo "app=$n|$(git --git-dir="$g" log -1 --format='%h|%cI' refs/heads/main 2>/dev/null)"
  [ -f "$root/$n.status" ] && sed "s/^\([a-z_]*\)=/built=$n|\1|/" "$root/$n.status"
done
exit 0
`

// iosTeam is one Apple team Xcode's account has (its name, a person's,
// is left out).
type iosTeam struct {
	ID   string `json:"id"`
	Free bool   `json:"free"`
	Type string `json:"type"`
}

// iosPhone is one paired iPhone or iPad, as devicectl lists it.
type iosPhone struct {
	Name          string `json:"name"`
	ID            string `json:"id"`
	UDID          string `json:"udid"`
	Model         string `json:"model"`
	OS            string `json:"os"`
	Paired        bool   `json:"paired"`
	Reachable     bool   `json:"reachable"`
	Transport     string `json:"transport"`
	DeveloperMode string `json:"developer_mode"`
}

// iosApp is one app received on the Mac, with its last build.
type iosApp struct {
	Name   string            `json:"name"`
	Commit string            `json:"commit"`
	Pushed string            `json:"pushed"`
	Built  map[string]string `json:"last_build,omitempty"`
}

// iosStatus is what lmice ios reads on a Mac.
type iosStatus struct {
	Device      string `json:"device"`
	MacOS       string `json:"macos"`
	Xcode       string `json:"xcode"`
	FirstLaunch bool   `json:"xcode_components_installed"`
	Session     bool   `json:"signed_in_session"`
	Busy        bool   `json:"job_running"`
	// Link is the install link open now, as NAME|UNTIL.
	Link         string     `json:"install_link_open,omitempty"`
	Identities   int        `json:"signing_identities"`
	Certificates []string   `json:"certificates"`
	Teams        []iosTeam  `json:"teams"`
	Phones       []iosPhone `json:"phones"`
	Apps         []iosApp   `json:"apps"`
	Blockers     []string   `json:"blockers"`
	notMac       bool
}

func parseIOSStatus(device, output string) iosStatus {
	s := iosStatus{Device: device, Certificates: []string{}, Teams: []iosTeam{}, Phones: []iosPhone{}, Apps: []iosApp{}, Blockers: []string{}}
	apps := map[string]*iosApp{}
	for _, kv := range probe.LinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "error":
			s.notMac = value == "notmac"
		case "macos":
			s.MacOS = value
		case "xcode":
			s.Xcode = strings.TrimSpace(value)
		case "first_launch":
			s.FirstLaunch = value == "0"
		case "session":
			s.Session = value == "yes"
		case "busy":
			s.Busy = value == "yes"
		case "link":
			s.Link = strings.TrimSpace(value)
		case "identities":
			fmt.Sscan(value, &s.Identities)
		case "certificate":
			team, until, _ := strings.Cut(value, "|")
			if t, err := time.Parse("Jan _2 15:04:05 2006 MST", strings.TrimSpace(until)); err == nil {
				until = t.Format("2006-01-02")
			}
			s.Certificates = append(s.Certificates, team+" until "+until)
		case "teams":
			s.Teams = parseIOSTeams(value)
		case "devices":
			s.Phones = parseIOSPhones(value)
		case "app":
			parts := strings.SplitN(value, "|", 3)
			a := &iosApp{Name: parts[0]}
			if len(parts) == 3 {
				a.Commit, a.Pushed = parts[1], parts[2]
			}
			apps[a.Name] = a
		case "built":
			parts := strings.SplitN(value, "|", 3)
			if a := apps[parts[0]]; a != nil && len(parts) == 3 {
				if a.Built == nil {
					a.Built = map[string]string{}
				}
				a.Built[parts[1]] = parts[2]
			}
		}
	}
	for _, a := range apps {
		s.Apps = append(s.Apps, *a)
	}
	sort.Slice(s.Apps, func(i, j int) bool { return s.Apps[i].Name < s.Apps[j].Name })
	s.Blockers = s.blockers()
	return s
}

// parseIOSTeams reads Xcode's IDEProvisioningTeamByIdentifier: per account,
// its teams.
func parseIOSTeams(raw string) []iosTeam {
	var accounts map[string][]struct {
		TeamID string `json:"teamID"`
		Free   bool   `json:"isFreeProvisioningTeam"`
		Type   string `json:"teamType"`
	}
	out := []iosTeam{}
	if json.Unmarshal([]byte(raw), &accounts) != nil {
		return out
	}
	seen := map[string]bool{}
	for _, teams := range accounts {
		for _, t := range teams {
			if iosTeamPattern.MatchString(t.TeamID) && !seen[t.TeamID] {
				seen[t.TeamID] = true
				out = append(out, iosTeam{ID: t.TeamID, Free: t.Free, Type: t.Type})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// parseIOSPhones reads devicectl's list (its older fields and the
// properties dictionary that replaces them): real iOS devices only.
func parseIOSPhones(raw string) []iosPhone {
	type props struct {
		Connection struct {
			PairingState  string `json:"pairingState"`
			State         string `json:"state"`
			TunnelState   string `json:"tunnelState"`
			TransportType string `json:"transportType"`
		} `json:"connection"`
		Hardware struct {
			Platform      string `json:"platform"`
			ProductType   string `json:"productType"`
			MarketingName string `json:"marketingName"`
			Reality       string `json:"reality"`
			UDID          string `json:"udid"`
		} `json:"hardware"`
		State struct {
			Name                string `json:"name"`
			DeveloperModeStatus string `json:"developerModeStatus"`
		} `json:"state"`
		Software struct {
			OSVersionNumber struct {
				StringValue string `json:"stringValue"`
			} `json:"osVersionNumber"`
		} `json:"software"`
		Device struct {
			Name                string `json:"name"`
			OSVersionNumber     string `json:"osVersionNumber"`
			DeveloperModeStatus string `json:"developerModeStatus"`
		}
	}
	var list struct {
		Result struct {
			Devices []struct {
				Identifier string          `json:"identifier"`
				Properties props           `json:"properties"`
				Hardware   json.RawMessage `json:"hardwareProperties"`
				Device     json.RawMessage `json:"deviceProperties"`
				Connection json.RawMessage `json:"connectionProperties"`
			} `json:"devices"`
		} `json:"result"`
	}
	out := []iosPhone{}
	if json.Unmarshal([]byte(raw), &list) != nil {
		return out
	}
	for _, d := range list.Result.Devices {
		p := d.Properties
		// The older fields carry the same names one level up.
		json.Unmarshal(d.Hardware, &p.Hardware)
		json.Unmarshal(d.Connection, &p.Connection)
		json.Unmarshal(d.Device, &p.Device)
		if p.Hardware.Reality != "physical" || p.Hardware.Platform != "iOS" {
			continue
		}
		state := cmp.Or(p.Connection.TunnelState, p.Connection.State)
		phone := iosPhone{
			Name:          cmp.Or(p.Device.Name, p.State.Name),
			ID:            d.Identifier,
			UDID:          p.Hardware.UDID,
			Model:         cmp.Or(p.Hardware.MarketingName, p.Hardware.ProductType),
			OS:            cmp.Or(p.Device.OSVersionNumber, p.Software.OSVersionNumber.StringValue),
			Paired:        p.Connection.PairingState == "paired",
			Transport:     p.Connection.TransportType,
			DeveloperMode: cmp.Or(p.Device.DeveloperModeStatus, p.State.DeveloperModeStatus),
		}
		// devicectl names a transport only for a device it can reach now
		// (the cable or the Mac's own network).
		phone.Reachable = phone.Transport == "wired" || phone.Transport == "localNetwork" || state == "connected"
		out = append(out, phone)
	}
	return out
}

// iosFirstLaunchFix: after an Xcode update its components (CoreDevice,
// MobileDevice) wait for an administrator; devicectl needs them.
func iosFirstLaunchFix(device string) string {
	return "Xcode's components for this version are not installed (xcodebuild -checkFirstLaunchStatus), which an install on the iPhone needs: on the Mac, in Terminal, sudo xcodebuild -runFirstLaunch; or, with the Mac's password in the vault, lmice vault sudo VAULT/NAME -d " + device + " -y -- lmice ios setup -y"
}

// blockers are what stops a build or an install now, each with its fix.
func (s iosStatus) blockers() []string {
	var out []string
	if s.Xcode == "" {
		out = append(out, "Xcode is not installed or not selected (xcode-select -p): install Xcode from the App Store, open it once")
		return out
	}
	if !s.Session {
		out = append(out, "nobody is signed in on the Mac's screen, so its keychain and Xcode's account are closed: sign in there once after a restart (builds run in that session)")
	}
	if s.Identities == 0 || len(s.Teams) == 0 {
		out = append(out, "Xcode has no Apple account or signing identity: in Xcode on the Mac, Settings, Accounts, + Apple ID, then Manage Certificates, + Apple Development")
	}
	if !s.FirstLaunch {
		out = append(out, iosFirstLaunchFix(s.Device))
	}
	paired := 0
	for _, p := range s.Phones {
		if p.Paired {
			paired++
		}
	}
	if paired == 0 {
		out = append(out, "no iPhone is paired with the Mac: once, the iPhone on the Mac's cable, unlocked, Trust This Computer, its passcode (Developer Mode on: Settings, Privacy & Security, Developer Mode)")
	}
	return out
}

// cmdIos is `lmice ios` in the command table (main.go): its help and how it runs.
var cmdIos = Command{
	Name:    "ios",
	About:   "An iOS app built, signed and installed on an iPhone by a Mac's Xcode, from wherever its code is written: `push` sends a checkout's committed HEAD to the Mac over SSH (git, into ~/Developer/lmice-ios/NAME.git there; a PC that reaches the fleet pushes with the git line its lmice guide prints), `build` checks it out there, runs the project's own step first if given (--prepare), and builds and signs it with Xcode in the Mac's signed-in session (its keychain and Apple account, which an SSH session cannot open; no password typed or stored) for the Mac's team, `install` puts the last good build on the paired iPhone (devicectl, on the cable or the Mac's network; --install does it after a build); without a verb it reads what is ready: Xcode and its components, the session, the signing identities, the team (free: a build lasts 7 days on the iPhone, no TestFlight), the iPhones and whether each is reachable now, the apps and their last build, and what blocks (exit 4); `setup` installs Xcode's first-launch components after an Xcode update (root: through lmice vault sudo); one job at a time",
	Example: "lmice ios -d mac; lmice ios push myapp --from ~/code/myapp -d mac -y; lmice ios build myapp -d mac -y; lmice ios build myapp -d mac --install -y; lmice ios build myapp -d mac --prepare 'npm ci && npm run build && npx cap sync ios' --install -y; lmice ios install myapp -d mac -y",
	Changes: true,
	// It copies code to the Mac and an app onto the iPhone.
	Data:    dataMoves,
	words:   true,
	options: iosOptions,
	run:     runIOS,
	Systems: []string{"mac"},
}

func runIOS(opts cli.Options, out io.Writer) error {
	verb, rest := "", opts.Rest
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		verb, rest = rest[0], rest[1:]
	}
	if verb != "" && verb != "setup" && iosAsRoot() {
		return cli.UsageError("lmice ios " + verb + " runs as the Mac's own account (its keychain and Xcode's account are that account's), never as root; only lmice ios setup does")
	}
	switch verb {
	case "":
		if len(rest) > 0 {
			return cli.UsageError(fmt.Sprintf("lmice ios: unexpected %q (lmice ios [push|build|install|setup] ...)", rest[0]))
		}
		return iosShow(opts, out)
	case "push":
		return iosPush(opts, rest, out)
	case "build":
		return iosBuild(opts, rest, out)
	case "install":
		return iosInstallVerb(opts, rest, out)
	case "setup":
		return iosSetup(opts, rest, out)
	case "serve-link":
		// The link server, which build --link starts on the Mac (ioslink.go).
		return iosServeLink(rest, out)
	}
	return cli.UsageError(fmt.Sprintf("lmice ios %s: no such verb (push, build, install, setup)", verb))
}

// iosFlags reads a verb's NAME and its --options; known says which take a
// value (false: a switch such as --install).
func iosFlags(verb string, rest []string, known map[string]bool) (string, map[string]string, error) {
	name := ""
	got := map[string]string{}
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if !strings.HasPrefix(arg, "--") {
			if name != "" {
				return "", nil, cli.UsageError(fmt.Sprintf("lmice ios %s: unexpected %q", verb, arg))
			}
			name = arg
			continue
		}
		key := strings.TrimPrefix(arg, "--")
		takes, ok := known[key]
		if !ok {
			return "", nil, cli.UsageError(fmt.Sprintf("lmice ios %s: unknown option %s (lmice ios --help)", verb, arg))
		}
		if !takes {
			got[key] = "yes"
			continue
		}
		if i+1 >= len(rest) {
			return "", nil, cli.UsageError(arg + " needs a value")
		}
		i++
		got[key] = rest[i]
	}
	if name == "" {
		return "", nil, cli.UsageError(fmt.Sprintf("lmice ios %s NAME: which app? (a plain name: letters, digits, - . _)", verb))
	}
	if !cli.PlainName(name) || strings.HasPrefix(name, ".") {
		return "", nil, cli.UsageError(fmt.Sprintf("%q is not a plain app name (letters, digits, - . _)", name))
	}
	return name, got, nil
}

// iosMac is the Mac named, read: its status, or why it is no Mac.
func iosMac(opts cli.Options) (string, Machine, iosStatus, error) {
	this, m, err := iosMachine(opts)
	if err != nil {
		return "", Machine{}, iosStatus{}, err
	}
	output, err := iosRun(m, this, iosStatusScript, 60*time.Second)
	if err != nil {
		return "", Machine{}, iosStatus{}, err
	}
	s := parseIOSStatus(m.ID, output)
	if s.notMac {
		return "", Machine{}, iosStatus{}, cli.UsageError(fmt.Sprintf("lmice ios needs a Mac with Xcode, and %s is not a Mac: -d names one (lmice guide --fleet lists the devices)", m.ID))
	}
	return this, m, s, nil
}

func iosShow(opts cli.Options, out io.Writer) error {
	_, _, s, err := iosMac(opts)
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, s); err != nil {
			return err
		}
	} else {
		fmt.Fprint(out, iosText(s))
	}
	if len(s.Blockers) > 0 {
		return cli.ErrFound
	}
	return nil
}

func iosText(s iosStatus) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: macOS %s, Xcode %s", s.Device, s.MacOS, cmp.Or(s.Xcode, "none"))
	if !s.FirstLaunch {
		b.WriteString(" (its components for this version not installed)")
	}
	fmt.Fprintf(&b, "\n  signed-in session: %s", map[bool]string{true: "yes (builds sign there)", false: "no"}[s.Session])
	if s.Busy {
		b.WriteString("; a build or install is running now")
	}
	if s.Link != "" {
		app, until, _ := strings.Cut(s.Link, "|")
		if t, err := time.Parse(time.RFC3339, until); err == nil {
			until = t.Local().Format("15:04")
		}
		fmt.Fprintf(&b, "\n  install link open: %s, tailnet only, until %s (or a minute after it is downloaded)", cmp.Or(app, "?"), cmp.Or(until, "?"))
	}
	fmt.Fprintf(&b, "\n  signing: %d Apple Development identit%s", s.Identities, map[bool]string{true: "y", false: "ies"}[s.Identities == 1])
	if len(s.Certificates) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(s.Certificates, ", "))
	}
	for _, t := range s.Teams {
		kind := "an Apple Developer Program team (App Store Connect and TestFlight)"
		if t.Free {
			kind = "a free personal team: a build's profile lasts 7 days (then build and install again), 3 apps on a device, 10 app IDs a week, no TestFlight"
		}
		fmt.Fprintf(&b, "\n  team %s: %s", t.ID, kind)
	}
	if len(s.Phones) == 0 {
		b.WriteString("\n  iPhones: none paired")
	}
	for _, p := range s.Phones {
		reach := "not reachable now (away from the Mac's cable and network)"
		if p.Reachable {
			reach = "reachable (" + p.Transport + ")"
		}
		fmt.Fprintf(&b, "\n  iPhone %s (%s, iOS %s, id %s): %s, Developer Mode %s", p.Name, p.Model, cmp.Or(p.OS, "?"), p.ID, reach, cmp.Or(p.DeveloperMode, "unknown"))
		if !p.Paired {
			b.WriteString(", not paired")
		}
	}
	for _, a := range s.Apps {
		fmt.Fprintf(&b, "\n  app %s: pushed %s (%s)", a.Name, cmp.Or(a.Commit, "nothing yet"), a.Pushed)
		if a.Built != nil {
			fmt.Fprintf(&b, ", last build %s at %s", a.Built["result"], a.Built["built"])
			if e := a.Built["expires"]; e != "" && a.Built["result"] == "ok" {
				fmt.Fprintf(&b, ", runs until %s", e)
			}
		}
	}
	if len(s.Blockers) > 0 {
		b.WriteString("\n\nWhat stops it now:")
		for _, x := range s.Blockers {
			fmt.Fprintf(&b, "\n  - %s", x)
		}
	}
	b.WriteString("\n")
	return b.String()
}

// iosPush sends the committed HEAD of a checkout here to the Mac's
// NAME.git, made when missing; the Mac's copy follows what is pushed.
func iosPush(opts cli.Options, rest []string, out io.Writer) (err error) {
	name, flags, err := iosFlags("push", rest, map[string]bool{"from": true, "with": true})
	if err != nil {
		return err
	}
	with := flags["with"]
	if with != "" && (filepath.IsAbs(with) || strings.HasPrefix(with, "-") || strings.Contains("/"+filepath.ToSlash(with)+"/", "/../")) {
		return cli.UsageError(fmt.Sprintf("--with %q: a folder inside the checkout, as a relative path", with))
	}
	if os.Getenv(reachedVar) != "" {
		return cli.UsageError("lmice ios push runs where the code is, and this one was passed on from another machine: on a PC that reaches the fleet, push with the git line its lmice guide prints for the Mac (Code to MAC for lmice ios)")
	}
	from := cmp.Or(flags["from"], ".")
	top, err := iosGit(nil, "-C", from, "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("%s is not a git checkout (%s): ios push sends a checkout's committed HEAD", from, top)
	}
	head, err := iosGit(nil, "-C", top, "rev-parse", "--short", "HEAD")
	if err != nil {
		return fmt.Errorf("%s has no commit yet: commit first, ios push sends committed files only", top)
	}
	if with != "" {
		if st, err := os.Stat(filepath.Join(top, with)); err != nil || !st.IsDir() {
			return cli.UsageError(fmt.Sprintf("--with %s: no such folder in %s (build it first)", with, top))
		}
	}
	this, m, err := iosMachine(opts)
	if err != nil {
		return err
	}
	// Read first (a Mac, and whether its copy exists); made after the yes.
	ready, err := iosRun(m, this, `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
[ -d "`+iosRoot+`/`+name+`.git" ] && echo "exists=yes"
exit 0
`, 30*time.Second)
	if err != nil {
		return err
	}
	if lineValues(ready)["error"] == "notmac" {
		return cli.UsageError(fmt.Sprintf("lmice ios needs a Mac with Xcode, and %s is not a Mac: -d names one", m.ID))
	}
	dest, env, err := iosPushDestination(m, this, name)
	if err != nil {
		return err
	}
	dirty, _ := iosGit(nil, "-C", top, "status", "--porcelain", "--untracked-files=no")
	what := "committed HEAD (" + head + ")"
	if with != "" {
		what += " and the folder " + with + " as it is now"
	}
	question := fmt.Sprintf("Push %s's %s to %s as the app %s (its copy there follows what you push)?", top, what, m.ID, name)
	if lineValues(ready)["exists"] != "yes" {
		question = fmt.Sprintf("Push %s's %s to %s as the new app %s (a git repository ~/Developer/lmice-ios/%s.git there)?", top, what, m.ID, name, name)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ios.push", question, err) }()
	made, err := iosRun(m, this, "git init -q --bare \""+iosRoot+"/"+name+".git\" && echo ready=yes\n", 30*time.Second)
	if err != nil {
		return err
	}
	if lineValues(made)["ready"] != "yes" {
		return fmt.Errorf("%s: could not make ~/Developer/lmice-ios/%s.git there: %s", m.ID, name, strings.TrimSpace(made))
	}
	ref := "HEAD"
	if with != "" {
		if ref, err = iosWithCommit(top, with); err != nil {
			return err
		}
	}
	said, err := iosGit(env, "-C", top, "push", "--force", "--quiet", dest, ref+":refs/heads/main")
	if err != nil {
		return fmt.Errorf("git push to %s: %s", m.ID, cmp.Or(said, err.Error()))
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": m.ID, "app": name, "commit": head, "uncommitted_left_here": dirty != "", "changed": true})
	}
	if with != "" {
		fmt.Fprintf(out, "%s: %s has %s with %s as built\n", m.ID, name, head, with)
	} else {
		fmt.Fprintf(out, "%s: %s has %s (committed files only)\n", m.ID, name, head)
	}
	if dirty != "" {
		fmt.Fprintln(out, "  uncommitted changes stay here: commit them and push again to build them")
	}
	fmt.Fprintf(out, "next: lmice ios build %s -d %s -y\n", name, m.ID)
	return nil
}

// iosPushDestination is git's address for the Mac's NAME.git and the
// environment that reaches it with this machine's SSH for the device.
func iosPushDestination(m Machine, this, name string) (string, []string, error) {
	if m.ID == this {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", nil, err
		}
		return home + "/Developer/lmice-ios/" + name + ".git", nil, nil
	}
	cut := -1
	for i, word := range m.SSH {
		if word == "--" {
			cut = i
		}
	}
	if cut < 1 || cut+1 >= len(m.SSH) {
		return "", nil, fmt.Errorf("%s: lmice has no SSH line for it to push with", m.ID)
	}
	words := make([]string, cut)
	for i, word := range m.SSH[:cut] {
		words[i] = shellQuote(word)
	}
	return m.SSH[cut+1] + ":Developer/lmice-ios/" + name + ".git", []string{"GIT_SSH_COMMAND=" + strings.Join(words, " ")}, nil
}

// iosPick chooses one of the found: the one asked for, else the only one,
// else none (with the list for the message).
func iosPick(want string, found []string) (string, bool) {
	if want != "" {
		return want, true
	}
	if len(found) == 1 {
		return found[0], true
	}
	return "", false
}

// iosProject picks the Xcode project from what the checkout holds: the only
// workspace, else the only project.
func iosProject(candidates []string) (string, bool) {
	var workspaces, projects []string
	for _, c := range candidates {
		if strings.HasSuffix(c, ".xcworkspace") {
			workspaces = append(workspaces, c)
		} else {
			projects = append(projects, c)
		}
	}
	if p, ok := iosPick("", workspaces); ok {
		return p, true
	}
	if len(workspaces) == 0 {
		return iosPick("", projects)
	}
	return "", false
}

// iosSchemes reads xcodebuild -list -json's schemes.
func iosSchemes(raw string) []string {
	var list struct {
		Project   struct{ Schemes []string } `json:"project"`
		Workspace struct{ Schemes []string } `json:"workspace"`
	}
	json.Unmarshal([]byte(raw), &list)
	return append(list.Project.Schemes, list.Workspace.Schemes...)
}

// iosPhoneFor picks the iPhone: the one --phone names (id, UDID or name),
// else the only paired one.
func iosPhoneFor(s iosStatus, want string) (iosPhone, error) {
	var paired []iosPhone
	for _, p := range s.Phones {
		if want != "" && (strings.EqualFold(p.ID, want) || strings.EqualFold(p.UDID, want) || strings.EqualFold(p.Name, want)) {
			return p, nil
		}
		if p.Paired {
			paired = append(paired, p)
		}
	}
	switch {
	case want != "":
		return iosPhone{}, fmt.Errorf("%s has no paired iPhone %q (lmice ios -d %s lists them)", s.Device, want, s.Device)
	case len(paired) == 1:
		return paired[0], nil
	case len(paired) == 0:
		return iosPhone{}, errors.New(s.Device + ": no iPhone is paired with the Mac yet: once, the iPhone on the Mac's cable, unlocked, Trust This Computer and its passcode; then lmice ios install again")
	}
	names := make([]string, len(paired))
	for i, p := range paired {
		names[i] = p.Name + " (" + p.ID + ")"
	}
	return iosPhone{}, cli.UsageError("which iPhone? --phone ID, one of: " + strings.Join(names, ", "))
}

// iosTeamFor picks the Apple team: --team, else the Mac's only one.
func iosTeamFor(s iosStatus, want string) (iosTeam, error) {
	for _, t := range s.Teams {
		if want == "" && len(s.Teams) == 1 || t.ID == want {
			return t, nil
		}
	}
	if want != "" {
		return iosTeam{}, cli.UsageError(fmt.Sprintf("%s's Xcode has no team %s", s.Device, want))
	}
	if len(s.Teams) == 0 {
		return iosTeam{}, errors.New(s.Device + ": Xcode has no Apple account, so nothing can be signed: in Xcode on the Mac, Settings, Accounts, + Apple ID")
	}
	ids := make([]string, len(s.Teams))
	for i, t := range s.Teams {
		ids[i] = t.ID
	}
	return iosTeam{}, cli.UsageError("which Apple team? --team ID, one of: " + strings.Join(ids, ", "))
}

// iosCheckoutScript checks the pushed code out, runs the project's own step
// before Xcode, and lists the Xcode projects and (with schemes) the schemes
// of the first few, over SSH (no keychain needed).
func iosCheckoutScript(name, prepare, project string, schemes bool) string {
	list := ""
	if schemes {
		list = `head -4 "$root/$n.candidates" | while IFS= read -r c; do
  case "$c" in *.xcworkspace) k=-workspace ;; *) k=-project ;; esac
  echo "schemes=$c|$(xcodebuild -list -json $k "$c" 2>/dev/null </dev/null | tr -d '\n')"
done
`
	}
	return `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
root="` + iosRoot + `"; n=` + shellQuote(name) + `; src="$root/$n"; g="$root/$n.git"
c=$(git --git-dir="$g" rev-parse -q --verify refs/heads/main 2>/dev/null) || { echo "error=nocode"; exit 0; }
echo "commit=$c"
mkdir -p "$src" && git --git-dir="$g" --work-tree="$src" checkout -q -f main 2>"$root/$n.checkout.err" || { echo "error=checkout: $(head -1 "$root/$n.checkout.err")"; exit 0; }
cd "$src" || exit 0
prep=` + shellQuote(prepare) + `
if [ -n "$prep" ]; then
  ` + iosMemWatch + `
  memwatch "$root/$n.prepare.mem" & w=$!
  /bin/zsh -lc "$prep" > "$root/$n.prepare.log" 2>&1 </dev/null; r=$?
  kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
  lo=; sw=; read -r lo sw < "$root/$n.prepare.mem" 2>/dev/null || true
  echo "prepare_free_low=$lo%"; echo "prepare_swap_mb=$sw"
  echo "prepare=$r"
  [ "$r" = 0 ] || { tail -n 30 "$root/$n.prepare.log" | sed 's/^/log=/'; exit 0; }
fi
want=` + shellQuote(project) + `
if [ -n "$want" ]; then
  [ -e "$want" ] || { echo "error=no $want in the code"; exit 0; }
  echo "$want" > "$root/$n.candidates"
else
  find . -maxdepth 6 \( -name node_modules -o -name Pods -o -name .git -o -name build -o -name DerivedData \) -prune -o \( -name '*.xcworkspace' -o -name '*.xcodeproj' \) -print -prune 2>/dev/null | sed 's|^\./||' | sort | head -20 > "$root/$n.candidates"
fi
sed 's/^/candidate=/' "$root/$n.candidates"
` + list + `exit 0
`
}

// iosJobScript runs body as a one-shot LaunchAgent in the signed-in session
// and waits for it: its result lines, then the log's last lines on failure.
func iosJobScript(body string, limit time.Duration) string {
	return `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
u=$(id -u); root="` + iosRoot + `"; j="$root/.job"; label=` + iosLabel + `
launchctl print "gui/$u" >/dev/null 2>&1 || { echo "error=nobody"; exit 0; }
launchctl print "gui/$u/$label" >/dev/null 2>&1 && { echo "error=busy"; exit 0; }
mkdir -p "$j" && rm -f "$j/done" "$j/result" && : > "$j/log" || { echo "error=cannot write $j"; exit 0; }
cat > "$j/job.sh" <<'LMICE_JOB'
` + body + `LMICE_JOB
cat > "$j/job.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>/bin/zsh</string><string>-lc</string><string>/bin/sh "\$0" > "\$1" 2>&amp;1; echo \$? > "\$2"</string><string>$j/job.sh</string><string>$j/log</string><string>$j/done</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
PLIST
launchctl bootstrap "gui/$u" "$j/job.plist" 2>/dev/null || { echo "error=launchctl bootstrap failed"; exit 0; }
i=0
while [ ! -s "$j/done" ] && [ $i -lt ` + fmt.Sprint(int(limit.Seconds())) + ` ]; do sleep 2; i=$((i+2)); done
launchctl bootout "gui/$u/$label" 2>/dev/null
[ -s "$j/done" ] || echo "error=timeout"
[ -f "$j/result" ] && cat "$j/result"
echo "log=$j/log"
if ! grep -q '^result=ok' "$j/result" 2>/dev/null; then
  grep -E 'error:|BUILD FAILED|No Account|requires a development team|session has expired|ERROR:|Error:' "$j/log" 2>/dev/null | grep -v 'SimServiceContext' | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/[e-mail]/g' | tail -n 20 | sed 's/^/says=/'
  tail -n 5 "$j/log" | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/[e-mail]/g' | sed 's/^/says=/'
fi
exit 0
`
}

// iosMemWatch defines memwatch FILE: every 2 s until it is killed, the Mac's
// free memory (memory_pressure's percentage) and its swap in use, keeping the
// lowest free and the most swap in FILE as "LOW SWAP_MB". A step's low point
// is measured, not only before and after, as a Mac may have little memory
// (a build must not reach its RAM limit).
const iosMemWatch = `memwatch() {
  lo=100; sw=0
  while :; do
    f=$(memory_pressure -Q 2>/dev/null | awk '/percentage/{print $NF+0}')
    u=$(sysctl -n vm.swapusage 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="used"){v=$(i+2); sub(/M$/,"",v); print int(v)}}')
    [ -n "$f" ] && [ "$f" -lt "$lo" ] && lo=$f
    [ -n "$u" ] && [ "$u" -gt "$sw" ] && sw=$u
    echo "$lo $sw" > "$1.t" && mv -f "$1.t" "$1"
    sleep 2
  done
}`

// iosMemory says a build's low point in memory: the lowest free share and
// the most swap, for --prepare and for Xcode, with a warning once it swapped.
func iosMemory(prep, build map[string]string) string {
	part := func(v map[string]string, free, swap string) string {
		if v[free] == "" || v[free] == "%" {
			return ""
		}
		s := "lowest free " + v[free]
		if n := v[swap]; n != "" && n != "0" {
			s += ", " + n + " MB swapped"
		}
		return s
	}
	said := []string{}
	if p := part(prep, "prepare_free_low", "prepare_swap_mb"); p != "" {
		said = append(said, "--prepare "+p)
	}
	if b := part(build, "free_low", "swap_mb"); b != "" {
		said = append(said, "Xcode "+b)
	}
	if len(said) == 0 {
		return ""
	}
	text := "memory: " + strings.Join(said, "; ")
	if (prep["prepare_swap_mb"] != "" && prep["prepare_swap_mb"] != "0") || (build["swap_mb"] != "" && build["swap_mb"] != "0") {
		text += " (the Mac ran short: quit other apps there before the next build)"
	}
	return text
}

// iosBuildBody is the job: xcodebuild for the device, signed with the team,
// and the build's record in NAME.status.
func iosBuildBody(name, project, scheme, team, destination, commit, bundleID string) string {
	kind := "-project"
	bundle := ""
	if bundleID != "" {
		// Its own ID for this build only (a development copy beside the
		// store app); the project file is not changed.
		bundle = " PRODUCT_BUNDLE_IDENTIFIER=" + shellQuote(bundleID)
	}
	if strings.HasSuffix(project, ".xcworkspace") {
		kind = "-workspace"
	}
	return `set -u
root="` + iosRoot + `"; n=` + shellQuote(name) + `; src="$root/$n"; dd="$root/$n.derived"; r="$root/.job/result"
cd "$src" || { echo "result=failed" > "$r"; exit 1; }
s=$(date +%s); free0=$(memory_pressure -Q 2>/dev/null | awk '/percentage/{print $NF}')
` + iosMemWatch + `
memwatch "$root/.job/mem" & w=$!
xcodebuild ` + kind + ` ` + shellQuote(project) + ` -scheme ` + shellQuote(scheme) + ` -configuration Debug -destination ` + shellQuote(destination) + ` -derivedDataPath "$dd" -allowProvisioningUpdates -allowProvisioningDeviceRegistration DEVELOPMENT_TEAM=` + team + ` CODE_SIGN_STYLE=Automatic` + bundle + ` build </dev/null
x=$?
kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
lo=; sw=; read -r lo sw < "$root/.job/mem" 2>/dev/null || true
a="$dd/Build/Products/Debug-iphoneos/"` + shellQuote(scheme) + `.app
[ -d "$a" ] || a=$(ls -d "$dd"/Build/Products/Debug-iphoneos/*.app 2>/dev/null | head -1)
res=failed; [ "$x" = 0 ] && [ -n "$a" ] && [ -d "$a" ] && res=ok
{
  echo "result=$res"; echo "exit=$x"; echo "commit=` + commit + `"; echo "built=$(date +%Y-%m-%dT%H:%M:%S%z)"; echo "team=` + team + `"
  echo "seconds=$(( $(date +%s) - s ))"; echo "free_before=$free0"; echo "free_after=$(memory_pressure -Q 2>/dev/null | awk '/percentage/{print $NF}')"
  echo "free_low=$lo%"; echo "swap_mb=$sw"
  if [ "$res" = ok ]; then
    echo "app=$a"
    echo "bundle_id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$a/Info.plist" 2>/dev/null)"
    echo "expires=$(security cms -D -i "$a/embedded.mobileprovision" 2>/dev/null | plutil -extract ExpirationDate raw -o - - 2>/dev/null)"
  fi
} > "$r"
cp "$r" "$root/$n.status"
exit 0
`
}

// iosInstallBody is the job: devicectl installs the last good build.
func iosInstallBody(name, phone string) string {
	return `set -u
root="` + iosRoot + `"; n=` + shellQuote(name) + `; r="$root/.job/result"
grep -q '^result=ok' "$root/$n.status" 2>/dev/null || { echo "result=nobuild" > "$r"; exit 0; }
a=$(sed -n 's/^app=//p' "$root/$n.status")
[ -n "$a" ] && [ -d "$a" ] || { echo "result=nobuild" > "$r"; exit 0; }
xcrun devicectl --timeout 180 device install app --device ` + shellQuote(phone) + ` "$a" </dev/null
x=$?
{ [ "$x" = 0 ] && echo "result=ok" || echo "result=failed"; echo "app=$a"; echo "installed=$(date +%Y-%m-%dT%H:%M:%S%z)"; } > "$r"
exit 0
`
}

func iosBuild(opts cli.Options, rest []string, out io.Writer) (err error) {
	name, flags, err := iosFlags("build", rest, map[string]bool{"project": true, "scheme": true, "prepare": true, "team": true, "bundle-id": true, "install": false, "phone": true, "link": false, "minutes": true})
	if err != nil {
		return err
	}
	link, minutes := flags["link"] != "", iosLinkMinutes
	switch {
	case link && flags["install"] != "":
		return cli.UsageError("--link or --install: an install link is for an iPhone away from the Mac's cable and network, --install for one on them")
	case !link && flags["minutes"] != "":
		return cli.UsageError("--minutes goes with --link")
	case flags["minutes"] != "":
		n, err := strconv.Atoi(flags["minutes"])
		if err != nil || n < 1 || n > iosLinkMaxMinutes {
			return cli.UsageError(fmt.Sprintf("--minutes %q: 1 to %d", flags["minutes"], iosLinkMaxMinutes))
		}
		minutes = n
	}
	if b := flags["bundle-id"]; b != "" && (len(b) > 155 || !iosBundlePattern.MatchString(b)) {
		return cli.UsageError(fmt.Sprintf("--bundle-id %q: reverse-DNS words of letters, digits and hyphens (com.example.app.dev)", b))
	}
	if p := flags["project"]; p != "" && (strings.HasPrefix(p, "/") || strings.Contains("/"+p+"/", "/../") || !(strings.HasSuffix(p, ".xcodeproj") || strings.HasSuffix(p, ".xcworkspace"))) {
		return cli.UsageError(fmt.Sprintf("--project %q: a .xcworkspace or .xcodeproj inside the code, as a relative path", p))
	}
	this, m, s, err := iosMac(opts)
	if err != nil {
		return err
	}
	if !s.Session {
		return errors.New(s.Device + ": nobody is signed in on the Mac's screen, so its keychain and Xcode's account are closed to a build: sign in there (once after a restart), then build again")
	}
	if s.Busy {
		return errors.New(s.Device + ": a build or install is running there now (one at a time: lmice ios -d " + s.Device + ")")
	}
	team, err := iosTeamFor(s, flags["team"])
	if err != nil {
		return err
	}
	found := false
	for _, a := range s.Apps {
		found = found || a.Name == name
	}
	if !found {
		return fmt.Errorf("%s has no code for %s yet: push it first (lmice ios push %s -d %s -y from a fleet device; on a PC, the git line lmice guide prints)", s.Device, name, name, s.Device)
	}
	destination, phone := "generic/platform=iOS", iosPhone{}
	if flags["install"] != "" {
		if phone, err = iosPhoneFor(s, flags["phone"]); err != nil {
			return err
		}
		if !s.FirstLaunch {
			return errors.New(s.Device + ": " + iosFirstLaunchFix(s.Device))
		}
		if phone.Reachable && phone.UDID != "" {
			// Built for that iPhone, so Xcode registers it with the team
			// when it is new there.
			destination = "id=" + phone.UDID
		}
	}
	steps := []string{"check out the code pushed as " + name}
	if flags["prepare"] != "" {
		steps = append(steps, "run "+flags["prepare"]+" in it")
	}
	as := ""
	if flags["bundle-id"] != "" {
		as = " as " + flags["bundle-id"] + " (instead of the project's own ID, which stays as it is)"
	}
	host, token := "", ""
	if link {
		said, err := iosRun(m, this, iosTailnetScript, 30*time.Second)
		if err != nil {
			return err
		}
		if host, err = iosTailnetName(s.Device, said); err != nil {
			return err
		}
		token = iosLinkToken()
		steps = append(steps, fmt.Sprintf("archive it with Xcode in the signed-in session%s, signed with team %s, and export it as a development build with an install manifest (for the iPhones registered with the team)", as, team.ID),
			fmt.Sprintf("serve it from %s's loopback through Tailscale's HTTPS, tailnet only, at https://%s/lmice-ios/ plus a random part, for %d minutes or until it was downloaded once; then that address closes and the exported copy is removed", s.Device, host, minutes))
	} else {
		steps = append(steps, fmt.Sprintf("build it with Xcode in the signed-in session%s, signed with team %s (Apple may make or renew its development profile)", as, team.ID))
	}
	if flags["install"] != "" {
		steps = append(steps, "install it on "+phone.Name)
	}
	question := fmt.Sprintf("On %s: %s?", s.Device, strings.Join(steps, "; "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ios.build", question, err) }()
	checkout, err := iosRun(m, this, iosCheckoutScript(name, flags["prepare"], flags["project"], flags["scheme"] == ""), 60*time.Minute)
	if err != nil {
		return err
	}
	v := lineValues(checkout)
	switch e := v["error"]; {
	case e == "nocode":
		return fmt.Errorf("%s has no code for %s yet: push it first", s.Device, name)
	case e != "":
		return fmt.Errorf("%s: %s", s.Device, e)
	case v["prepare"] != "" && v["prepare"] != "0":
		return fmt.Errorf("%s: --prepare ended with exit %s; nothing was built. Its last lines:\n%s", s.Device, v["prepare"], iosLines(checkout, "log="))
	}
	candidates := iosValues(checkout, "candidate=")
	project, ok := iosProject(candidates)
	if !ok {
		return cli.UsageError(fmt.Sprintf("which Xcode project? --project PATH, one of: %s", cmp.Or(strings.Join(candidates, ", "), "none found in the code")))
	}
	scheme := flags["scheme"]
	if scheme == "" {
		for _, line := range iosValues(checkout, "schemes=") {
			if p, list, _ := strings.Cut(line, "|"); p == project {
				var ok bool
				if scheme, ok = iosPick("", iosSchemes(list)); !ok {
					return cli.UsageError(fmt.Sprintf("which scheme of %s? --scheme S, one of: %s", project, cmp.Or(strings.Join(iosSchemes(list), ", "), "none listed")))
				}
			}
		}
	}
	if scheme == "" {
		return cli.UsageError("which scheme? --scheme S (xcodebuild listed none for " + project + ")")
	}
	commit := v["commit"]
	if !iosCommitPattern.MatchString(commit) {
		return fmt.Errorf("%s: git named no commit for %s (%q)", s.Device, name, commit)
	}
	if link {
		return iosLinkBuild(opts, out, m, this, s, name, project, scheme, team, commit, flags, host, token, minutes, v)
	}
	built, err := iosRun(m, this, iosJobScript(iosBuildBody(name, project, scheme, team.ID, destination, commit, flags["bundle-id"]), 60*time.Minute), 62*time.Minute)
	if err != nil {
		return err
	}
	b := lineValues(built)
	if e := iosJobError(s.Device, b["error"]); e != nil {
		return e
	}
	if b["result"] != "ok" {
		return fmt.Errorf("%s: the build failed (xcodebuild exit %s; the whole log: %s there). It says:\n%s", s.Device, cmp.Or(b["exit"], "?"), b["log"], iosLines(built, "says="))
	}
	result := map[string]any{"device": s.Device, "app": name, "commit": v["commit"], "project": project, "scheme": scheme, "team": team.ID, "free_team": team.Free, "bundle_id": b["bundle_id"], "path": b["app"], "runs_until": b["expires"], "seconds": b["seconds"], "memory_free_before": b["free_before"], "memory_free_after": b["free_after"], "memory_free_lowest": b["free_low"], "swap_mb_most": b["swap_mb"], "prepare_memory_free_lowest": v["prepare_free_low"], "prepare_swap_mb_most": v["prepare_swap_mb"]}
	memory := iosMemory(v, b)
	if memory != "" {
		memory = "\n  " + memory
	}
	if flags["install"] == "" {
		if opts.JSON {
			return cli.WriteJSON(out, result)
		}
		fmt.Fprintf(out, "%s: built %s (%s, scheme %s, team %s) in %s s, signed; it runs until %s on an iPhone it is installed on%s\n  next: lmice ios install %s -d %s -y (the iPhone on the Mac's cable or network)\n", s.Device, name, b["bundle_id"], scheme, team.ID, b["seconds"], cmp.Or(b["expires"], "?"), memory, name, s.Device)
		return nil
	}
	installed, err := iosInstallOn(m, this, s, name, phone)
	result["installed_on"] = phone.Name
	if err != nil {
		if opts.JSON {
			result["install_error"] = err.Error()
			cli.WriteJSON(out, result)
		} else {
			fmt.Fprintf(out, "%s: built %s (%s), signed\n", s.Device, name, b["bundle_id"])
		}
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, result)
	}
	fmt.Fprintf(out, "%s: built %s (%s) and installed it on %s%s%s\n", s.Device, name, b["bundle_id"], phone.Name, installed, memory)
	return nil
}

// iosJobError says what stopped a job before it ran or finished.
func iosJobError(device, e string) error {
	switch {
	case e == "":
		return nil
	case e == "nobody":
		return errors.New(device + ": nobody is signed in on the Mac's screen (builds and installs run in that session): sign in there, then again")
	case e == "busy":
		return errors.New(device + ": a build or install is running there now (one at a time)")
	case e == "timeout":
		return errors.New(device + ": the job ran past its time and was stopped; its log: ~/Developer/lmice-ios/.job/log there")
	case e == "notmac":
		return cli.UsageError(device + " is not a Mac")
	}
	return fmt.Errorf("%s: %s", device, e)
}

// iosInstallOn installs the last good build of name on the iPhone.
func iosInstallOn(m Machine, this string, s iosStatus, name string, phone iosPhone) (string, error) {
	if !phone.Reachable {
		return "", fmt.Errorf("%s is paired but not reachable now (not on the Mac's cable, not on its network); the build stays: lmice ios install %s -d %s -y once it is", phone.Name, name, s.Device)
	}
	if phone.DeveloperMode != "" && phone.DeveloperMode != "enabled" {
		return "", fmt.Errorf("%s has Developer Mode %s: on the iPhone, Settings, Privacy & Security, Developer Mode, on (it restarts), then again", phone.Name, phone.DeveloperMode)
	}
	done, err := iosRun(m, this, iosJobScript(iosInstallBody(name, phone.ID), 5*time.Minute), 6*time.Minute)
	if err != nil {
		return "", err
	}
	v := lineValues(done)
	if e := iosJobError(s.Device, v["error"]); e != nil {
		return "", e
	}
	switch v["result"] {
	case "ok":
		return "; the first time, on the iPhone: Settings, General, VPN & Device Management, the developer, Trust, before it opens", nil
	case "nobuild":
		return "", fmt.Errorf("%s: the last build of %s did not succeed, or there is none: lmice ios build %s -d %s -y first", s.Device, name, name, s.Device)
	}
	return "", fmt.Errorf("%s: devicectl could not install %s on %s (its log: %s there). It says:\n%s", s.Device, name, phone.Name, v["log"], iosLines(done, "says="))
}

func iosInstallVerb(opts cli.Options, rest []string, out io.Writer) (err error) {
	name, flags, err := iosFlags("install", rest, map[string]bool{"phone": true})
	if err != nil {
		return err
	}
	this, m, s, err := iosMac(opts)
	if err != nil {
		return err
	}
	if !s.FirstLaunch {
		return errors.New(s.Device + ": " + iosFirstLaunchFix(s.Device))
	}
	phone, err := iosPhoneFor(s, flags["phone"])
	if err != nil {
		return err
	}
	question := fmt.Sprintf("On %s: install the last build of %s on %s?", s.Device, name, phone.Name)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ios.install", question, err) }()
	note, err := iosInstallOn(m, this, s, name, phone)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": s.Device, "app": name, "installed_on": phone.Name, "changed": true})
	}
	fmt.Fprintf(out, "%s: installed %s on %s%s\n", s.Device, name, phone.Name, note)
	return nil
}

// iosSetup installs Xcode's first-launch components, which need root: as
// root (lmice vault sudo runs it so), or where sudo lets in without one.
func iosSetup(opts cli.Options, rest []string, out io.Writer) (err error) {
	if len(rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice ios setup: unexpected %q", rest[0]))
	}
	this, m, err := iosMachine(opts)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("On %s: install Xcode's components for its version (xcodebuild -runFirstLaunch, as root)?", m.ID)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ios.setup", question, err) }()
	said, err := iosRun(m, this, `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
xcodebuild -checkFirstLaunchStatus >/dev/null 2>&1 && { echo "setup=already"; exit 0; }
if [ "$(id -u)" = 0 ]; then xcodebuild -runFirstLaunch </dev/null >/dev/null 2>&1
elif sudo -n true 2>/dev/null; then sudo -n xcodebuild -runFirstLaunch </dev/null >/dev/null 2>&1
else echo "setup=needsroot"; exit 0; fi
xcodebuild -checkFirstLaunchStatus >/dev/null 2>&1 && echo "setup=done" || echo "setup=failed"
`, 15*time.Minute)
	if err != nil {
		return err
	}
	switch v := lineValues(said); v["setup"] {
	case "done", "already":
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "setup": v["setup"]})
		}
		fmt.Fprintf(out, "%s: Xcode's components are installed (%s)\n", m.ID, v["setup"])
		return nil
	case "needsroot":
		return fmt.Errorf("%s: Xcode's components need root: on the Mac, in Terminal, sudo xcodebuild -runFirstLaunch; or with the Mac's password in the vault, lmice vault sudo VAULT/NAME -d %s -y -- lmice ios setup -y", m.ID, m.ID)
	case "":
		if v["error"] == "notmac" {
			return cli.UsageError(m.ID + " is not a Mac")
		}
	}
	return fmt.Errorf("%s: xcodebuild -runFirstLaunch did not finish the components: run it in Terminal there to see why", m.ID)
}

// iosValues are the values of the lines that start with prefix.
func iosValues(output, prefix string) []string {
	var out []string
	for _, line := range rustLines(output) {
		if strings.HasPrefix(line, prefix) {
			out = append(out, strings.TrimPrefix(line, prefix))
		}
	}
	return out
}

func iosLines(output, prefix string) string {
	lines := iosValues(output, prefix)
	for i := range lines {
		lines[i] = "  " + lines[i]
	}
	return cmp.Or(strings.Join(lines, "\n"), "  (nothing)")
}
