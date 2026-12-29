package main

// lmice tools on Linux, the whole lmice (ADR 0132 step 5): the look, and
// update, publish, roll, install and schedule, which the Rust part
// answered until then. Their text, -o json, exit codes and -n/-y are the
// ones it had: a plan is printed before a change and the change runs only
// once approved; a change that needs approval and has none exits 3 after
// its plan, a no exits 1, and each change is written to the change log as
// tools.WORD with the question approved.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// toolsDetails is lmice help tools for the tools themselves.
const toolsDetails = "Self-built tools installed from a checkout in the checkouts' folder (the fleet file's checkout_root, ~/Documents/github unless set): whether each is installed, whether the checkout has commits newer than the installed build, whether it runs and starts with the session, and whether it is an executable from a release (`lmice tools install NAME`) or was built on the device from source (the device's line names those). Recipes for lmice's own tools are built in, an integration's come with its components/NAME.toml; add your own in ~/.config/linuxmice/tools.toml.\n\n" +
	"`tools update [NAME]` rebuilds and reinstalls a tool from that device's checkout (every outdated one when no name is given; the previous install is kept as *.bak-DATE) and restarts it if it was running.\n\n" +
	"`tools publish NAME` builds a tool once on the release host (the fleet file's release_host) for every target, signs each archive's .sha256 there with the release key and uploads it to Forgejo's package registry for every device. With --out DIR it builds on this machine into DIR/NAME/VERSION instead (from --from-source CHECKOUT, else the recipe's checkout): no check, no signature, no upload, for comparing a build with a published one.\n\n" +
	"`tools roll NAME` ships a new build: publish once, then update every device that has the tool, from the release where it covers the device, built from the device's checkout otherwise. lmice reads git through the git integration: `roll lmice` first brings that tool up on each device where it cannot answer this lmice yet, and leaves lmice as it is on a device where that fails, with the fix; rolling that tool also reaches every device that has lmice. A device it was meant to update that does not run the new version is something found (exit 4). An approved roll remembers the devices it did not reach (rolls-pending.json in lmice's state folder); `tools roll --pending` brings each one that is reachable again to the newest release the same way, publishing nothing, and the controller's Attention run does so on its own every 30 minutes with the roll's approval; a held device waits.\n\n" +
	"`tools install NAME` installs a tool's published release (checksum- and signature-checked; the previous version stays for rollback, --version V installs an older one); --update alone updates every tool installed from one, lmice first, then runs each tool's daily step.\n\n" +
	"`tools schedule on|off` (alone: whether it is on) keeps lmice and every tool installed here from a release at the newest release on its own: daily and after every restart (a systemd user timer, a LaunchAgent on a Mac)."

// toolsOptions are the options of the tools themselves.
const toolsOptions = "Options: -o json; -d D (repeatable for the list), --fleet; update [NAME]: -y, -n; publish NAME: --out DIR, --from-source CHECKOUT, -y, -n; roll NAME: -d D (repeatable: only those devices), -y, -n; roll --pending: -d D, -y, -n; install [NAME]: --version V, --update, -y, -n; schedule [on|off]: --if-on, -y, -n (alone: its state); "

// toolsQuestion is the question this run's change was approved with, for
// the change log ("" when none was).
var toolsQuestion string

// toolsApprove is approve, keeping the question that was said yes to.
func toolsApprove(opts cli.Options, question string) error {
	err := cli.Approve(opts, question)
	if err == nil {
		toolsQuestion = question
	}
	return err
}

// toolsRecord writes the run's change to the change log, as lmice records a
// change: when one was approved, or -y was given without -n.
func toolsRecord(opts cli.Options, word string, failure error) {
	if toolsQuestion == "" && (!opts.Yes || opts.DryRun) {
		return
	}
	if errors.Is(failure, cli.ErrPlanned) || errors.Is(failure, cli.ErrNeedsApproval) {
		failure = nil
	}
	changes.Record("tools."+word, changes.Command(os.Args[1:]), toolsQuestion, platform.DeviceName(""), failure)
}

// toolsEmit writes value as JSON, or its text.
func toolsEmit(opts cli.Options, out io.Writer, value any, text string) error {
	if opts.JSON {
		return cli.WriteJSON(out, value)
	}
	_, err := fmt.Fprintln(out, text)
	return err
}

// toolsSay is one line, as lmice says one: {"schema_version":
// "linuxmice.message.v1","detail":...} with -o json.
func toolsSay(opts cli.Options, out io.Writer, line string) error {
	return toolsEmit(opts, out, struct {
		Schema string `json:"schema_version"`
		Detail string `json:"detail"`
	}{"linuxmice.message.v1", line}, line)
}

// toolsFailed ends a run after its answer was printed: the message as it
// is, exit 1 (with -o json the answer stays the one document).
func toolsFailed(msg string) error { return cli.Answered{Err: bareError{errors.New(msg)}} }

// toolsUnapproved is how a change ends that printed its plan and was not
// approved: exit 3 without approval, exit 1 after a no, exit 0 after -n.
func toolsUnapproved(err error) error {
	switch {
	case errors.Is(err, cli.ErrPlanned):
		return nil
	case errors.Is(err, cli.ErrDeclined):
		return cli.Answered{Err: bareError{cli.ErrDeclined}}
	}
	return cli.Answered{Err: err}
}

// plain says an error as it is (lmice's own errors carry no "error:").
func plain(err error) error {
	if err == nil || err == cli.ErrPlanned || err == cli.ErrFound || errors.As(err, new(cli.RemoteExit)) || errors.As(err, new(cli.Answered)) || errors.As(err, new(bareError)) {
		return err
	}
	return bareError{err}
}

// lastDevice is the device -d names last, else this one.
func lastDevice(opts cli.Options) (string, bool) {
	if n := len(opts.Devices); n > 0 {
		return opts.Devices[n-1], true
	}
	return platform.DeviceName(""), false
}

// toolsWords reads a subcommand's words: its one name (when it takes one)
// and the flags it knows, each "--flag" true or "--flag VALUE".
func toolsWords(sub string, words []string, valued, flags []string) (string, map[string]string, error) {
	name := ""
	got := map[string]string{}
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case slices.Contains(valued, w) && i+1 < len(words):
			i++
			got[w] = words[i]
		case slices.Contains(valued, w):
			return "", nil, cli.UsageError(fmt.Sprintf("lmice tools %s: %s needs a value", sub, w))
		case slices.Contains(flags, w):
			got[w] = "true"
		case !strings.HasPrefix(w, "-") && name == "":
			name = w
		default:
			return "", nil, cli.UsageError(fmt.Sprintf("lmice tools %s: unexpected %q (lmice help tools)", sub, w))
		}
	}
	return name, got, nil
}

// runToolsWhole answers lmice tools [update|publish|roll|install|schedule|recipes].
func runToolsWhole(opts cli.Options, out io.Writer) (err error) {
	f := newToolsFleet(opts.Config)
	sub, words := "", []string{}
	if len(opts.Rest) > 0 {
		sub, words = opts.Rest[0], opts.Rest[1:]
	}
	switch sub {
	case "":
		recipes, err := toolRecipes()
		if err != nil {
			return plain(err)
		}
		if opts.Fleet || len(opts.Devices) > 1 {
			r, err := toolsFleetReport(f, opts.Devices, recipes)
			if err != nil {
				return plain(err)
			}
			return toolsEmit(opts, out, r, textFleetTools(r))
		}
		device, _ := lastDevice(opts)
		r := toolsDevice(f, device, recipes)
		return toolsEmit(opts, out, r, textTools(r))
	case "recipes":
		return runToolsRecipes(opts, out)
	}
	if sub == "roll" && slices.Contains(words, "--pending") {
		// Each device it finishes is recorded on its own, with the roll's
		// approval (rollspending.go).
		name, _, err := toolsWords("roll", words, nil, []string{"--pending"})
		if err == nil && name != "" {
			err = cli.UsageError("lmice tools roll --pending finishes every pending roll; -d D limits it to those devices")
		}
		if err != nil {
			return plain(err)
		}
		return plain(toolsRollPendingCmd(opts, f, out))
	}
	defer func() { toolsRecord(opts, sub, err) }()
	switch sub {
	case "update":
		return plain(toolsUpdateCmd(opts, f, words, out))
	case "publish":
		return plain(toolsPublishCmd(opts, f, words, out))
	case "roll":
		return plain(toolsRollCmd(opts, f, words, out))
	case "install":
		return plain(toolsInstallCmd(opts, f, words, out))
	case "schedule":
		return plain(toolsScheduleCmd(opts, f, words, out))
	}
	return plain(cli.UsageError(fmt.Sprintf("lmice tools: unknown %q; the words are update, publish, roll, install, schedule, installer, prune, signing and verify (lmice help tools)", sub)))
}

func toolsUpdateCmd(opts cli.Options, f *toolsFleet, words []string, out io.Writer) error {
	name, _, err := toolsWords("update", words, nil, nil)
	if err != nil {
		return err
	}
	device, named := lastDevice(opts)
	target := "this device"
	if named {
		target = device
	}
	names := []string{name}
	if name == "" {
		recipes, err := toolRecipes()
		if err != nil {
			return err
		}
		names = nil
		for _, t := range toolsDevice(f, device, recipes).Tools {
			if t.State == "outdated" && t.Updatable {
				names = append(names, t.Name)
			}
		}
	}
	if len(names) == 0 {
		return toolsSay(opts, out, "Every tool on "+target+" is up to date.")
	}
	approval := toolsApprove(opts, fmt.Sprintf("Rebuild and reinstall %s on %s? Old installs are kept as backups.", strings.Join(names, ", "), target))
	if approval != nil && !errors.Is(approval, cli.ErrPlanned) && !errors.Is(approval, cli.ErrNeedsApproval) && !errors.Is(approval, cli.ErrDeclined) {
		return approval
	}
	execute := approval == nil
	failed := false
	for _, n := range names {
		if execute {
			fmt.Fprintf(os.Stderr, "Updating %s on %s…\n", n, target)
		}
		r, err := updateTool(f, device, n, execute)
		if err != nil {
			return err
		}
		failed = failed || r.Success != nil && !*r.Success
		if err := toolsEmit(opts, out, r, textToolUpdate(r)); err != nil {
			return err
		}
	}
	if failed {
		return toolsFailed("an update failed; its previous install is unchanged or kept as a backup")
	}
	if !execute {
		return toolsUnapproved(approval)
	}
	return nil
}

func toolsPublishCmd(opts cli.Options, f *toolsFleet, words []string, out io.Writer) error {
	if slices.Contains(words, "--key") || slices.Contains(words, "--info") {
		// A fleet's own release, signed with its key from the vault
		// (releasepublish.go), or read-only --info for the Operator tab.
		return runReleasePublish(opts, words, out)
	}
	name, flags, err := toolsWords("publish", words, []string{"--out", "--from-source"}, nil)
	if err != nil {
		return err
	}
	if name == "" {
		return cli.UsageError("lmice tools publish NAME [--out DIR [--from-source CHECKOUT]] [-n|-y]")
	}
	outDir, source := flags["--out"], flags["--from-source"]
	if source != "" && outDir == "" {
		return cli.UsageError("--from-source goes with --out: a release the release host publishes is built from its own checkout")
	}
	for _, p := range []*string{&outDir, &source} {
		if *p != "" {
			abs, err := absPath(*p)
			if err != nil {
				return err
			}
			*p = abs
		}
	}
	plan, err := publishTool(f, name, false, outDir, source)
	if err != nil {
		return err
	}
	approval := toolsApprove(opts, fmt.Sprintf("Publish %s: %s?", name, plan.Detail))
	if approval != nil && !errors.Is(approval, cli.ErrPlanned) && !errors.Is(approval, cli.ErrNeedsApproval) && !errors.Is(approval, cli.ErrDeclined) {
		return approval
	}
	r := plan
	if approval == nil {
		fmt.Fprintf(os.Stderr, "Building %s on %s…\n", name, plan.Host)
		if r, err = publishTool(f, name, true, outDir, source); err != nil {
			return err
		}
	}
	if err := toolsEmit(opts, out, r, textPublish(r)); err != nil {
		return err
	}
	if r.Success != nil && !*r.Success {
		return toolsFailed("publishing failed")
	}
	if approval != nil {
		return toolsUnapproved(approval)
	}
	return nil
}

func toolsRollCmd(opts cli.Options, f *toolsFleet, words []string, out io.Writer) error {
	name, _, err := toolsWords("roll", words, nil, nil)
	if err != nil {
		return err
	}
	if name == "" {
		return cli.UsageError("lmice tools roll NAME [-d DEVICE]... [-n|-y]; lmice tools roll --pending [-d DEVICE]... [-n|-y]")
	}
	r, approval := rollTool(opts, f, name)
	if approval != nil && r.Schema == "" {
		return approval
	}
	if err := toolsEmit(opts, out, r, textRoll(r)); err != nil {
		return err
	}
	if approval != nil {
		return toolsUnapproved(approval)
	}
	// A device it was meant to update that does not run the new version
	// is something found (exit 4), never a quiet ok.
	if len(r.Missed) > 0 {
		return cli.ErrFound
	}
	if r.Status != "ok" && r.Status != "planned" {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

func toolsScheduleCmd(opts cli.Options, f *toolsFleet, words []string, out io.Writer) error {
	action, flags, err := toolsWords("schedule", words, nil, []string{"--if-on"})
	if err != nil {
		return err
	}
	if action != "" && action != "on" && action != "off" {
		return cli.UsageError("lmice tools schedule [on|off] [--if-on] [-d DEVICE] [-n|-y]")
	}
	device, named := lastDevice(opts)
	where := "this device"
	if named {
		where = device
	}
	// Its state, read first: the word alone says it, and a switch to the
	// state it is in says so (off changes nothing then).
	state := toolsScheduleState(f, device)
	switch {
	case action == "":
		if state == "" {
			return fmt.Errorf("%s: the daily self-update's state could not be read", device)
		}
		return toolsSay(opts, out, fmt.Sprintf("the daily self-update of lmice and its release-installed tools on %s is %s (lmice tools schedule on|off)", where, state))
	case action == "off" && state == "off":
		return toolsSay(opts, out, fmt.Sprintf("the daily self-update on %s is off already; nothing to do", where))
	}
	verb, already := "Turn off", ""
	if action == "on" {
		verb = "Turn on"
		if state == "on" {
			already = " (it is on already: its job is rewritten only where it differs from this lmice's)"
		}
	}
	if err := toolsApprove(opts, fmt.Sprintf("%s the daily self-update of lmice and its release-installed tools on %s%s?", verb, where, already)); err != nil {
		if errors.Is(err, cli.ErrDeclined) {
			return bareError{err}
		}
		return err
	}
	line, err := updateSchedule(f, device, action == "on", flags["--if-on"] != "")
	if err != nil {
		return err
	}
	return toolsSay(opts, out, line)
}

func toolsInstallCmd(opts cli.Options, f *toolsFleet, words []string, out io.Writer) error {
	name, flags, err := toolsWords("install", words, []string{"--version"}, []string{"--update"})
	if err != nil {
		return err
	}
	version, update := flags["--version"], flags["--update"] != ""
	// lmice on a native Windows PC comes from the install site through the
	// PC's own SSH (windowsroll.go), and so does a product the site carries,
	// beside it: a Windows PC never gets the Linux install, which the Rust
	// part refused there as not for Windows.
	if name != "" && len(opts.Devices) > 0 {
		pcs := map[string]bool{}
		if f.load() == nil {
			for _, m := range f.machines {
				if m.Windows {
					pcs[m.ID] = true
				}
			}
		}
		all := true
		for _, d := range opts.Devices {
			all = all && pcs[d]
		}
		if all {
			return windowsInstall(opts, words, out)
		}
	}
	device, _ := lastDevice(opts)
	if name == "" {
		if !update || version != "" {
			return cli.UsageError("name the tool to install; --update alone (no name, no --version) updates every tool this device has from a release")
		}
		return toolsInstallAll(opts, f, device, out)
	}
	plan, err := planInstall(f, device, name, version, update)
	if err != nil {
		return err
	}
	if plan.Success != nil {
		if err := toolsEmit(opts, out, plan, textInstall(plan)); err != nil {
			return err
		}
		if !*plan.Success {
			return toolsFailed(plan.Detail)
		}
		return nil
	}
	approval := toolsApprove(opts, fmt.Sprintf("Install %s %s on %s? The current install stays as a fallback.", name, plan.Version, plan.Device))
	if approval != nil && !errors.Is(approval, cli.ErrPlanned) && !errors.Is(approval, cli.ErrNeedsApproval) && !errors.Is(approval, cli.ErrDeclined) {
		return approval
	}
	r := plan
	if approval == nil {
		if r, err = installTool(f, device, name, plan.Version, true); err != nil {
			return err
		}
	}
	if err := toolsEmit(opts, out, r, textInstall(r)); err != nil {
		return err
	}
	if r.Success != nil && !*r.Success {
		return toolsFailed("the install failed; the previous version is still active")
	}
	if approval != nil {
		return toolsUnapproved(approval)
	}
	return nil
}

// toolsInstallAll is lmice tools install --update: every tool the device
// has from a release, lmice first, then each one's daily step.
func toolsInstallAll(opts cli.Options, f *toolsFleet, device string, out io.Writer) error {
	names, err := releaseToolsOn(f, device)
	if err != nil {
		return err
	}
	plans := []InstallReport{}
	for _, n := range names {
		if _, err := findToolRecipe(n); err != nil {
			plans = append(plans, installSkipped(n, device))
			continue
		}
		p, err := planInstall(f, device, n, "", true)
		if err != nil {
			p = installFailed(n, device, err.Error())
		}
		plans = append(plans, p)
	}
	var wanted []string
	for _, p := range plans {
		if p.Success == nil {
			wanted = append(wanted, p.Tool+" "+p.Version)
		}
	}
	var unapproved error
	if len(wanted) > 0 {
		approval := toolsApprove(opts, fmt.Sprintf("Install %s on %s? Each current install stays as a fallback.", strings.Join(wanted, ", "), device))
		switch {
		case approval == nil:
			for i := range plans {
				if plans[i].Success != nil {
					continue
				}
				r, err := installTool(f, device, plans[i].Tool, plans[i].Version, true)
				if err != nil {
					r = installFailed(plans[i].Tool, device, err.Error())
				}
				plans[i] = r
			}
		case errors.Is(approval, cli.ErrPlanned), errors.Is(approval, cli.ErrNeedsApproval), errors.Is(approval, cli.ErrDeclined):
			unapproved = approval
		default:
			return approval
		}
	}
	// Then each tool's daily step, from its component file: a change like
	// any other (the daily job passes --yes, -n shows it), its lines in the
	// job's log beside the installs' result.
	var daily []toolRecipe
	for _, p := range plans {
		if r, err := findToolRecipe(p.Tool); err == nil && strings.TrimSpace(r.Daily) != "" {
			daily = append(daily, r)
		}
	}
	var steps []dailyStep
	if len(daily) > 0 {
		names := make([]string, len(daily))
		for i, r := range daily {
			names[i] = r.Name
		}
		approval := toolsApprove(opts, fmt.Sprintf("Run the daily step of %s on %s?", strings.Join(names, ", "), device))
		switch {
		case approval == nil:
			steps = dailySteps(f, device, daily)
		case errors.Is(approval, cli.ErrPlanned), errors.Is(approval, cli.ErrNeedsApproval), errors.Is(approval, cli.ErrDeclined):
			if unapproved == nil || errors.Is(unapproved, cli.ErrPlanned) {
				unapproved = approval
			}
		default:
			return approval
		}
	}
	var dailyFailed []string
	for _, s := range steps {
		fmt.Fprintln(os.Stderr, s.line(device))
		if !s.ok {
			dailyFailed = append(dailyFailed, s.line(device))
		}
	}
	text := device + " has no tool from a release."
	if len(plans) > 0 {
		lines := make([]string, len(plans))
		for i, p := range plans {
			lines[i] = textInstall(p)
		}
		text = strings.Join(lines, "\n")
	}
	if err := toolsEmit(opts, out, plans, text); err != nil {
		return err
	}
	var details []string
	for _, p := range plans {
		if p.Success != nil && !*p.Success {
			details = append(details, p.Detail)
		}
	}
	details = append(details, dailyFailed...)
	if len(details) > 0 {
		return toolsFailed(updateFailedLine(details))
	}
	if unapproved != nil {
		return toolsUnapproved(unapproved)
	}
	return nil
}

// absPath is a folder named on the command line, made absolute (a build
// runs from the checkout).
func absPath(p string) (string, error) {
	if strings.HasPrefix(p, "~/") {
		return fleetHome() + p[1:], nil
	}
	if strings.HasPrefix(p, "/") {
		return p, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return wd + "/" + p, nil
}
