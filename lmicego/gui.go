package main

// lmice gui: which company a GUI is of, never hidden (a switcher
// and a colour per fleet, so it is always clear which lmice the user is on).
//
// One GUI per fleet, each its own server, address and sign-in: a reached
// fleet's is its controller's (micedale there, its address in the reach
// list's [fleet] gui), never one page or session holding two fleets. Each
// shows its fleet's name in its colour at the top of every page and in the
// tab's title (micedale reads [fleet] label and color from its fleet file).
//
//	lmice gui [-o json]     this machine's fleets: name, label, colour, kind, GUI
//	                        (on Windows and macOS with several fleets, at a
//	                        terminal: the switcher, a page on 127.0.0.1
//	                        listing them in their colours, each opening that
//	                        fleet's GUI in a window of its own; Enter ends it)
//	lmice gui color NAME '#RRGGBB' [--label TEXT] [-y|-n]
//	                        how a fleet is shown, kept in its file here (the
//	                        fleet file, or the reach list; a controller's
//	                        fleet file carries it to every PC's next reach
//	                        line)

import (
	"bufio"
	"fmt"
	"html"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const guiSchema = "linuxmice.gui.v1"

// GuiReport is `lmice gui -o json`.
type GuiReport struct {
	Schema string         `json:"schema_version"`
	Device string         `json:"device"`
	Fleets []machineFleet `json:"fleets"`
	// Several: the machine names a fleet in every command (fleetword.go).
	Several bool `json:"several"`
	// Apart are the fleets this machine keeps apart on purpose
	// (lmice.toml's [fleets] apart, severalfleets.go).
	Apart  []string `json:"apart"`
	Detail string   `json:"detail"`
}

// cmdGui is `lmice gui` in the command table (main.go): its help and how it runs.
var cmdGui = Command{
	Name:    "gui",
	About:   "Which fleet, never hidden: this machine's fleets with their names, colours, kinds (its own, a member's, or reached one way) and GUI addresses; each fleet has a GUI of its own (its own address and sign-in) that shows its name in its colour on every page; on Windows and macOS with several fleets, at a terminal, the switcher: a page on 127.0.0.1 listing them in their colours, each opening that fleet's GUI in a window of its own (Enter ends it). gui open [FLEET] opens the GUI directly with a one-time pre-authenticated sign-in link over fleet SSH; gui color sets how a fleet is shown, in its file here",
	Example: "lmice gui; lmice gui open; lmice gui open acme; lmice gui -o json; lmice gui color acme '#2563eb' --label Acme -y",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: -o json; open [FLEET] (opens the GUI with a one-time sign-in link); color NAME '#RRGGBB' [--label TEXT] (up to 40 letters, digits, spaces, . _ -), -y, -n\n",
	run:     runGui,
	Systems: []string{"windows", "mac"},
}

func runGui(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "open" {
		return guiOpen(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "color" {
		return guiColor(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice gui: unexpected %q (lmice gui [-o json]; lmice gui open [FLEET]; lmice gui color NAME '#RRGGBB' [--label TEXT] -y)", opts.Rest[0]))
	}
	fleets, err := machineFleets()
	if err != nil {
		return err
	}
	r := GuiReport{Schema: guiSchema, Device: platform.DeviceName(""), Fleets: fleets, Several: len(fleets) > 1, Apart: fleetsApart()}
	if r.Fleets == nil {
		r.Fleets = []machineFleet{}
	}
	switch {
	case len(fleets) == 0:
		r.Detail = "this machine has no fleet yet: a fleet of one, with no GUI of its own"
	case len(fleets) == 1:
		r.Detail = "one fleet, " + fleets[0].Name + ": every page of its GUI shows its name in its colour"
	default:
		r.Detail = fmt.Sprintf("%d fleets, kept apart: each has a GUI of its own (its own address and sign-in), shown in its own colour; lmice gui at a terminal opens the switcher", len(fleets))
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	for _, f := range fleets {
		where := f.GUI
		if where == "" {
			where = "no GUI address recorded (its [fleet] gui)"
		}
		fmt.Fprintf(out, "%-12s %s  %-28s %s\n", f.Name, f.Color, fleetKindText(f), where)
	}
	fmt.Fprintln(out, r.Detail+".")
	if len(fleets) < 2 || !platform.GoOnly() || !cli.Terminal(os.Stdin) || !cli.Terminal(os.Stdout) {
		return nil
	}
	return guiSwitcher(fleets, out)
}

// guiPage is the switcher: one card per fleet in its colour, each opening
// that fleet's own GUI in a window of its own (never framed, never mixed).
func guiPage(device string, fleets []machineFleet) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>lmice: which fleet</title>
<style>body{font:16px system-ui,sans-serif;margin:0;background:#f4f4f5;color:#18181b}main{max-width:40rem;margin:0 auto;padding:1.5rem 1rem}h1{font-size:1.2rem}.fleet{display:flex;align-items:center;gap:1rem;border-radius:.6rem;padding:1rem;margin:.75rem 0;color:#fff}.fleet b{font-size:1.2rem}.fleet span{flex:1;opacity:.9}.fleet a{color:#fff;background:rgba(0,0,0,.25);padding:.5rem .9rem;border-radius:.4rem;text-decoration:none;font-weight:600}.fleet i{opacity:.85}@media(prefers-color-scheme:dark){body{background:#18181b;color:#f4f4f5}}</style></head><body><main>`)
	fmt.Fprintf(&b, "<h1>lmice on %s: which fleet?</h1><p>Each fleet is kept apart: its own GUI, address and sign-in, and its name in its colour on every page.</p>", html.EscapeString(device))
	for _, f := range fleets {
		fmt.Fprintf(&b, `<div class="fleet" style="background:%s"><b>%s</b><span>%s</span>`, f.Color, html.EscapeString(f.Label), html.EscapeString(fleetKindText(f)))
		if strings.HasPrefix(f.GUI, "https://") || strings.HasPrefix(f.GUI, "http://127.0.0.1:") {
			fmt.Fprintf(&b, `<a href="%s" target="_blank" rel="noopener noreferrer">Open</a>`, html.EscapeString(f.GUI))
		} else {
			fmt.Fprintf(&b, "<i>no GUI here yet: lmice %s COMMAND</i>", html.EscapeString(f.Name))
		}
		b.WriteString("</div>")
	}
	b.WriteString("</main></body></html>")
	return b.String()
}

// guiBrowser opens the switcher (a variable: a test opens no browser).
var guiBrowser = func(url string) error { return desktopBrowser(url) }

// guiSwitcher serves the switcher on this machine's loopback until Enter or
// Ctrl+C: a page with no secrets, only the fleets' names, colours and GUI
// addresses, answered to this machine's own address alone.
func guiSwitcher(fleets []machineFleet, out io.Writer) error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: guiHandler(guiPage(platform.DeviceName(""), fleets))}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	url := "http://" + l.Addr().String() + "/"
	fmt.Fprintf(out, "The switcher: %s (press Enter to end it)\n", url)
	if err := guiBrowser(url); err != nil {
		fmt.Fprintf(out, "Open it in a browser yourself (%v).\n", err)
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	return nil
}

// guiHandler answers the switcher page to this machine's own address only
// (no other name, so no other site's page can reach it by DNS), never
// framed, with no script.
func guiHandler(page string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, _ := net.SplitHostPort(r.Host); host != "127.0.0.1" || r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		_, _ = io.WriteString(w, page)
	})
}

// guiOpen opens a fleet's GUI directly, requesting a one-time pre-authenticated
// sign-in link over fleet SSH when this machine reaches that fleet.
func guiOpen(opts cli.Options, words []string, out io.Writer) error {
	if len(words) > 1 {
		return cli.UsageError("usage: lmice gui open [FLEET]")
	}
	var address, fleetLabel string
	var reach *reachFleet
	fleets, err := machineFleets()
	if err != nil {
		return err
	}
	pickFleet := func(f *machineFleet) error {
		gui := strings.TrimRight(f.GUI, "/")
		if !guiAddressPattern.MatchString(gui) {
			return fmt.Errorf("the fleet %s has no GUI address recorded (its [fleet] gui)", f.Name)
		}
		address, fleetLabel, reach = gui, f.Label, f.Reach
		return nil
	}
	switch {
	case len(words) == 1:
		f := findFleet(fleets, words[0])
		if f == nil {
			return cli.UsageError(fmt.Sprintf("this machine has no fleet %s; %s", words[0], fleetChoicesOrNone(fleets)))
		}
		if err := pickFleet(f); err != nil {
			return err
		}
	case chosenFleet != nil:
		if err := pickFleet(chosenFleet); err != nil {
			return err
		}
	case len(fleets) == 1:
		if err := pickFleet(&fleets[0]); err != nil {
			return err
		}
	case len(fleets) > 1:
		var withGUI []*machineFleet
		for i := range fleets {
			if guiAddressPattern.MatchString(strings.TrimRight(fleets[i].GUI, "/")) {
				withGUI = append(withGUI, &fleets[i])
			}
		}
		if len(withGUI) == 1 {
			if err := pickFleet(withGUI[0]); err != nil {
				return err
			}
		} else {
			return cli.UsageError(fmt.Sprintf("this machine has %d fleets: name one (lmice gui open FLEET); %s", len(fleets), fleetChoicesOrNone(fleets)))
		}
	default:
		address, fleetLabel, reach, err = guiTarget()
		if err != nil {
			return err
		}
		if address == "" {
			return fmt.Errorf("lmice knows no GUI address for this machine (set [fleet] gui or run the fleet's install line)")
		}
	}
	link, note, signedIn := resolveGUIOpenLink(address, reach)
	how, err := clickOpen(link)
	if err != nil {
		return fmt.Errorf("could not open %s (%v): open %s yourself", address, err, address)
	}
	if opts.JSON {
		return cli.WriteJSON(out, struct {
			Schema     string `json:"schema_version"`
			Fleet      string `json:"fleet,omitempty"`
			Address    string `json:"address"`
			OpenedWith string `json:"opened_with"`
			SignedIn   bool   `json:"signed_in"`
			Note       string `json:"note,omitempty"`
		}{"linuxmice.gui.open.v1", fleetLabel, address, how, signedIn, note})
	}
	name := address
	if fleetLabel != "" {
		name = fleetLabel + " (" + address + ")"
	}
	fmt.Fprintf(out, "Opened lmice's GUI, %s, in %s.\n", name, how)
	if note != "" {
		fmt.Fprintln(out, note)
	}
	return nil
}

// guiColor sets how a fleet is shown in its file on this machine.
func guiColor(opts cli.Options, words []string, out io.Writer) (err error) {
	usage := "lmice gui color NAME '#RRGGBB' [--label TEXT] -y"
	var name, color, label string
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--label" && i+1 < len(words):
			i++
			label = words[i]
		case name == "" && cli.PlainName(words[i]):
			name = words[i]
		case color == "" && fleetColorPattern.MatchString(words[i]):
			color = strings.ToLower(words[i])
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", words[i], usage))
		}
	}
	if name == "" || color == "" {
		return cli.UsageError("a fleet and a colour: " + usage)
	}
	if label != "" && !fleetLabelPattern.MatchString(label) {
		return cli.UsageError(fmt.Sprintf("--label %q: up to 40 letters, digits, spaces and . _ -", label))
	}
	fleets, err := machineFleets()
	if err != nil {
		return err
	}
	f := findFleet(fleets, name)
	if f == nil {
		return cli.UsageError(fmt.Sprintf("this machine has no fleet %s; %s", name, fleetChoicesOrNone(fleets)))
	}
	if f.File == "" {
		return fmt.Errorf("the fleet %s has no file on this machine to keep its colour in", f.Name)
	}
	raw, err := os.ReadFile(f.File)
	if err != nil {
		return err
	}
	text := withFleetKey(string(raw), "color", color)
	if label != "" {
		text = withFleetKey(text, "label", label)
	}
	if text == string(raw) {
		fmt.Fprintf(out, "%s is shown as %s already.\n", f.Name, color)
		return nil
	}
	question := fmt.Sprintf("Show the fleet %s in %s%s (its [fleet] in %s)?", f.Name, color, map[bool]string{true: " as " + label, false: ""}[label != ""], f.File)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("gui.color", question, err) }()
	if err := os.WriteFile(f.File, []byte(text), 0o644); err != nil {
		return err
	}
	if commitTweaks(filepath.Dir(f.File), f.File, "lmice gui color: "+f.Name+" "+color) {
		fmt.Fprintf(out, "%s is shown in %s; committed in its fleet folder.\n", f.Name, color)
		return nil
	}
	fmt.Fprintf(out, "%s is shown in %s.\n", f.Name, color)
	return nil
}

func fleetChoicesOrNone(fleets []machineFleet) string {
	if len(fleets) == 0 {
		return "it has none"
	}
	names := make([]string, len(fleets))
	for i, f := range fleets {
		names[i] = f.Name
	}
	return "its fleets: " + strings.Join(names, ", ")
}

// withFleetKey sets one [fleet] string, the table made first when the file
// has none; the rest of the file stays as it is.
func withFleetKey(text, key, value string) string {
	lines := strings.Split(text, "\n")
	in := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(trimmed, "[") {
			if in {
				out := append(append(append([]string{}, lines[:i]...), key+" = "+toml.Quote(value)), lines[i:]...)
				return strings.Join(out, "\n")
			}
			in = trimmed == "[fleet]"
			continue
		}
		if k, _, ok := strings.Cut(trimmed, "="); in && ok && strings.TrimSpace(k) == key {
			lines[i] = key + " = " + toml.Quote(value)
			return strings.Join(lines, "\n")
		}
	}
	if in {
		return strings.TrimRight(text, "\n") + "\n" + key + " = " + toml.Quote(value) + "\n"
	}
	return "[fleet]\n" + key + " = " + toml.Quote(value) + "\n\n" + text
}
