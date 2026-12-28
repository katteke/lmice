package main

// lmice's own help on Linux (ADR 0132): `lmice` and `lmice help` give the
// short menu, `lmice --help` lists every command from commands (main.go)
// and every word answered by integrations (components/, bridge.go).
// lmice.exe and lmice on macOS answer these with their own guide (native.go).

import (
	"fmt"
	"io"
	"strings"
)

// shortHelp is the short menu.
const shortHelp = "lmice\n\nNew here, or an AI agent? Start with: lmice guide   (AI agents: lmice mcp serves it all as tools)\n\nEvery day:\n  lmice leave     end of the day: move today's work to your always-on device\n  lmice open      open your terminal there (lmice open b for lane b)\n  lmice back      next morning: bring the work back to this device\n  lmice sync      keep both devices level\n  lmice attention what needs you, everywhere, and what fixes it\n  lmice health    how every device is doing (disk, cpu, temperature, fan)\n  lmice upkeep    routine care for every device: update tools, clear old build output\n  lmice agents    Claude sessions on your always-on device, from your phone or any browser\n  lmice signin    open the lmice GUI here, signed in (lmice signin CODE allows another browser)\n\nLook around:\n  lmice map       which repositories and folders are on which device\n  lmice selfhost  services on a server (lmice selfhost --device D)\n  lmice services  everything running on a device; services logs NAME, services restart NAME\n  lmice ports     what listens where, and who can reach it\n  lmice inventory what is installed on a device; inventory compare A B\n  lmice fleet file   every device, what it is for and what it runs\n  lmice projects  every project: core, alive, parked or retired, and where it is installed\n  lmice integrations   other tools lmice works with, and what agents can do with them\n  lmice tools     the tools lmice installs and updates: outdated? running?\n  lmice tools update   rebuild every outdated one (or name one)\n  lmice describe  everything about one machine (start here): lmice describe --device D\n  lmice space     what fills a disk, and rebuildable build output; lmice clean removes the old\n  lmice backups   backups pulled from other machines and how fresh they are\n  lmice org       your organisation: people, devices, and the policies every device meets\n  lmice changes   every change lmice made, everywhere, and who started it\n\nDevices:\n  lmice devices          list devices\n  lmice devices check    test device access\n  lmice fleet join NAME --target USER@HOST -y   add a new device\n  lmice setup            what makes a device yours; setup save, setup apply --like OLD\n\nA change says what it will do and asks once: -y skips the question, -n shows the plan only. -o json for machine-readable output. lmice help CMD explains one command.\n\nMore detail: lmice --help"

// longHelpIntro opens `lmice --help`.
const longHelpIntro = "lmice: your devices, their work, and the tools on them.\n\nStart with `lmice guide`: the devices, every everyday task and its command. AI agents: `lmice mcp` serves the same as MCP tools (claude mcp add -s user lmice -- lmice mcp).\nThen `lmice attention`, `lmice health --fleet`, `lmice services -d D`. `lmice help CMD` explains one command, with examples.\n\nA command that changes something shows what it will do and asks [y/N]; -y approves without asking, -n shows the plan and changes nothing. Without a terminal and without -y it changes nothing and exits 3. `fleet exec` runs like ssh and is logged. -o json gives machine-readable output, errors included.\n\nExit codes: 0 done, 1 failed, 2 usage error, 3 needs approval (plan printed), 4 found something (attention --exit-code)."

// helpOptions are the options every command takes, as `lmice --help` says
// them.
const helpOptions = `Options:
  -o, --format <FORMAT>
          Output: text or json (errors too)
          
          [default: text]
          [possible values: text, json]

  -n, --dry-run
          Show what a change would do, change nothing (exit 0)

  -y, --yes
          Approve a change without asking

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
`

// helpAbout is the help command's line in the list.
const helpAbout = "The short command guide; `lmice help CMD` explains one command, with examples"

// shortHelpHere is the short menu without the commands of modules that are
// off here (a fresh install starts without the owner's personal ones, ADR
// 0106).
func shortHelpHere() string {
	mods := attentionModulesHere()
	var kept []string
	for _, line := range strings.Split(shortHelp, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), "lmice "); ok {
			if word := strings.Fields(rest); len(word) > 0 {
				if module, found := mods.Commands[word[0]]; found && !mods.on(module) {
					continue
				}
			}
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// longHelp is `lmice --help`: what lmice is, then every command (help
// first), the options, and the words integrations answer.
func longHelp() (string, error) {
	type helpRow struct{ name, about string }
	rows := []helpRow{{name: "help", about: helpAbout}}
	for _, c := range commands {
		if c.ownMachine {
			continue
		}
		rows = append(rows, helpRow{name: c.Name, about: c.About})
	}
	width := 0
	for _, r := range rows {
		width = max(width, len(r.name))
	}
	var b strings.Builder
	b.WriteString(longHelpIntro + "\n\nUsage: lmice [OPTIONS] <COMMAND>\n\nCommands:\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  %-*s  %s\n", width, r.name, r.about)
	}
	b.WriteString("\n" + helpOptions)
	words := bridgeWords()
	if len(words) > 0 {
		b.WriteString("\nCommands answered by integrations (components/):\n")
		for _, w := range words {
			fmt.Fprintf(&b, "  %-14s%s (%s)\n", w.Name, w.Word.About, w.Product.Name)
		}
	}
	b.WriteString("\n`lmice NAME --help` shows one command; `lmice guide` lists every task.")
	return b.String(), nil
}

// runHelp is `lmice`, `lmice help`, `lmice --help` and `lmice -h` on Linux.
func runHelp(long bool, out io.Writer) error {
	if !long {
		_, err := fmt.Fprintln(out, shortHelpHere())
		return err
	}
	text, err := longHelp()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, strings.TrimSuffix(text, "\n"))
	return err
}
