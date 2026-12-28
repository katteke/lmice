package cli

import (
	"fmt"
	"strings"
)

// replaced refuses a plain word ADR 0111 replaced (confirm, preview, a
// trailing json) with its new form, as lmice does: they went for 1.0,
// after a month of saying their new form.
func replaced(old, now string) error {
	return UsageError(fmt.Sprintf("%q is not a word lmice takes any more: did you mean %s?", old, now))
}

// Parse reads lmice's global flags wherever they stand, and the shared
// --device/--fleet, leaving the rest for the command.
func Parse(args []string) (string, Options, error) {
	var opts Options
	name := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func() (string, error) {
			if i+1 >= len(args) {
				return "", UsageError(arg + " needs a value")
			}
			i++
			return args[i], nil
		}
		switch {
		case arg == "--json":
			opts.JSON = true
		case arg == "json" && i == len(args)-1:
			return "", opts, replaced("json", "-o json")
		case arg == "--format" || arg == "-o" || strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "-o"):
			var format string
			switch {
			case arg == "-o" || arg == "--format":
				v, err := value()
				if err != nil {
					return "", opts, err
				}
				format = v
			case strings.HasPrefix(arg, "--format="):
				format = strings.TrimPrefix(arg, "--format=")
			default:
				format = strings.TrimPrefix(arg[2:], "=")
			}
			if format != "text" && format != "json" {
				return "", opts, UsageError("output format must be text or json")
			}
			opts.JSON = format == "json"
		case arg == "--yes" || arg == "-y":
			opts.Yes = true
		case arg == "confirm" && name == "setup":
			// lmice setup confirm NAME... --for SYSTEM: a subcommand.
			opts.Rest = append(opts.Rest, arg)
		case (arg == "--like" || arg == "--for") && name == "setup" && i+1 < len(args):
			// A device or a system: the command's, even a word such as
			// confirm or json.
			opts.Rest = append(opts.Rest, arg, args[i+1])
			i++
		case arg == "confirm":
			return "", opts, replaced("confirm", "-y")
		case arg == "preview":
			return "", opts, replaced("preview", "-n")
		case arg == "--device" || arg == "-d":
			v, err := value()
			if err != nil {
				return "", opts, err
			}
			if !PlainName(v) {
				return "", opts, UsageError(fmt.Sprintf("%q is not a device name", v))
			}
			opts.Devices = append(opts.Devices, v)
		case strings.HasPrefix(arg, "--device="):
			v := strings.TrimPrefix(arg, "--device=")
			if !PlainName(v) {
				return "", opts, UsageError(fmt.Sprintf("%q is not a device name", v))
			}
			opts.Devices = append(opts.Devices, v)
		case name == "vault" && vaultTakes[arg] && !(arg == "--stdin" && len(opts.Rest) > 0 && opts.Rest[0] == "sudo") && i+1 < len(args):
			// A vault option's value is the command's, even a word such as
			// json (add --stdin json), confirm or -y. Note: vault sudo's
			// --stdin is a boolean flag, not a valued option.
			opts.Rest = append(opts.Rest, arg, args[i+1])
			i++
		case arg == "--search" && i+1 < len(args):
			// Free text: its value is the command's, even a word such as
			// confirm, json or -n.
			opts.Rest = append(opts.Rest, arg, args[i+1])
			i++
		case arg == "--fleet":
			opts.Fleet = true
		case arg == "--in" || strings.HasPrefix(arg, "--in="):
			v, ok := strings.CutPrefix(arg, "--in=")
			if !ok {
				var err error
				if v, err = value(); err != nil {
					return "", opts, err
				}
			}
			if !PlainName(v) {
				return "", opts, UsageError(fmt.Sprintf("--in %q is not a fleet's name", v))
			}
			opts.In = v
		case arg == "--dry-run" || arg == "-n":
			opts.DryRun = true
		case arg == "--config":
			// lmice's global flag: health passes it on to `lmice fleet
			// list`, as the Rust health read it; the others read this
			// device's own inventory.
			v, err := value()
			if err != nil {
				return "", opts, err
			}
			opts.Config = v
		case strings.HasPrefix(arg, "--config="):
			opts.Config = strings.TrimPrefix(arg, "--config=")
		case name == "" && !strings.HasPrefix(arg, "-"):
			name, opts.NameAt = arg, i
		default:
			opts.Rest = append(opts.Rest, arg)
		}
	}
	return name, opts, nil
}

// ParseExecAware is Parse, with everything after `--` of a fleet exec left
// to the command it runs (its -d, -n or -y are that command's, not lmice's).
// lmice windows run's script is its own from its first word on, -- or not,
// as the Rust lmice read it.
func ParseExecAware(args []string) (string, Options, error) {
	at := -1
	for i, a := range args {
		if a == "--" {
			at = i
			break
		}
	}
	execAt := -1
	for i := 0; i+1 < at; i++ {
		// lmice vault run/sudo's command is its own too (internal/vault), and
		// so are the words agents box gives its tool (agentsbox.go).
		if args[i] == "fleet" && args[i+1] == "exec" || args[i] == "agents" && args[i+1] == "box" {
			execAt = i
			break
		}
		if args[i] == "vault" && vaultSubExec(args[i+1:at]) {
			execAt = i
			break
		}
	}
	if script := windowsRunScript(args); script >= 0 && (at < 0 || script <= at) {
		at, execAt = script, script
	}
	if at < 0 || execAt < 0 {
		return Parse(args)
	}
	name, opts, err := Parse(args[:at])
	if err != nil {
		return name, opts, err
	}
	opts.Rest = append(opts.Rest, args[at:]...)
	return name, opts, nil
}

// windowsRunScript is where lmice windows run's script starts in args (its
// -- or its first word), or -1: lmice's own options before it (-d D, -n,
// -o json ...), every word from there on the script's. A fleet's name may
// come first (lmice FLEET windows run ...), as main's fleetWord takes it.
func windowsRunScript(args []string) int {
	valued := map[string]bool{"-d": true, "--device": true, "--config": true, "-o": true, "--format": true, "--in": true}
	words, fleet := 0, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if words == 2 {
				return i
			}
			return -1
		case valued[a]:
			i++
		case strings.HasPrefix(a, "-"):
		case words == 0 && a == "windows", words == 1 && a == "run":
			words++
		case words == 0 && !fleet:
			fleet = true
		case words == 2:
			return i
		default:
			return -1
		}
	}
	return -1
}

// vaultSubExec reports whether the words after "vault" before "--" invoke
// "run" or "sudo" (whose arguments after "--" belong to the inner command).
func vaultSubExec(words []string) bool {
	valued := map[string]bool{"-d": true, "--device": true, "--config": true, "-o": true, "--format": true, "--in": true, "--vault": true}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if valued[w] {
			i++
			continue
		}
		if strings.HasPrefix(w, "-") {
			continue
		}
		return w == "run" || w == "sudo"
	}
	return false
}

// vaultTakes are lmice vault's options that take a value.
var vaultTakes = map[string]bool{
	"--vault": true, "--site": true, "--field": true, "--url": true,
	"--method": true, "--data": true, "--auth": true, "--user": true,
	"--domain": true, "--stdin": true, "--uses": true, "--restart": true,
	"--note": true, "--key": true, "--agents-to": true, "--from": true,
	"--service": true,
}
