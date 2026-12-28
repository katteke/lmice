package main

// lmice selfhost's sign-up checks: per self-hosted app, who can make an
// account or look in without one, read the way the app itself answers it
// and never with a password. What to read is data, a component file's
// [[signups]] (ADR 0114: no product in lmice's code), for the services
// (by the services integration's ids) it names:
//
//   - page: GET PATH at the service's address, as anyone (no cookie, no
//     password; -k, its certificate may be the fleet's own). closed_text in
//     the answer, or a redirect to closed_redirect, says it is closed;
//     otherwise an answer of 200 is open.
//   - env: KEY in the environment of the running container whose name or
//     image holds `container`, or saved_key in its saved settings file
//     (`saved`, inside the container's mounts), which wins. closed is the
//     value that closes it, default the app's own when the key is unset.
//     A secret's value never leaves the device: only set or unset; another
//     value only when it is a plain word.
//
// Each check's open severity (warn or info) is the component's; closed is
// ok. The text shows every one, ok or not.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/toml"
)

// signupApp is one [[signups]] table.
type signupApp struct {
	Services  []string      `toml:"services"`
	Container string        `toml:"container"`
	Saved     string        `toml:"saved"`
	Checks    []signupCheck `toml:"check"`
}

type signupCheck struct {
	What           string `toml:"what"`
	Page           string `toml:"page"`
	ClosedText     string `toml:"closed_text"`
	ClosedRedirect string `toml:"closed_redirect"`
	Env            string `toml:"env"`
	SavedKey       string `toml:"saved_key"`
	Closed         string `toml:"closed"`
	Default        string `toml:"default"`
	Secret         bool   `toml:"secret"`
	Open           string `toml:"open"`
	Fix            string `toml:"fix"`
}

// signupApps reads every component file's [[signups]] in dir.
func signupApps(dir string) []signupApp {
	files, _ := filepath.Glob(filepath.Join(dir, "*.toml"))
	var out []signupApp
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			continue
		}
		list, _ := doc["signups"].([]any)
		for _, item := range list {
			t, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var a signupApp
			if _, err := toml.Decode(t, &a); err == nil && len(a.Services) > 0 {
				out = append(out, a)
			}
		}
	}
	return out
}

// signupAppOf is the app table for a service row, by its id.
func signupAppOf(apps []signupApp, row serviceRow) (signupApp, bool) {
	for _, a := range apps {
		for _, s := range a.Services {
			if strings.EqualFold(s, row.ID) {
				return a, true
			}
		}
	}
	return signupApp{}, false
}

// signupWord: a value that may be shown, a plain word of letters, digits,
// dots, dashes and underscores; anything else is "other".
func signupWord(v string) bool {
	if v == "" || len(v) > 32 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// signupScript asks every online row an app table names; empty when none.
// Each answer is a `signup|ID|KEY=VALUE` line.
func signupScript(apps []signupApp, rows []serviceRow) string {
	var b strings.Builder
	for _, row := range rows {
		a, ok := signupAppOf(apps, row)
		if !ok || row.State != "online" {
			continue
		}
		id := shellQuote(row.ID)
		pages, envs := false, false
		for _, c := range a.Checks {
			pages = pages || c.Page != ""
			envs = envs || c.Env != ""
		}
		if pages && row.URL == "" {
			fmt.Fprintf(&b, "echo %s\n", shellQuote("signup|"+row.ID+"|address=none"))
		}
		for i, c := range a.Checks {
			if c.Page == "" || row.URL == "" {
				continue
			}
			url := shellQuote(strings.TrimRight(row.URL, "/") + c.Page)
			fmt.Fprintf(&b, "a=$(curl -sk --max-time 8 -o /dev/null -w '%%{http_code} %%{redirect_url}' %s 2>/dev/null)\necho \"signup|\"%s\"|page%d=$a\"\n", url, id, i)
			if c.ClosedText != "" {
				fmt.Fprintf(&b, "t=$(curl -sk --max-time 8 %s 2>/dev/null | grep -ciF %s)\necho \"signup|\"%s\"|text%d=$t\"\n", url, shellQuote(c.ClosedText), id, i)
			}
		}
		if envs && a.Container != "" {
			b.WriteString(signupContainerScript(a, row.ID))
		}
	}
	return b.String()
}

// signupContainerScript reads the env checks inside the container's
// environment and saved settings, letting out only what may be shown.
func signupContainerScript(a signupApp, id string) string {
	var keys, secrets, saved, savedSecret []string
	for _, c := range a.Checks {
		if c.Env == "" {
			continue
		}
		if c.Secret {
			secrets = append(secrets, c.Env)
			if c.SavedKey != "" {
				savedSecret = append(savedSecret, c.SavedKey)
			}
		} else {
			keys = append(keys, c.Env)
			if c.SavedKey != "" {
				saved = append(saved, c.SavedKey)
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "i=%s; w=%s\n", shellQuote(id), shellQuote(a.Container))
	b.WriteString(`c=$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk -v w="$w" 'index($1, w) || index($2, w) {print $1; exit}')
if [ -z "$c" ]; then echo "signup|$i|container=none"
else
  echo "signup|$i|container=found"
  env=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$c" 2>/dev/null) || env=unreadable
  if [ "$env" = unreadable ]; then echo "signup|$i|env=unreadable"
  else
`)
	fmt.Fprintf(&b, "    printf '%%s\\n' \"$env\" | awk -F= -v i=\"$i\" -v keys=%s -v secrets=%s '\n", shellQuote(" "+strings.Join(keys, " ")+" "), shellQuote(" "+strings.Join(secrets, " ")+" "))
	b.WriteString(`      { k=$1; v=substr($0, length(k)+2) }
      index(keys, " " k " ") { if (v !~ /^[A-Za-z0-9._-]+$/ || length(v) > 32) v="other"; print "signup|" i "|env." k "=" v }
      index(secrets, " " k " ") { print "signup|" i "|env." k "=" (length(v) ? "set" : "unset") }'
  fi
`)
	if a.Saved != "" {
		fmt.Fprintf(&b, "  f=%s\n", shellQuote(a.Saved))
		b.WriteString(`  d=$(docker inspect --format '{{range .Mounts}}{{.Source}}|{{.Destination}}{{println}}{{end}}' "$c" 2>/dev/null | awk -F'|' -v f="$f" 'f == $2 || index(f, $2 "/") == 1 {print $1 substr(f, length($2)+1); exit}')
  if [ -n "$d" ] && [ -e "$d" ]; then
    if [ -r "$d" ]; then
      echo "signup|$i|saved=read"
`)
		for _, k := range saved {
			fmt.Fprintf(&b, "      v=$(grep -o '\"%s\"[[:space:]]*:[[:space:]]*[A-Za-z0-9._\"-]*' \"$d\" | sed 's/.*:[[:space:]]*//; s/\"//g' | head -n1)\n", k)
			fmt.Fprintf(&b, "      [ -n \"$v\" ] && echo \"signup|$i|saved.%s=$(printf '%%s' \"$v\" | cut -c1-32)\"\n", k)
		}
		for _, k := range savedSecret {
			fmt.Fprintf(&b, "      grep -q '\"%s\"[[:space:]]*:[[:space:]]*\"[^\"]' \"$d\" && echo \"signup|$i|saved.%s=set\"\n", k, k)
		}
		b.WriteString(`    else echo "signup|$i|saved=unreadable"; fi
  fi
`)
	}
	b.WriteString("fi\n")
	return b.String()
}

// signupJudge turns one app's answers into its checks.
func signupJudge(a signupApp, row serviceRow, v map[string]string) []DoctorCheck {
	name := "signups " + row.ID
	say := func(sev, msg string) DoctorCheck { return DoctorCheck{Severity: sev, Check: name, Message: msg} }
	openSev := func(c signupCheck) string {
		if c.Open == "info" {
			return "info"
		}
		return "warn"
	}
	withFix := func(msg string, c signupCheck) string {
		if c.Fix == "" {
			return msg
		}
		return msg + "; " + c.Fix
	}
	var out []DoctorCheck
	if v["address"] == "none" {
		out = append(out, say("info", "no address known, so its pages were not read"))
	}
	switch {
	case v["container"] == "none":
		out = append(out, say("info", "no running container found to read its settings from"))
	case v["env"] == "unreadable":
		out = append(out, say("info", "its container's settings cannot be read here (docker inspect refused)"))
	}
	for i, c := range a.Checks {
		switch {
		case c.Page != "":
			answer, ok := v[fmt.Sprintf("page%d", i)]
			if !ok {
				continue
			}
			code, to, _ := strings.Cut(answer, " ")
			switch {
			case code == "" || code == "000":
				out = append(out, say("info", fmt.Sprintf("%s: %s did not answer from the device", c.What, c.Page)))
			case c.ClosedText != "" && v[fmt.Sprintf("text%d", i)] != "" && v[fmt.Sprintf("text%d", i)] != "0":
				out = append(out, say("ok", fmt.Sprintf("%s off (%s: %s)", c.What, c.Page, c.ClosedText)))
			case c.ClosedRedirect != "" && strings.HasPrefix(code, "3") && strings.Contains(to, c.ClosedRedirect):
				out = append(out, say("ok", fmt.Sprintf("%s needs an account (%s sends a visitor to %s)", c.What, c.Page, c.ClosedRedirect)))
			case code == "200":
				out = append(out, say(openSev(c), withFix(fmt.Sprintf("%s OPEN: anyone who reaches %s gets %s without an account", c.What, row.URL, c.Page), c)))
			default:
				out = append(out, say("info", fmt.Sprintf("%s: %s answered %s", c.What, c.Page, answer)))
			}
		case c.Env != "" && v["container"] == "found" && v["env"] != "unreadable":
			saved := ""
			if c.SavedKey != "" {
				saved = v["saved."+c.SavedKey]
			}
			value, from := v["env."+c.Env], c.Env
			if saved != "" {
				value, from = saved, "saved "+c.SavedKey
			}
			unreadable := v["saved"] == "unreadable" && c.SavedKey != ""
			if c.Secret {
				switch {
				case value == "set":
					out = append(out, say(openSev(c), fmt.Sprintf("%s on: %s is set (its value is not read)", c.What, from)))
				case unreadable:
					out = append(out, say("info", fmt.Sprintf("%s: %s unset in its environment, its saved settings (%s) not readable here", c.What, c.Env, a.Saved)))
				default:
					out = append(out, say("ok", fmt.Sprintf("%s off (%s unset)", c.What, c.Env)))
				}
				continue
			}
			shown := from + "=" + value
			if value == "" {
				value, shown = c.Default, c.Env+" unset, the app's default is "+c.Default
			}
			switch {
			case value == c.Closed && c.Closed != "":
				out = append(out, say("ok", fmt.Sprintf("%s off (%s)", c.What, shown)))
			case value == "":
				out = append(out, say("info", fmt.Sprintf("%s: %s unset", c.What, c.Env)))
			default:
				out = append(out, say(openSev(c), withFix(fmt.Sprintf("%s ON (%s)", c.What, shown), c)))
			}
			if unreadable && saved == "" {
				out = append(out, say("info", fmt.Sprintf("%s: its saved settings (%s), which win over the environment, are not readable here", c.What, a.Saved)))
			}
		}
	}
	return out
}

// signupChecks reads the script's `signup|ID|KEY=VALUE` lines and judges
// each row an app table names that answered.
func signupChecks(apps []signupApp, rows []serviceRow, output string) []DoctorCheck {
	values := map[string]map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
		if len(parts) != 3 || parts[0] != "signup" {
			continue
		}
		key, value, ok := strings.Cut(parts[2], "=")
		if !ok {
			continue
		}
		if values[parts[1]] == nil {
			values[parts[1]] = map[string]string{}
		}
		values[parts[1]][key] = value
	}
	var out []DoctorCheck
	for _, row := range rows {
		a, ok := signupAppOf(apps, row)
		if v, answered := values[row.ID]; ok && answered {
			out = append(out, signupJudge(a, row, v)...)
		}
	}
	return out
}
