package vault

// `lmice vault import FILE --from proton|bitwarden|chrome|firefox`: logins
// from another password manager's CSV export into one vault (ADR 0086).
// Ported from crates/lmice/src/features/vault_import.rs.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	importSchema  = "linuxmice.vault.import.v1"
	importMaxFile = 32 << 20
)

var importFormats = []string{"proton", "bitwarden", "chrome", "firefox"}

// ImportReport is `lmice vault import`.
type ImportReport struct {
	SchemaVersion string    `json:"schema_version"`
	File          string    `json:"file"`
	From          string    `json:"from"`
	Vault         string    `json:"vault"`
	DryRun        bool      `json:"dry_run"`
	Added         []string  `json:"added"`
	Skipped       []Skipped `json:"skipped"`
	Notes         []string  `json:"notes"`
}

// Skipped is one entry not imported, with its name in the export (never a value).
type Skipped struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// mappedEntry is one mapped row before storing.
type mappedEntry struct {
	Name     string
	User     string
	Domains  []string
	Password string
	TOTP     string
	Note     string
}

type labeledEntry struct {
	Label string
	Entry mappedEntry
}

// parseCSV parses RFC 4180 CSV: comma-separated, double-quoted fields may hold
// commas, line breaks and "" for a quote. A leading UTF-8 BOM is dropped.
func parseCSV(text string) ([][]string, error) {
	text = strings.TrimPrefix(text, "\uFEFF")
	var rows [][]string
	var row []string
	var field strings.Builder
	quoted := false
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if quoted {
			if c == '"' {
				if i+1 < len(runes) && runes[i+1] == '"' {
					i++
					field.WriteRune('"')
				} else {
					quoted = false
				}
			} else {
				field.WriteRune(c)
			}
			continue
		}
		switch {
		case c == '"' && field.Len() == 0:
			quoted = true
		case c == ',':
			row = append(row, field.String())
			field.Reset()
		case c == '\r' && i+1 < len(runes) && runes[i+1] == '\n':
			// wait for '\n'
		case c == '\n' || c == '\r':
			row = append(row, field.String())
			field.Reset()
			rows = append(rows, row)
			row = nil
		default:
			field.WriteRune(c)
		}
	}
	if quoted {
		return nil, errors.New("the file ends inside a quoted field; is it a complete CSV export?")
	}
	if field.Len() > 0 || len(row) > 0 {
		row = append(row, field.String())
		rows = append(rows, row)
	}
	filtered := rows[:0]
	for _, r := range rows {
		if len(r) == 1 && strings.TrimSpace(r[0]) == "" {
			continue
		}
		filtered = append(filtered, r)
	}
	return filtered, nil
}

// importPlainName turns an entry name or site into a plain secret name:
// lowercase ASCII letters, digits, '.', '_', '-', starting with a letter or
// digit, at most 64 characters.
func importPlainName(raw string) string {
	var out strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(raw)) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' {
			out.WriteRune(c)
		} else if !strings.HasSuffix(out.String(), "-") {
			out.WriteByte('-')
		}
	}
	s := strings.TrimLeftFunc(out.String(), func(c rune) bool {
		return !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
	})
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.TrimRight(s, "-.")
}

// importHosts extracts plain web host names from a field of URLs.
func importHosts(urls string) []string {
	var out []string
	parts := strings.FieldsFunc(urls, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
	for _, u := range parts {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		rest := u
		if scheme, after, ok := strings.Cut(u, "://"); ok {
			if !strings.EqualFold(scheme, "https") && !strings.EqualFold(scheme, "http") {
				continue
			}
			rest = after
		}
		authority := rest
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			authority = rest[:i]
		}
		if i := strings.LastIndex(authority, "@"); i >= 0 {
			authority = authority[i+1:]
		}
		host, _, _ := strings.Cut(authority, ":")
		host = strings.ToLower(strings.TrimRight(host, "."))
		if rustPlain(host) && strings.Contains(host, ".") && !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	return out
}

// seedOK checks whether a TOTP seed is a base32 secret or otpauth:// link.
func seedOK(seed string) bool {
	seed = strings.TrimSpace(seed)
	secret := seed
	if link, ok := strings.CutPrefix(seed, "otpauth://"); ok {
		_, query, _ := strings.Cut(link, "?")
		secret = ""
		for _, pair := range strings.Split(query, "&") {
			if s, ok := strings.CutPrefix(pair, "secret="); ok {
				secret = s
				break
			}
		}
	}
	secret = strings.ToUpper(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '=' || r == '-' {
			return -1
		}
		return r
	}, secret))
	return secret != "" && !strings.ContainsFunc(secret, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '2' || r > '7')
	})
}

func mapImportRow(from string, header, row []string) (label string, entry mappedEntry, skipReason string) {
	get := func(col string) string {
		for i, h := range header {
			if strings.EqualFold(strings.TrimSpace(h), col) {
				if i < len(row) {
					return row[i]
				}
				return ""
			}
		}
		return ""
	}
	var kind, rawName, urls, user, password, totpSeed, note string
	switch from {
	case "proton":
		user = get("username")
		if strings.TrimSpace(user) == "" {
			user = get("email")
		}
		kind, rawName, urls, password, totpSeed, note = get("type"), get("name"), get("url"), get("password"), get("totp"), get("note")
	case "bitwarden":
		kind, rawName, urls, user, password, totpSeed, note = get("type"), get("name"), get("login_uri"), get("login_username"), get("login_password"), get("login_totp"), get("notes")
	case "chrome":
		kind, rawName, urls, user, password, note = "login", get("name"), get("url"), get("username"), get("password"), get("note")
	default: // firefox
		kind, urls, user, password = "login", get("url"), get("username"), get("password")
	}
	domains := importHosts(urls)
	title := strings.TrimSpace(rawName)
	if title == "" && len(domains) > 0 {
		title = domains[0]
	}
	label = title
	if label == "" {
		label = "(no name)"
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	if k != "login" && k != "note" && k != "1" && k != "2" && k != "" {
		return label, mappedEntry{}, fmt.Sprintf("a %s, not a login or note", k)
	}
	if password == "" && strings.TrimSpace(note) == "" {
		return label, mappedEntry{}, "no password and no note"
	}
	name := importPlainName(title)
	if name == "" {
		return label, mappedEntry{}, "no name or site to call it by"
	}
	cleanUser := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(user))
	if r := []rune(cleanUser); len(r) > 200 {
		cleanUser = string(r[:200])
	}
	return label, mappedEntry{
		Name:     name,
		User:     cleanUser,
		Domains:  domains,
		Password: password,
		TOTP:     strings.TrimSpace(totpSeed),
		Note:     note,
	}, ""
}

func mapExport(from, text string) ([]labeledEntry, []Skipped, error) {
	rows, err := parseCSV(text)
	if err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, errors.New("the file is empty")
	}
	header, body := rows[0], rows[1:]
	need := "password"
	switch from {
	case "proton":
		need = "type"
	case "bitwarden":
		need = "login_password"
	}
	hasNeed := false
	for _, h := range header {
		if strings.EqualFold(strings.TrimSpace(h), need) {
			hasNeed = true
			break
		}
	}
	if !hasNeed {
		return nil, nil, fmt.Errorf("this is not a %s CSV export (no %s column)", from, need)
	}
	taken := map[string]bool{}
	var mapped []labeledEntry
	var skipped []Skipped
	for _, row := range body {
		label, entry, reason := mapImportRow(from, header, row)
		if reason != "" {
			skipped = append(skipped, Skipped{Entry: label, Reason: reason})
			continue
		}
		base := entry.Name
		for n := 2; taken[entry.Name]; n++ {
			suffix := fmt.Sprintf("-%d", n)
			head := base
			if len(head) > 64-len(suffix) {
				head = head[:64-len(suffix)]
			}
			entry.Name = head + suffix
		}
		taken[entry.Name] = true
		mapped = append(mapped, labeledEntry{Label: label, Entry: entry})
	}
	return mapped, skipped, nil
}

// importLinux is `lmice vault import FILE --from FORMAT [--vault VAULT]`.
func (u *use) importLinux(file, from, v string, out io.Writer) error {
	if !slices.Contains(importFormats, from) {
		return fmt.Errorf("--from is one of %s", strings.Join(importFormats, ", "))
	}
	if v == "" {
		v = "personal"
	}
	if _, _, _, err := linuxSpec(v + "/import-check"); err != nil {
		return err
	}
	var raw []byte
	var err error
	if file == "-" {
		raw, err = io.ReadAll(io.LimitReader(u.in, importMaxFile+1))
		if err != nil {
			return fmt.Errorf("read the export from stdin: %w", err)
		}
		if int64(len(raw)) > importMaxFile {
			Wipe(raw)
			return errors.New("the export on stdin is larger than 32 MB; is it the CSV export?")
		}
		if !utf8.Valid(raw) {
			Wipe(raw)
			return errors.New("the export on stdin is not a text CSV file")
		}
	} else {
		info, statErr := os.Stat(file)
		if statErr != nil {
			return fmt.Errorf("%s: %w", file, statErr)
		}
		if info.Size() > importMaxFile {
			return fmt.Errorf("%s is larger than 32 MB; is it the CSV export?", file)
		}
		raw, err = os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("%s is not a text CSV file: %w", file, err)
		}
		if !utf8.Valid(raw) {
			Wipe(raw)
			return fmt.Errorf("%s is not a text CSV file", file)
		}
	}
	text := string(raw)
	Wipe(raw)
	mapped, skipped, err := mapExport(from, text)
	if err != nil {
		return err
	}
	if skipped == nil {
		skipped = []Skipped{}
	}
	report := ImportReport{
		SchemaVersion: importSchema,
		File:          file,
		From:          from,
		Vault:         v,
		DryRun:        u.opts.DryRun,
		Added:         []string{},
		Skipped:       []Skipped{},
		Notes:         []string{},
	}
	var fresh []labeledEntry
	for _, item := range mapped {
		if secret, _ := Files(v, item.Entry.Name); fileExists(secret) {
			skipped = append(skipped, Skipped{
				Entry:  item.Label,
				Reason: fmt.Sprintf("%s/%s exists already; it is never replaced", v, item.Entry.Name),
			})
		} else {
			fresh = append(fresh, item)
		}
	}
	if !u.opts.DryRun && len(fresh) > 0 {
		question := fmt.Sprintf("Add %d logins from %s to the %s vault?", len(fresh), file, v)
		if err := u.approved(question); err != nil {
			return err
		}
	}
	unreadCodes := 0
	today := time.Now().Format("2006-01-02")
	for _, item := range fresh {
		seed := item.Entry.TOTP
		if seed != "" && !seedOK(seed) {
			seed = ""
			unreadCodes++
		}
		if !u.opts.DryRun {
			p := Payload{
				Password: item.Entry.Password,
				TOTP:     seed,
				Note:     item.Entry.Note,
			}
			kind := "login"
			if item.Entry.Password == "" {
				kind = "note"
			} else if item.Entry.User == "" && len(item.Entry.Domains) == 0 {
				kind = "token"
			}
			domains := item.Entry.Domains
			if domains == nil {
				domains = []string{}
			}
			m := Meta{
				Kind:    kind,
				User:    item.Entry.User,
				Domains: domains,
				Added:   today,
				Changed: today,
				HasTOTP: seed != "",
			}
			err := linuxStore(v, item.Entry.Name, p, m)
			p.Password, p.TOTP, p.Note = "", "", ""
			if err != nil {
				skipped = append(skipped, Skipped{
					Entry:  item.Label,
					Reason: fmt.Sprintf("not written: %v", err),
				})
				continue
			}
		}
		report.Added = append(report.Added, v+"/"+item.Entry.Name)
	}
	if !u.opts.DryRun && len(report.Added) > 0 {
		recordChange(
			"vault.import",
			fmt.Sprintf("vault import --from %s --vault %s", from, v),
			fmt.Sprintf("imported %d logins from a %s export into %s", len(report.Added), from, v),
		)
	}
	if unreadCodes > 0 {
		report.Notes = append(report.Notes, fmt.Sprintf("%d one-time code seeds were not understood (not a base32 seed or otpauth:// link); those logins were imported without them", unreadCodes))
	}
	if !u.opts.DryRun && len(report.Added) > 0 {
		if file == "-" {
			report.Notes = append(report.Notes, "the export you sent on stdin holds every password in plain text: delete it on the device it is on, now that it is imported")
		} else {
			report.Notes = append(report.Notes, fmt.Sprintf("the export %s holds every password in plain text: delete it yourself now that it is imported", file))
		}
	}
	report.Skipped = skipped
	if u.opts.JSON {
		u.jsonSaid = true
		return writeRustJSON(out, report, true)
	}
	_, err = fmt.Fprint(out, textImport(report))
	return err
}

func textImport(r ImportReport) string {
	var b strings.Builder
	verb := "Added"
	if r.DryRun {
		verb = "Would add"
	}
	fmt.Fprintf(&b, "%s %d logins from %s (%s) into the %s vault\n", verb, len(r.Added), r.File, r.From, r.Vault)
	for _, name := range r.Added {
		fmt.Fprintf(&b, "  + %s\n", name)
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&b, "Skipped %d:\n", len(r.Skipped))
		for _, s := range r.Skipped {
			fmt.Fprintf(&b, "  - %s: %s\n", s.Entry, s.Reason)
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	return b.String()
}
