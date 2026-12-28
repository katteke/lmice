package main

// lmice processes: what uses this PC's CPU now, and what each of those
// processes is: its program file, what that file says of itself, who
// signed it, the Store package it came in, the services running in it and
// the process that started it. Read without opening any process, so a
// standard account reads Windows' own (SYSTEM) processes too.

import (
	"debug/pe"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const processesSchema = "linuxmice.processes.v1"

// procRow is one process in the sample: Busy is its percent of the whole
// PC (every core) over the sample.
type procRow struct {
	PID, Parent, Session uint32
	Name                 string
	Busy                 float64
	PrivateBytes         uint64
}

// ProcessFile is what a program file says of itself.
type ProcessFile struct {
	Description string `json:"description,omitempty"`
	Company     string `json:"company,omitempty"`
	Version     string `json:"version,omitempty"`
	Signer      string `json:"signer,omitempty"`
	// Signature: embedded, catalog (signed in a catalog of Windows'),
	// not signed, not valid (0x...), not read.
	Signature string `json:"signature,omitempty"`
}

// ProcessPackage is the Windows app package a program file came in.
type ProcessPackage struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	PublisherID string `json:"publisher_id"`
	Display     string `json:"display_name,omitempty"`
	Publisher   string `json:"publisher,omitempty"`
}

// ProcessStarter is the process that started one, as far as it still runs.
type ProcessStarter struct {
	Name     string   `json:"name"`
	PID      uint32   `json:"pid"`
	Services []string `json:"services,omitempty"`
}

type ProcessInfo struct {
	Name     string  `json:"name"`
	PID      uint32  `json:"pid"`
	CPU      float64 `json:"cpu_percent"`
	MemoryMB float64 `json:"memory_mb"`
	Session  uint32  `json:"session"`
	// Account: the account it runs as (DOMAIN\NAME), "" when this account
	// may not read it (another account's process).
	Account   string          `json:"account,omitempty"`
	Path      string          `json:"path,omitempty"`
	File      ProcessFile     `json:"file"`
	Package   *ProcessPackage `json:"package,omitempty"`
	Services  []string        `json:"services,omitempty"`
	StartedBy *ProcessStarter `json:"started_by,omitempty"`
}

type ProcessesReport struct {
	Schema    string        `json:"schema_version"`
	Device    string        `json:"device"`
	Cores     int           `json:"cores"`
	SampledMS int64         `json:"sampled_ms"`
	Processes []ProcessInfo `json:"processes"`
}

// The readers; a test replaces them.
var (
	processSample   = readProcessSample
	processImage    = readProcessImage
	processFile     = readProcessFile
	processServices = readProcessServices
	processManifest = os.ReadFile
	processAccount  = readProcessAccount
	processWait     = time.Second
)

// cmdProcesses is `lmice processes` in the command table (main.go): its help and how it runs.
var cmdProcesses = Command{
	Name:       "processes",
	About:      "What uses this Windows PC's CPU now and what each of those processes is: over one second, the busiest (percent of the whole PC, every core) with their memory, each with its program file, what that file says of itself (description, company, version), who signed it (embedded or in a catalog of Windows', checked offline), the app package it came in, the services running in it, the process that started it and that one's services, and whether it runs in Windows' services session; NAME or PID for every process of that name, or that one. Read without opening a process, so Windows' own processes of SYSTEM are read from a standard account too",
	Example:    "lmice processes; lmice processes WorkloadsSessionHost; lmice processes 1516; lmice processes --top 20 -o json; lmice processes --agents; lmice processes --keep 4242 --why \"the window script\" -y; lmice processes --keep-off 4242 -y",
	Data:       dataShows,
	words:      true,
	options:    "Options: -o json; NAME (with or without .exe) or PID; --top N (1 to 100, default 10); --agents (this account's processes a coding agent's shell started, how long each has run and whether its agent still runs; one over 12 hours, or over 4 once its agent no longer runs, is marked with the command that stops it); --keep PID [--why TEXT], first (keep one of those running, not a coding agent itself: Attention lists it as kept, info, until it ends; one that spins a core or a runaway still warns); --keep-off PID; -n, -y\n",
	run:        runProcesses,
	ownMachine: true,
	// --keep and --keep-off change lmice's list of kept processes.
	Changes: true,
	Systems: []string{"windows"},
}

func runProcesses(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		return cli.UsageError("lmice processes reads a Windows PC, on lmice.exe there; on Linux, lmice health names the busiest processes")
	}
	// --keep and --keep-off come first, so a reason (--why) that reads
	// like another option is still the reason.
	if len(opts.Rest) > 0 && (opts.Rest[0] == "--keep" || opts.Rest[0] == "--keep-off") {
		return runProcessesKeep(opts, out)
	}
	if slices.Contains(opts.Rest, "--keep") || slices.Contains(opts.Rest, "--keep-off") {
		return cli.UsageError("--keep and --keep-off come first: lmice processes --keep PID [--why TEXT] -y, or --keep-off PID -y")
	}
	if slices.Contains(opts.Rest, "--agents") {
		return runProcessesAgents(opts, out)
	}
	top, want, err := parseProcessesArgs(opts.Rest)
	if err != nil {
		return err
	}
	rows, cores, err := processSample(processWait)
	if err != nil {
		return err
	}
	picked := pickProcesses(rows, want, top, os.Getpid())
	if want != "" && len(picked) == 0 {
		return fmt.Errorf("no process %s runs on this PC now", want)
	}
	byPID := map[uint32]procRow{}
	for _, r := range rows {
		byPID[r.PID] = r
	}
	services := processServices()
	report := ProcessesReport{Schema: processesSchema, Device: platform.DeviceName(""), Cores: cores, SampledMS: processWait.Milliseconds()}
	files := map[string]ProcessFile{}
	for _, r := range picked {
		p := ProcessInfo{Name: r.Name, PID: r.PID, CPU: round1(r.Busy), MemoryMB: round1(float64(r.PrivateBytes) / (1 << 20)), Session: r.Session, Services: services[r.PID]}
		p.Account = processAccount(r.PID)
		p.Path = processImage(r.PID)
		if p.Path != "" {
			f, ok := files[p.Path]
			if !ok {
				f = processFile(p.Path)
				files[p.Path] = f
			}
			p.File = f
			p.Package = packageOf(p.Path, processManifest)
		}
		// A parent id may be reused by a newer process: one that started
		// after this one cannot be its parent, so only a running one with
		// the id is named, and the sample cannot tell more.
		if s, ok := byPID[r.Parent]; ok && r.Parent != 0 {
			p.StartedBy = &ProcessStarter{Name: s.Name, PID: s.PID, Services: services[s.PID]}
		}
		report.Processes = append(report.Processes, p)
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	fmt.Fprint(out, processesText(report, want))
	return nil
}

func parseProcessesArgs(rest []string) (top int, want string, err error) {
	top = 10
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; {
		case a == "--top":
			if i+1 >= len(rest) {
				return 0, "", cli.UsageError("--top takes a number")
			}
			i++
			n, convErr := strconv.Atoi(rest[i])
			if convErr != nil || n < 1 || n > 100 {
				return 0, "", cli.UsageError("--top takes a number from 1 to 100")
			}
			top = n
		case strings.HasPrefix(a, "-"):
			return 0, "", cli.UsageError("lmice processes does not take " + a + "; it takes NAME or PID and --top N")
		case want != "":
			return 0, "", cli.UsageError("lmice processes takes one NAME or PID")
		default:
			want = a
		}
	}
	return top, want, nil
}

// pickProcesses: the one PID, every process of the name (with or without
// .exe, any case), or the busiest top; lmice's own process and the idle
// count left out. Busiest first.
func pickProcesses(rows []procRow, want string, top, self int) []procRow {
	var out []procRow
	pid, isPID := strconv.ParseUint(want, 10, 32)
	name := strings.TrimSuffix(strings.ToLower(want), ".exe")
	for _, r := range rows {
		switch {
		case want == "" && (r.PID == 0 || int(r.PID) == self):
			continue
		case want == "":
		case isPID == nil && uint64(r.PID) == pid:
		case isPID != nil && strings.TrimSuffix(strings.ToLower(r.Name), ".exe") == name:
		default:
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Busy != out[j].Busy {
			return out[i].Busy > out[j].Busy
		}
		return out[i].PrivateBytes > out[j].PrivateBytes
	})
	if want == "" && len(out) > top {
		out = out[:top]
	}
	return out
}

// packageName is a package folder's name: NAME_VERSION_ARCH_RESOURCE_PUBLISHERID.
var packageName = regexp.MustCompile(`^([^_]+)_([0-9.]+)_[^_]*_[^_]*_([a-z0-9]{13})$`)

// packageOf: the app package a file under WindowsApps came in, and what
// its AppxManifest.xml says of it.
func packageOf(path string, read func(string) ([]byte, error)) *ProcessPackage {
	parts := strings.Split(path, `\`)
	for i := 0; i+1 < len(parts); i++ {
		if !strings.EqualFold(parts[i], "WindowsApps") {
			continue
		}
		m := packageName.FindStringSubmatch(parts[i+1])
		if m == nil {
			return nil
		}
		pkg := &ProcessPackage{Name: m[1], Version: m[2], PublisherID: m[3]}
		if data, err := read(strings.Join(parts[:i+2], `\`) + `\AppxManifest.xml`); err == nil {
			pkg.Display = xmlText(string(data), "DisplayName")
			pkg.Publisher = xmlText(string(data), "PublisherDisplayName")
		}
		return pkg
	}
	return nil
}

// xmlText is the text of the first <TAG>...</TAG>.
func xmlText(doc, tag string) string {
	m := regexp.MustCompile(`<` + tag + `>([^<]*)</` + tag + `>`).FindStringSubmatch(doc)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func processesText(r ProcessesReport, want string) string {
	var b strings.Builder
	if want == "" {
		fmt.Fprintf(&b, "%s: the busiest processes over %s (percent of the whole PC, %d cores)\n", r.Device, time.Duration(r.SampledMS)*time.Millisecond, r.Cores)
	} else {
		fmt.Fprintf(&b, "%s: %s (percent of the whole PC over %s, %d cores)\n", r.Device, want, time.Duration(r.SampledMS)*time.Millisecond, r.Cores)
	}
	first := map[string]uint32{}
	for _, p := range r.Processes {
		fmt.Fprintf(&b, "  %s (%d)  %.1f%%  %.0f MB\n", p.Name, p.PID, p.CPU, p.MemoryMB)
		lines := processLines(p)
		if pid, ok := first[p.Path]; ok && p.Path != "" {
			// A program's facts once, at its first process.
			lines = append([]string{fmt.Sprintf("file     the same program as %d", pid)}, processRunLines(p)...)
		} else if p.Path != "" {
			first[p.Path] = p.PID
		}
		for _, l := range lines {
			b.WriteString("      " + l + "\n")
		}
	}
	return b.String()
}

// processLines say what one process is, a fact a line.
func processLines(p ProcessInfo) []string {
	var lines []string
	if p.Path == "" {
		lines = append(lines, "file     none to read: a part of Windows' kernel, or it ended")
	} else {
		lines = append(lines, "file     "+p.Path)
	}
	if what := joinNonEmpty(", ", p.File.Description, p.File.Company, p.File.Version); what != "" {
		lines = append(lines, "what     "+what)
	}
	if p.Path != "" {
		switch s := p.File.Signature; {
		case p.File.Signer != "":
			lines = append(lines, "signed   "+p.File.Signer+" ("+s+")")
		case p.Package != nil && s == "not signed":
			lines = append(lines, "signed   not the file itself; it came in an app package, which is signed as a whole")
		case s != "":
			lines = append(lines, "signed   "+s)
		}
	}
	if pkg := p.Package; pkg != nil {
		lines = append(lines, "package  "+joinNonEmpty(" ", pkg.Name, pkg.Version)+packageBy(pkg))
	}
	return append(lines, processRunLines(p)...)
}

// processRunLines: what runs in the process, what started it, its session.
func processRunLines(p ProcessInfo) []string {
	var lines []string
	if len(p.Services) > 0 {
		lines = append(lines, "services "+strings.Join(p.Services, ", "))
	}
	if s := p.StartedBy; s != nil {
		line := fmt.Sprintf("started  by %s (%d)", s.Name, s.PID)
		if len(s.Services) > 0 {
			line += ", which runs " + strings.Join(s.Services, ", ")
		}
		lines = append(lines, line)
	}
	// Who it runs as is the account's to say, not the session's: session 0
	// has no desktop, and a program started over SSH or by a scheduled
	// task runs there as a person's account.
	switch {
	case p.Session != 0:
		lines = append(lines, fmt.Sprintf("session  %d, a signed-in person's desktop", p.Session))
	case p.Account == "":
		lines = append(lines, "session  0, without a desktop: a service, or a program started over SSH or by a scheduled task")
	case serviceAccount(p.Account):
		lines = append(lines, "session  0, Windows' services: it runs as a service account")
	default:
		lines = append(lines, "session  0, without a desktop: a person's account started it over SSH or by a scheduled task")
	}
	if p.Account != "" {
		lines = append(lines, "account  "+p.Account)
	} else {
		lines = append(lines, "account  not read: another account's process, which this account may not open")
	}
	return lines
}

// serviceAccount: Windows' own accounts for services (SYSTEM, LOCAL
// SERVICE, NETWORK SERVICE, a service's own NT SERVICE\NAME and the like).
func serviceAccount(account string) bool {
	domain, name, _ := strings.Cut(strings.ToUpper(account), `\`)
	switch domain {
	case "NT AUTHORITY":
		return name == "SYSTEM" || name == "LOCAL SERVICE" || name == "NETWORK SERVICE"
	case "NT SERVICE", "FONT DRIVER HOST", "WINDOW MANAGER", "IIS APPPOOL":
		return true
	}
	return false
}

func packageBy(p *ProcessPackage) string {
	switch {
	case p.Publisher != "":
		return ", of " + p.Publisher + " (publisher id " + p.PublisherID + ")"
	default:
		return ", publisher id " + p.PublisherID
	}
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	seen := map[string]bool{}
	for _, p := range parts {
		if p != "" && !seen[p] {
			kept = append(kept, p)
			seen[p] = true
		}
	}
	return strings.Join(kept, sep)
}

// peSigned: whether a program file carries a signature of its own (its
// certificate table, the PE security directory, is not empty).
func peSigned(path string) bool {
	f, err := pe.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	const security = 4 // IMAGE_DIRECTORY_ENTRY_SECURITY
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		return h.NumberOfRvaAndSizes > security && h.DataDirectory[security].Size > 0
	case *pe.OptionalHeader32:
		return h.NumberOfRvaAndSizes > security && h.DataDirectory[security].Size > 0
	}
	return false
}
