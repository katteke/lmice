// The one bridge between LinuxMice and the products it integrates (ADR 0114).
// An integration is a data file, components/NAME.toml, whose [bridge] table
// says how LinuxMice reaches the product on a device:
//
//   - command, and the arguments that make it answer in JSON (json; its own
//     text view in the field text, its result under result when it answers in
//     an envelope);
//   - words: the LinuxMice words it answers (`lmice WORD ARGS` runs
//     `COMMAND RUN... ARGS` on the devices asked) and what each needs from the
//     fleet: this device's settings for the others (share), the fleet's SSH
//     (reach), a nightly timer (nightly);
//   - capabilities: what LinuxMice features ask for by name, never by the
//     product's name;
//   - health, install, update and the tool recipes that put it on a device.
//
// This module names no integrated product: products live in components/ as data.
package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	bridgeOutputLimit = 8 * 1024 * 1024
	bridgeMissingMark = "lmice-bridge=missing"
	bridgeDisabledMrk = "lmice-bridge=disabled"
	bridgeOldMark     = "lmice-bridge=old"
	bridgeAnswersMark = "lmice-bridge=ok"
	bridgeKeptDir     = ".cache/linuxmice/asked"
)

// bridgeSide is where a bridge call runs: on the device, on the Windows side
// of a WSL device, or on a native Windows PC.
type bridgeSide int

const (
	bridgeSideDevice bridgeSide = iota
	bridgeSideWindows
	bridgeSidePc
)

// bridgeProduct is one integrated product read from components/ID.toml.
type bridgeProduct struct {
	ID       string
	Name     string
	Provides []string
	Bridge   bridgeSpec
}

// bridgeSpec is a component file's [bridge] table.
type bridgeSpec struct {
	SpokenNames     []string                      `toml:"spoken_names"`
	Command         string                        `toml:"command"`
	JSON            []string                      `toml:"json"`
	Text            *string                       `toml:"text"`
	Result          *string                       `toml:"result"`
	UsageExit       int                           `toml:"usage_exit"`
	Windows         bool                          `toml:"windows"`
	Off             string                        `toml:"off"`
	Install         string                        `toml:"install"`
	InstallWindows  *string                       `toml:"install_windows"`
	Update          string                        `toml:"update"`
	Setup           string                        `toml:"setup"`
	Health          []string                      `toml:"health"`
	DetailLine      *string                       `toml:"detail_line"`
	BrokenWhen      *string                       `toml:"broken_when"`
	Repair          string                        `toml:"repair"`
	Config          []string                      `toml:"config"`
	Purpose         string                        `toml:"purpose"`
	Agent           string                        `toml:"agent"`
	HookMark        *string                       `toml:"hook_mark"`
	WindowsSetting  *componentWindowsSettingShape `toml:"windows_setting"`
	BackupData      [][]string                    `toml:"backup_data"`
	State           *string                       `toml:"state"`
	Code            *string                       `toml:"code"`
	BackupRecipient *string                       `toml:"backup_recipient"`
	Rebuild         *componentRebuildShape        `toml:"rebuild"`
	Copies          *componentCopiesShape         `toml:"copies"`
	Module          *string                       `toml:"module"`
	Capabilities    map[string][]string           `toml:"capabilities"`
	Words           map[string]bridgeWordDef      `toml:"words"`
	Tool            []any                         `toml:"tool"`
	AppTab          any                           `toml:"app_tab"`
}

// bridgeWordDef is one LinuxMice word an integration answers ([bridge.words.WORD]).
type bridgeWordDef struct {
	Run      []string       `toml:"run"`
	Provides *string        `toml:"provides"`
	About    string         `toml:"about"`
	Example  string         `toml:"example"`
	Fleet    bool           `toml:"fleet"`
	Timeout  uint64         `toml:"timeout"`
	Changes  []string       `toml:"changes"`
	Logged   []string       `toml:"logged"`
	Here     []string       `toml:"here"`
	Data     string         `toml:"data"`
	Moves    []string       `toml:"moves"`
	Share    *bridgeShare   `toml:"share"`
	Reach    *bridgeReach   `toml:"reach"`
	Nightly  *bridgeNightly `toml:"nightly"`
	Findings bool           `toml:"findings"`
	Role     *string        `toml:"role"`
}

type bridgeShare struct {
	From     []string `toml:"from"`
	Field    string   `toml:"field"`
	Flag     []string `toml:"flag"`
	Subwords []string `toml:"for"`
}

type bridgeReach struct {
	Subwords []string `toml:"for"`
	Rsh      string   `toml:"rsh"`
	Host     string   `toml:"host"`
	Bwlimit  string   `toml:"bwlimit"`
	Pack     *string  `toml:"pack"`
}

type bridgeNightly struct {
	Run   []string `toml:"run"`
	At    string   `toml:"at"`
	About string   `toml:"about"`
}

// bridgeWordEntry pairs a word name with its product and definition.
type bridgeWordEntry struct {
	Name    string
	Product *bridgeProduct
	Word    *bridgeWordDef
}

// bridgePlainName is a valid component id, command name, or word name.
func bridgePlainName(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
		if !ok {
			return false
		}
	}
	return true
}

// bridgeParseProduct parses one component file into a bridgeProduct.
// Returns (nil, nil) when the component declares no [bridge] table.
func bridgeParseProduct(id, source string) (*bridgeProduct, error) {
	doc, err := toml.Parse(source)
	if err != nil {
		return nil, fmt.Errorf("components/%s.toml: %v", id, err)
	}
	if why := componentShapeError(doc); why != "" {
		return nil, fmt.Errorf("components/%s.toml: %s", id, why)
	}
	table, ok := doc["bridge"].(map[string]any)
	if !ok {
		return nil, nil
	}
	spec := bridgeSpec{UsageExit: 2}
	if _, err := toml.Decode(table, &spec); err != nil {
		return nil, fmt.Errorf("components/%s.toml: [bridge] %v", id, err)
	}
	if !bridgePlainName(id) || !bridgePlainName(spec.Command) {
		return nil, fmt.Errorf("components/%s.toml: [bridge] command %q is not a plain name", id, spec.Command)
	}
	var hasHealth bool
	if healthMap, ok := doc["health"].(map[string]any); ok {
		c := integrationCheck{}
		c.HTTP.ExpectedStatus = 200
		if _, err := toml.Decode(healthMap, &c); err != nil {
			return nil, fmt.Errorf("components/%s.toml: [health] %v", id, err)
		}
		if why := c.invalid(); why != "" {
			return nil, fmt.Errorf("components/%s.toml: [health] %s", id, why)
		}
		if c.Kind != "none" {
			hasHealth = true
		}
	}
	if hasHealth && len(spec.Health) > 0 {
		return nil, fmt.Errorf("components/%s.toml: [bridge] health is read only when [health] kind is none; keep one of the two", id)
	}
	var provides []string
	if caps, ok := doc["capabilities"].(map[string]any); ok {
		if raw, ok := caps["provides"].([]any); ok {
			for _, item := range raw {
				if s, ok := item.(string); ok {
					provides = append(provides, s)
				}
			}
		}
	}
	for capName := range spec.Capabilities {
		if !slices.Contains(provides, capName) {
			return nil, fmt.Errorf("components/%s.toml: [bridge] capability %s needs a line in capabilities.provides", id, capName)
		}
	}
	for name, w := range spec.Words {
		if w.Timeout == 0 {
			w.Timeout = 120
			spec.Words[name] = w
		}
		if !bridgePlainName(name) || spec.Text == nil {
			return nil, fmt.Errorf("components/%s.toml: [bridge] word %s needs a plain name and the product's text field", id, name)
		}
		if w.Provides != nil && !slices.Contains(provides, *w.Provides) {
			return nil, fmt.Errorf("components/%s.toml: [bridge] word %s provides what capabilities.provides does not list", id, name)
		}
	}
	displayName, _ := doc["display_name"].(string)
	return &bridgeProduct{
		ID:       id,
		Name:     displayName,
		Provides: provides,
		Bridge:   spec,
	}, nil
}

// bridgeProducts returns every integration in components/, in bridge order
// (this build's, then the owner's own replacing any built-in of the same name).
// A variable so tests can supply fake products.
var bridgeProducts = func() []bridgeProduct {
	var out []bridgeProduct
	for _, path := range toolComponentFiles() {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		id := strings.TrimSuffix(filepath.Base(path), ".toml")
		p, err := bridgeParseProduct(id, string(raw))
		if err != nil {
			fmt.Fprintln(os.Stderr, "lmice:", err)
			continue
		}
		if p != nil {
			out = append(out, *p)
		}
	}
	return out
}

// bridgeProductByID returns the integration whose component file is ID.toml.
func bridgeProductByID(id string) (*bridgeProduct, bool) {
	for _, p := range bridgeProducts() {
		if p.ID == id {
			cp := p
			return &cp, true
		}
	}
	return nil, false
}

// bridgeWord returns the product and definition when an integration answers name.
func bridgeWord(name string) (*bridgeProduct, *bridgeWordDef, bool) {
	for _, p := range bridgeProducts() {
		if w, ok := p.Bridge.Words[name]; ok {
			cp := p
			cw := w
			return &cp, &cw, true
		}
	}
	return nil, nil, false
}

// bridgeWords returns every word the integrations answer, sorted by word name
// within each product (matching Rust's BTreeMap order).
func bridgeWords() []bridgeWordEntry {
	var out []bridgeWordEntry
	for _, p := range bridgeProducts() {
		cp := p
		names := make([]string, 0, len(cp.Bridge.Words))
		for name := range cp.Bridge.Words {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			cw := cp.Bridge.Words[name]
			out = append(out, bridgeWordEntry{Name: name, Product: &cp, Word: &cw})
		}
	}
	return out
}

// bridgeProvider returns who answers capability: the product, its words, and
// the LinuxMice word that is it ("" if none).
func bridgeProvider(capability string) (*bridgeProduct, []string, string, bool) {
	for _, p := range bridgeProducts() {
		cp := p
		if words, ok := cp.Bridge.Capabilities[capability]; ok {
			return &cp, slices.Clone(words), "", true
		}
		names := make([]string, 0, len(cp.Bridge.Words))
		for name := range cp.Bridge.Words {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			w := cp.Bridge.Words[name]
			if w.Provides != nil && *w.Provides == capability {
				return &cp, slices.Clone(w.Run), name, true
			}
		}
	}
	return nil, nil, "", false
}

// bridgeCapability returns the product answering capability and its words.
func bridgeCapability(capability string) (*bridgeProduct, []string, bool) {
	p, words, _, ok := bridgeProvider(capability)
	return p, words, ok
}

// bridgeProviderOf returns the product answering capability.
func bridgeProviderOf(capability string) (*bridgeProduct, bool) {
	p, _, _, ok := bridgeProvider(capability)
	return p, ok
}

// bridgeWordFor returns the LinuxMice word that provides capability.
func bridgeWordFor(capability string) (string, bool) {
	_, _, word, ok := bridgeProvider(capability)
	return word, ok && word != ""
}

// bridgeCommandLine returns the command and joined words for a capability.
func bridgeCommandLine(capability string) (string, string, bool) {
	p, words, _, ok := bridgeProvider(capability)
	if !ok {
		return "", "", false
	}
	return p.Bridge.Command, strings.Join(words, " "), true
}

// bridgeMissing returns what is off on device without product and how to install it.
func bridgeMissing(product *bridgeProduct, device string) string {
	return bridgeOffText(product, device, bridgeSideDevice, bridgeWhyMissing, "")
}

// bridgeCapabilityNames returns every capability declared by all components.
func bridgeCapabilityNames() []string {
	var out []string
	for _, p := range bridgeProducts() {
		for c := range p.Bridge.Capabilities {
			out = append(out, c)
		}
		for _, w := range p.Bridge.Words {
			if w.Provides != nil {
				out = append(out, *w.Provides)
			}
		}
	}
	slices.Sort(out)
	return out
}

// bridgeCapabilitiesData mirrors Rust's data_boundary::CAPABILITIES table.
var bridgeCapabilitiesData = []struct {
	prefix string
	data   string
}{
	{"git.", dataShows},
	{"git.rules.check", dataMachine},
	{"git.carry.", dataMoves},
	{"services.", dataShows},
	{"services.start", dataMachine},
	{"services.stop", dataMachine},
	{"services.restart", dataMachine},
	{"files.junk", dataShows},
	{"desktop.serve", dataShows},
	{"identity.", dataSettings},
	{"identity.access", dataMachine},
	{"terminal.", dataShows},
	{"display.shells", dataShows},
	{"agents.desktop.", dataSettings},
	{"agents.desktop.probe", dataMachine},
	{"agents.desktop.mcp", dataMachine},
	{"agents.desktop.profiles", dataMachine},
	{"agents.park", dataSettings},
	{"agents.skills", dataSettings},
	{"agents.quiz", dataMachine},
	{"agents.conversations", dataMachine},
	{"privacy.", dataMachine},
	{"egress.", dataMachine},
	{"router.", dataMachine},
	{"vault.files.", dataShows},
}

// bridgeCapabilityClass returns what asking capability does with data, or ""
// when no prefix covers it.
func bridgeCapabilityClass(capability string) string {
	bestLen, best := -1, ""
	for _, entry := range bridgeCapabilitiesData {
		if strings.HasPrefix(capability, entry.prefix) && len(entry.prefix) > bestLen {
			bestLen, best = len(entry.prefix), entry.data
		}
	}
	return best
}

// bridgeDeviceStays reports whether device keeps its data local (data = "local").
func bridgeDeviceStays(device, config string) bool {
	this := platform.DeviceName("")
	if device == this && (dataMarkedHere() || os.Getenv(linkVar) != "") {
		return true
	}
	if _, machines, err := loadMachinesFrom(config); err == nil {
		for _, m := range machines {
			if m.ID == device && m.Data == dataLocal {
				return true
			}
		}
	}
	return false
}

// bridgeCapabilityCheck refuses asking a capability that would show or move
// the data of a device marked data = "local".
func bridgeCapabilityCheck(device string, here bool, capability, config string) error {
	data := cmp.Or(bridgeCapabilityClass(capability), dataMachine)
	if data == dataMachine || data == dataSettings || !bridgeDeviceStays(device, config) {
		return nil
	}
	if here && data == dataShows && !overSSH() {
		return nil
	}
	cmd := runningName
	if cmd == "" {
		cmd = capability
	}
	return errors.New(dataRefusal(data, cmd, device, here && data == dataShows))
}

// bridgeWordRisk returns the risk ("read", "logged", "change") of a bridged word.
func bridgeWordRisk(words []string) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	_, w, ok := bridgeWord(words[0])
	if !ok {
		return "", false
	}
	rest := words[1:]
	has := func(list []string) bool {
		for _, rw := range rest {
			if slices.Contains(list, rw) {
				return true
			}
		}
		return false
	}
	schedule := w.Nightly != nil && len(rest) > 0 && rest[0] == "schedule"
	switch {
	case schedule || has(w.Changes):
		return "change", true
	case has(w.Logged):
		return "logged", true
	default:
		return "read", true
	}
}

// bridgeWordData returns what a bridged word does with data (machine, settings,
// shows, moves).
func bridgeWordData(words []string) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	_, w, ok := bridgeWord(words[0])
	if !ok {
		return "", false
	}
	rest := words[1:]
	if len(rest) >= 2 && rest[0] == "schedule" && rest[1] == "off" {
		return dataSettings, true
	}
	moves := func(list []string) bool {
		for _, item := range list {
			if slices.Contains(w.Moves, item) {
				return true
			}
		}
		return false
	}
	if len(rest) > 0 && rest[0] == "schedule" && w.Nightly != nil && moves(w.Nightly.Run) {
		return dataMoves, true
	}
	if moves(rest) {
		return dataMoves, true
	}
	return w.Data, true
}

// bridgeAnswerResult is what a bridged product answered.
type bridgeAnswerResult struct {
	JSON  any    `json:"json"`
	Text  string `json:"text"`
	Code  int    `json:"code"`
	Error string `json:"error,omitempty"`
}

// bridgeRefusedKind distinguishes why a bridged call produced no answer.
type bridgeRefusedKind int

const (
	bridgeRefusedOff bridgeRefusedKind = iota
	bridgeRefusedUnreachable
	bridgeRefusedFailed
)

// bridgeRefused is why a device gave no answer to a bridge call.
type bridgeRefused struct {
	Kind   bridgeRefusedKind
	Status string
	Detail string
	Code   int
}

func (r *bridgeRefused) Error() string {
	return r.Detail
}

func (r *bridgeRefused) statusDetail() (string, string) {
	switch r.Kind {
	case bridgeRefusedOff:
		return "off", r.Detail
	case bridgeRefusedUnreachable:
		return r.Status, r.Detail
	default:
		return "error", r.Detail
	}
}

func (r *bridgeRefused) intoError(device string) error {
	switch r.Kind {
	case bridgeRefusedOff:
		return cli.CommandExit{Code: 1, Msg: r.Detail}
	case bridgeRefusedUnreachable:
		return fmt.Errorf("%s: %s: %s", device, r.Status, r.Detail)
	default:
		switch r.Code {
		case 2:
			return cli.UsageError(r.Detail)
		case 3:
			return cli.CommandExit{Code: 3, Msg: r.Detail}
		default:
			return cli.CommandExit{Code: r.Code, Msg: r.Detail}
		}
	}
}

type bridgeWhy int

const (
	bridgeWhyMissing bridgeWhy = iota
	bridgeWhyDisabled
	bridgeWhyOld
)

func bridgeOffText(product *bridgeProduct, device string, side bridgeSide, why bridgeWhy, said string) string {
	b := product.Bridge
	place, install := device, b.Install
	switch side {
	case bridgeSidePc:
		if b.InstallWindows != nil {
			install = *b.InstallWindows
		}
	case bridgeSideWindows:
		place = "the Windows side of " + device
		if b.InstallWindows != nil {
			install = *b.InstallWindows
		}
	}
	switch why {
	case bridgeWhyMissing:
		return fmt.Sprintf("%s is off on %s: %s is not installed there; install it with %s",
			b.Off, place, product.Name, strings.ReplaceAll(install, "{device}", device))
	case bridgeWhyDisabled:
		return fmt.Sprintf("%s is off on %s: the %s integration is turned off there (lmice integrations enable %s --device %s)",
			b.Off, place, product.Name, product.ID, device)
	default:
		extra := ""
		if said != "" {
			extra = " (" + said + ")"
		}
		return fmt.Sprintf("%s is off on %s: its %s is too old for this%s; update it with %s",
			b.Off, place, b.Command, extra, b.Update)
	}
}

func bridgeProductSwitchLine(id string) string {
	return bridgeSwitchSaying(id, "echo "+bridgeDisabledMrk)
}

func bridgeSwitchSaying(id, say string) string {
	return fmt.Sprintf("if sed -n 's/^disabled *= *//p' \"${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/integrations.toml\" 2>/dev/null | grep -q '\"%s\"'; then %s; exit 127; fi\n", id, say)
}

func bridgeProductFindScript(product *bridgeProduct, then string) string {
	return bridgeFindSaying(product, then, "echo "+bridgeMissingMark, "echo "+bridgeDisabledMrk)
}

func bridgeFindSaying(product *bridgeProduct, then, missing, disabled string) string {
	c := product.Bridge.Command
	return fmt.Sprintf(`%sb=""
for f in "$(command -v %s 2>/dev/null)" "$HOME/.local/bin/%s" "$HOME/.cargo/bin/%s" "$HOME/go/bin/%s" /opt/homebrew/bin/%s /usr/local/bin/%s /usr/bin/%s; do
  if [ -n "$f" ] && [ -x "$f" ]; then b=$f; break; fi
done
if [ -z "$b" ]; then %s; exit 127; fi
%s
`, bridgeSwitchSaying(product.ID, disabled), c, c, c, c, c, c, c, missing, then)
}

func bridgeQuoted(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = shellQuote(a)
	}
	return strings.Join(out, " ")
}

// bridgeShell returns a shell script for a feature running capability on device.
func bridgeShell(capability, device string, args []string) (string, bool) {
	product, words, _, ok := bridgeProvider(capability)
	if !ok {
		return "", false
	}
	say := func(why bridgeWhy) string {
		return "echo " + shellQuote(bridgeOffText(product, device, bridgeSideDevice, why, "")) + " >&2"
	}
	all := append(slices.Clone(words), args...)
	then := fmt.Sprintf("if ! \"$b\" %s --help >/dev/null 2>&1; then %s; exit 127; fi\n\"$b\" %s",
		bridgeQuoted(words), say(bridgeWhyOld), bridgeQuoted(all))
	return bridgeFindSaying(product, then, say(bridgeWhyMissing), say(bridgeWhyDisabled)), true
}

// bridgeProductWindowsScript builds the PowerShell script to run product on a Windows
// PC (bridgeSidePc) or through WSL interop (bridgeSideWindows).
func bridgeProductWindowsScript(product *bridgeProduct, args []string, stdin *string, side bridgeSide) string {
	c := product.Bridge.Command
	var wordParts []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			break
		}
		wordParts = append(wordParts, psQuoted(a))
	}
	argParts := make([]string, len(args))
	for i, a := range args {
		argParts[i] = psQuoted(a)
	}
	words := strings.Join(wordParts, " ")
	quotedArgs := strings.Join(argParts, " ")
	input, run := "", "& $b "+quotedArgs
	if stdin != nil {
		lines := strings.Split(*stdin, "\n")
		quotedLines := make([]string, len(lines))
		for i, line := range lines {
			quotedLines[i] = psQuoted(strings.TrimSuffix(line, "\r"))
		}
		input = fmt.Sprintf("$OutputEncoding = New-Object System.Text.UTF8Encoding $false\n$in = @(\n%s\n) -join \"`n\"\n",
			strings.Join(quotedLines, "\n"))
		run = "$in | & $b " + quotedArgs
	}
	then := fmt.Sprintf("  %s\n  exit $LASTEXITCODE", run)
	if side == bridgeSideWindows {
		then = fmt.Sprintf("  & $b %s --help *> $null\n  if ($LASTEXITCODE -ne 0) { '%s' } else { %s }", words, bridgeOldMark, run)
	}
	return fmt.Sprintf(`$ErrorActionPreference = 'SilentlyContinue'
%s$b = (Get-Command %s -CommandType Application | Select-Object -First 1).Path
if (-not $b) { foreach ($d in '.local\bin', '.cargo\bin', 'go\bin', '.lmice') { $f = Join-Path $HOME "$d\%s.exe"; if (Test-Path $f) { $b = $f; break } } }
if (-not $b -and $env:LOCALAPPDATA) { $f = Join-Path $env:LOCALAPPDATA "lmice\%s.exe"; if (Test-Path $f) { $b = $f } }
if (-not $b) { '%s' } else {
%s
}
`, input, c, c, c, bridgeMissingMark, then)
}

// bridgeWinFn matches Rust transport::WIN_FN for WSL Windows interop.
const bridgeWinFn = `win() {
  for p in powershell.exe /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe; do
    if command -v "$p" >/dev/null 2>&1 || [ -x "$p" ]; then
      printf '%s\n' "$1" | "$p" -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -Command - 2>/dev/null
      return $?
    fi
  done
  return 127
}
`

// bridgeRunLocal executes a shell script locally with bounded output and timeout.
func bridgeRunLocal(script string, timeout time.Duration) (int, string, string, *bridgeRefused) {
	cmd := exec.Command("sh", "-c", script)
	healthOwnGroup(cmd)
	outR, outW, err := os.Pipe()
	if err != nil {
		return 1, "", "", &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "error", Detail: err.Error()}
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return 1, "", "", &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "error", Detail: err.Error()}
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return 1, "", "", &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "error", Detail: err.Error()}
	}
	readStream := func(r *os.File, limit int) <-chan []byte {
		ch := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(io.LimitReader(r, int64(limit)))
			_, _ = io.Copy(io.Discard, r)
			ch <- b
		}()
		return ch
	}
	outC, errC := readStream(outR, bridgeOutputLimit), readStream(errR, bridgeOutputLimit)
	var timedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		healthKillGroup(cmd)
	})
	waitErr := cmd.Wait()
	timer.Stop()
	healthKillGroup(cmd)
	grace := time.AfterFunc(healthGrace, func() {
		outR.Close()
		errR.Close()
	})
	stdout, stderr := string(<-outC), string(<-errC)
	grace.Stop()
	outR.Close()
	errR.Close()
	if timedOut.Load() {
		return 1, stdout, stderr, &bridgeRefused{
			Kind:   bridgeRefusedUnreachable,
			Status: "error",
			Detail: fmt.Sprintf("no answer within %d s", int(timeout.Seconds())),
		}
	}
	code := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = 1
		}
	}
	return code, stdout, stderr, nil
}

// bridgeRunRemote executes an argv + optional stdin on a remote machine with an
// 8 MiB stdout cap. A variable so tests can stub remote execution.
var bridgeRunRemote = func(m Machine, thisDevice string, argv []string, stdin string, timeout time.Duration) ran {
	if why := runOnAway(m, thisDevice); why != "" {
		return ran{Code: -1, Err: errors.New(why)}
	}
	if len(m.SSH) == 0 {
		return ran{Code: -1, Err: errors.New("lmice fleet list gives no SSH command")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.SSH[0], append(append([]string{}, m.SSH[1:]...), argv...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = bridgeOutputLimit, bridgeOutputLimit
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := runSSHClient(cmd)
	r := ran{
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Started:   cmd.Process != nil,
		Code:      -1,
		Err:       err,
		TimedOut:  ctx.Err() == context.DeadlineExceeded,
		Truncated: stdout.cut || stderr.cut,
	}
	if m.Windows {
		r.Stderr = plainCLIXML(r.Stderr)
	}
	if cmd.ProcessState != nil {
		r.Code = cmd.ProcessState.ExitCode()
	}
	return r
}

func bridgeFindMachine(config, device string) (Machine, string, error) {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return Machine{}, this, err
	}
	var found *Machine
	for i := range machines {
		if machines[i].ID == device && (found == nil || found.Kind == "server") {
			found = &machines[i]
		}
	}
	if found == nil {
		return Machine{}, this, fmt.Errorf("unknown fleet device: %s", device)
	}
	return *found, this, nil
}

func bridgeEnded(r ran) (int, string, string, *bridgeRefused) {
	if !r.Started {
		detail := "offline"
		if r.Err != nil {
			detail = r.Err.Error()
		}
		return 1, "", "", &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "offline", Detail: detail}
	}
	if r.TimedOut {
		return 1, r.Stdout, r.Stderr, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "offline", Detail: "timed out"}
	}
	if r.Code == 255 {
		detail := strings.TrimSpace(r.Stderr)
		if detail == "" {
			detail = "the SSH connection ended without a message (exit 255)"
		} else if i := strings.IndexByte(detail, '\n'); i >= 0 {
			detail = detail[:i]
		}
		return 255, r.Stdout, r.Stderr, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "offline", Detail: detail}
	}
	code := r.Code
	if code < 0 {
		code = 1
	}
	return code, r.Stdout, r.Stderr, nil
}

func bridgeCall(config, device string, product *bridgeProduct, args []string, stdin *string, timeout time.Duration, side bridgeSide) (bridgeAnswerResult, *bridgeRefused) {
	return bridgeCallAt(config, device, device == platform.DeviceName(""), product, args, stdin, timeout, side)
}

func bridgeCallAt(config, device string, local bool, product *bridgeProduct, args []string, stdin *string, timeout time.Duration, side bridgeSide) (bridgeAnswerResult, *bridgeRefused) {
	var m Machine
	var this string
	if !local {
		var err error
		m, this, err = bridgeFindMachine(config, device)
		if err != nil {
			return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "offline", Detail: err.Error()}
		}
		if side == bridgeSideDevice && m.Windows && m.Kind != "server" {
			side = bridgeSidePc
		}
	}
	if side != bridgeSideDevice && !product.Bridge.Windows {
		return bridgeAnswerResult{}, &bridgeRefused{
			Kind:   bridgeRefusedUnreachable,
			Status: "not for Windows",
			Detail: fmt.Sprintf("%s runs on Linux and macOS devices", product.Bridge.Off),
		}
	}
	all := append(slices.Clone(args), product.Bridge.JSON...)
	if side == bridgeSidePc {
		script := bridgeProductWindowsScript(product, all, stdin, side)
		argv, psIn := windowsCommandOn(m, this, script)
		r := bridgeRunRemote(m, this, argv, psIn, timeout)
		code, stdout, stderr, ref := bridgeEnded(r)
		if ref != nil {
			return bridgeAnswerResult{}, ref
		}
		stdout = strings.ReplaceAll(stdout, "\r\n", "\n")
		stderr = strings.ReplaceAll(stderr, "\r\n", "\n")
		return bridgeRead(product, device, side, code, stdout, stderr)
	}
	var script string
	if side == bridgeSideDevice {
		script = bridgeProductFindScript(product, `exec "$b" `+bridgeQuoted(all))
		if stdin != nil {
			script = fmt.Sprintf("printf '%%s' %s | {\n%s\n}", shellQuote(*stdin), script)
		}
	} else {
		ws := bridgeProductWindowsScript(product, all, stdin, side)
		script = bridgeProductSwitchLine(product.ID) + bridgeWinFn + "win " + shellQuote(ws)
	}
	var code int
	var stdout, stderr string
	var ref *bridgeRefused
	if local {
		code, stdout, stderr, ref = bridgeRunLocal(script, timeout)
	} else {
		r := bridgeRunRemote(m, this, []string{"sh", "-c", shellQuote(script)}, "", timeout)
		code, stdout, stderr, ref = bridgeEnded(r)
	}
	if ref != nil {
		return bridgeAnswerResult{}, ref
	}
	return bridgeRead(product, device, side, code, stdout, stderr)
}

func bridgeJSONValues(stdout string) []any {
	start := strings.IndexByte(stdout, '{')
	if start < 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(stdout[start:]))
	dec.UseNumber()
	var values []any
	for {
		var v any
		if err := dec.Decode(&v); err != nil {
			break
		}
		values = append(values, v)
	}
	return values
}

func bridgeLmiceCode(b bridgeSpec, code int) int {
	switch {
	case code == 0 || code == 3 || code == 4:
		return code
	case code == b.UsageExit:
		return 2
	default:
		return 1
	}
}

func bridgeHasError(v any) (string, bool) {
	obj, ok := v.(map[string]any)
	if !ok {
		return "", false
	}
	errVal, exists := obj["error"]
	if !exists || errVal == nil {
		return "", false
	}
	if errObj, ok := errVal.(map[string]any); ok {
		if msg, ok := errObj["message"].(string); ok {
			return msg, true
		}
	}
	return "", true
}

// bridgeRead interprets a bridged product's exit code, stdout, and stderr.
func bridgeRead(product *bridgeProduct, device string, side bridgeSide, code int, stdout, stderr string) (bridgeAnswerResult, *bridgeRefused) {
	b := product.Bridge
	lastLine := func() string {
		var last string
		for _, text := range []string{stderr, stdout} {
			for _, line := range strings.Split(text, "\n") {
				if trimmed := strings.TrimSpace(line); trimmed != "" {
					last = trimmed
				}
			}
		}
		if last == "" {
			return "no answer"
		}
		return last
	}
	for _, line := range strings.Split(stdout, "\n") {
		switch strings.TrimSpace(line) {
		case bridgeMissingMark:
			return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedOff, Detail: bridgeOffText(product, device, side, bridgeWhyMissing, "")}
		case bridgeDisabledMrk:
			return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedOff, Detail: bridgeOffText(product, device, side, bridgeWhyDisabled, "")}
		case bridgeOldMark:
			return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedOff, Detail: bridgeOffText(product, device, side, bridgeWhyOld, "")}
		}
	}
	values := bridgeJSONValues(stdout)
	var errMsg string
	hasErr := false
	var payload any
	hasPayload := false
	for _, v := range values {
		if msg, isErr := bridgeHasError(v); isErr {
			if !hasErr {
				hasErr = true
				errMsg = cmp.Or(msg, lastLine())
			}
		} else if !hasPayload {
			payload = v
			hasPayload = true
		}
	}
	if !hasPayload {
		if hasErr {
			return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedFailed, Code: bridgeLmiceCode(b, code), Detail: errMsg}
		}
		if code == b.UsageExit {
			return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedOff, Detail: bridgeOffText(product, device, side, bridgeWhyOld, lastLine())}
		}
		if code == 0 {
			var parts []string
			if s := strings.TrimSpace(stdout); s != "" {
				parts = append(parts, s)
			}
			if s := strings.TrimSpace(stderr); s != "" {
				parts = append(parts, s)
			}
			said := strings.Join(parts, "\n")
			return bridgeAnswerResult{
				JSON: map[string]any{"output": said},
				Text: said,
				Code: 0,
			}, nil
		}
		return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedFailed, Code: bridgeLmiceCode(b, code), Detail: fmt.Sprintf("%s: %s", device, lastLine())}
	}
	text := strings.TrimSpace(stderr)
	if obj, ok := payload.(map[string]any); ok {
		if b.Text != nil {
			if raw, exists := obj[*b.Text]; exists {
				delete(obj, *b.Text)
				if s, ok := raw.(string); ok {
					text = s
				}
			}
		}
		if b.Result != nil {
			if res, exists := obj[*b.Result]; exists && res != nil {
				payload = res
			}
		}
	}
	return bridgeAnswerResult{
		JSON:  payload,
		Text:  text,
		Code:  bridgeLmiceCode(b, code),
		Error: errMsg,
	}, nil
}

// bridgeAsk asks a capability on a device or its Windows side.
func bridgeAsk(config, device, capability string, args []string, side bridgeSide, timeout time.Duration) (bridgeAnswerResult, *bridgeRefused) {
	product, words, _, ok := bridgeProvider(capability)
	if !ok {
		return bridgeAnswerResult{}, &bridgeRefused{
			Kind:   bridgeRefusedOff,
			Detail: fmt.Sprintf("nothing answers %s here: no integration in components/ provides it", capability),
		}
	}
	if err := bridgeCapabilityCheck(device, device == platform.DeviceName(""), capability, config); err != nil {
		return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "data stays", Detail: err.Error()}
	}
	words = append(words, args...)
	return bridgeCall(config, device, product, words, nil, timeout, side)
}

// bridgeAskInput asks a capability on a device with stdin.
func bridgeAskInput(config, device, capability string, args []string, input string, timeout time.Duration) (bridgeAnswerResult, *bridgeRefused) {
	product, words, _, ok := bridgeProvider(capability)
	if !ok {
		return bridgeAnswerResult{}, &bridgeRefused{
			Kind:   bridgeRefusedOff,
			Detail: fmt.Sprintf("nothing answers %s here: no integration in components/ provides it", capability),
		}
	}
	if err := bridgeCapabilityCheck(device, device == platform.DeviceName(""), capability, config); err != nil {
		return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "data stays", Detail: err.Error()}
	}
	words = append(words, args...)
	return bridgeCall(config, device, product, words, &input, timeout, bridgeSideDevice)
}

// bridgeAskHere asks a capability where the caller knows whether device is local.
func bridgeAskHere(config, device string, here bool, capability string, args []string, stdin *string, timeout time.Duration) (bridgeAnswerResult, *bridgeRefused) {
	product, words, _, ok := bridgeProvider(capability)
	if !ok {
		return bridgeAnswerResult{}, &bridgeRefused{
			Kind:   bridgeRefusedOff,
			Detail: fmt.Sprintf("nothing answers %s here: no integration in components/ provides it", capability),
		}
	}
	if err := bridgeCapabilityCheck(device, here, capability, config); err != nil {
		return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "data stays", Detail: err.Error()}
	}
	words = append(words, args...)
	return bridgeCallAt(config, device, here, product, words, stdin, timeout, bridgeSideDevice)
}

// bridgeFleetAnswer is one device's result from bridgeAskFleet.
type bridgeFleetAnswer struct {
	Device  string
	Answer  bridgeAnswerResult
	Refused *bridgeRefused
	Age     *uint64
}

// bridgeAskFleet asks a capability on every fleet device in parallel except `except`.
func bridgeAskFleet(config, capability string, args []string, timeout time.Duration, except string, keep *bridgeKeep) ([]bridgeFleetAnswer, error) {
	_, machines, err := loadMachinesFrom(config)
	if err != nil {
		return nil, err
	}
	var devices []string
	for _, m := range machines {
		if m.Kind != "device" || m.ID == except {
			continue
		}
		devices = append(devices, m.ID)
	}
	input := fmt.Sprintf("%s\n%q", capability, args)
	out := make([]bridgeFleetAnswer, len(devices))
	var wg sync.WaitGroup
	for i, dev := range devices {
		wg.Add(1)
		go func(i int, dev string) {
			defer wg.Done()
			run := func() (bridgeAnswerResult, *bridgeRefused) {
				return bridgeAsk(config, dev, capability, args, bridgeSideDevice, timeout)
			}
			var ans bridgeAnswerResult
			var ref *bridgeRefused
			var age *uint64
			if keep != nil {
				ans, ref, age = keep.ask(dev, input, run)
			} else {
				ans, ref = run()
			}
			out[i] = bridgeFleetAnswer{Device: dev, Answer: ans, Refused: ref, Age: age}
		}(i, dev)
	}
	wg.Wait()
	return out, nil
}

// bridgeKeep caches per-device answers under ~/.cache/linuxmice/asked.
type bridgeKeep struct {
	Name  string
	Every uint64
	Input string
	Root  string
}

type bridgeKeptAnswer struct {
	At     uint64             `json:"at"`
	Build  uint64             `json:"build"`
	Input  string             `json:"input"`
	Answer bridgeAnswerResult `json:"answer"`
}

var bridgeNow = func() uint64 {
	return uint64(time.Now().Unix())
}

var bridgeBuildStamp = func() uint64 {
	exe, err := os.Executable()
	if err != nil {
		return 0
	}
	info, err := os.Stat(exe)
	if err != nil {
		return 0
	}
	return uint64(info.ModTime().Unix())
}

func newBridgeKeep(name string, every uint64, input string) *bridgeKeep {
	return &bridgeKeep{
		Name:  name,
		Every: every,
		Input: input,
		Root:  filepath.Join(fleetHome(), bridgeKeptDir),
	}
}

func (k *bridgeKeep) path(device string) string {
	safe := func(text string) string {
		var b strings.Builder
		for _, r := range text {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		return b.String()
	}
	return filepath.Join(k.Root, fmt.Sprintf("%s-%s.json", safe(k.Name), safe(device)))
}

func (k *bridgeKeep) fingerprint(input string) string {
	sum := sha256.Sum256([]byte(k.Input + "\n" + input))
	return hex.EncodeToString(sum[:])
}

func (k *bridgeKeep) ask(device, input string, run func() (bridgeAnswerResult, *bridgeRefused)) (bridgeAnswerResult, *bridgeRefused, *uint64) {
	path := k.path(device)
	fp := k.fingerprint(input)
	build, now := bridgeBuildStamp(), bridgeNow()
	if k.Every > 0 {
		if raw, err := os.ReadFile(path); err == nil {
			var kept bridgeKeptAnswer
			if json.Unmarshal(raw, &kept) == nil && kept.Build == build && kept.Input == fp && now >= kept.At && now-kept.At < k.Every {
				age := now - kept.At
				return kept.Answer, nil, &age
			}
		}
	}
	ans, ref := run()
	if ref == nil {
		kept := bridgeKeptAnswer{At: now, Build: build, Input: fp, Answer: ans}
		if raw, err := json.Marshal(kept); err == nil {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
				tmp := fmt.Sprintf("%s.%d.part", path, os.Getpid())
				if os.WriteFile(tmp, raw, 0o644) == nil {
					_ = os.Rename(tmp, path)
				}
			}
		}
	}
	return ans, ref, nil
}

// bridgeLocalTool is a capability's program on this device.
type bridgeLocalTool struct {
	Program string
	Words   []string
	Product *bridgeProduct
}

func (l *bridgeLocalTool) Read(code int, stdout, stderr string) (bridgeAnswerResult, *bridgeRefused) {
	return bridgeRead(l.Product, platform.DeviceName(""), bridgeSideDevice, code, stdout, stderr)
}

func (l *bridgeLocalTool) Name() string   { return l.Product.Name }
func (l *bridgeLocalTool) Update() string { return l.Product.Bridge.Update }

// bridgeLocal locates a capability's program on this device.
func bridgeLocal(capability string) (*bridgeLocalTool, error) {
	product, words, _, ok := bridgeProvider(capability)
	if !ok {
		return nil, fmt.Errorf("no integration in components/ provides %s", capability)
	}
	home := fleetHome()
	program := integrationBinary(product.Bridge.Command, home)
	if program == "" {
		return nil, fmt.Errorf("%s is not installed on this device; install it with: %s", product.Name, product.Bridge.Setup)
	}
	if !bridgeIntegrationAllowed(product.ID, home) {
		return nil, fmt.Errorf("the %s integration is turned off on this device; turn it on with: lmice integrations enable %s", product.Name, product.ID)
	}
	words = append(words, product.Bridge.JSON...)
	return &bridgeLocalTool{Program: program, Words: words, Product: product}, nil
}

// bridgeIntegrationAllowed reports whether id is enabled on this device.
func bridgeIntegrationAllowed(id, home string) bool {
	disabled, err := integrationsDisabled(integrationsSettingsPath(home))
	if err != nil {
		return true
	}
	return !slices.Contains(disabled, id)
}

// bridgeFleetReport is a fleet word's report: linuxmice.WORD.v1.
type bridgeFleetReport struct {
	SchemaVersion string `json:"schema_version"`
	Devices       []any  `json:"devices"`
	texts         []string
}

func bridgeEntry(schema, device string, ans bridgeAnswerResult, ref *bridgeRefused) (any, string) {
	if ref == nil {
		var named string
		if obj, ok := ans.JSON.(map[string]any); ok {
			if s, ok := obj["device"].(string); ok {
				named = s
			}
			cp := make(map[string]any, len(obj)+1)
			for k, v := range obj {
				cp[k] = v
			}
			cp["device"] = device
			ans.JSON = cp
		}
		text := ans.Text
		if named != "" && strings.HasPrefix(text, named+":") {
			text = device + ":" + strings.TrimPrefix(text, named+":")
		}
		return ans.JSON, text
	}
	status, detail := ref.statusDetail()
	return map[string]any{
		"schema_version": schema,
		"device":         device,
		"status":         status,
		"detail":         detail,
	}, fmt.Sprintf("%s: %s - %s", device, status, detail)
}

func bridgeReportCode(results []bridgeFleetAnswer) int {
	for _, r := range results {
		if r.Refused != nil {
			if status, _ := r.Refused.statusDetail(); status == "error" {
				return 1
			}
		}
	}
	return 0
}

func bridgeBuildReport(name string, devices []string, results []bridgeFleetAnswer) bridgeFleetReport {
	schema := fmt.Sprintf("linuxmice.%s.v1", name)
	rep := bridgeFleetReport{
		SchemaVersion: schema,
		Devices:       make([]any, 0, len(devices)),
		texts:         make([]string, 0, len(devices)),
	}
	for i, dev := range devices {
		j, t := bridgeEntry(schema, dev, results[i].Answer, results[i].Refused)
		rep.Devices = append(rep.Devices, j)
		rep.texts = append(rep.texts, t)
	}
	return rep
}

func bridgeShared(config string, product *bridgeProduct, share *bridgeShare, timeout time.Duration) *string {
	ans, ref := bridgeCall(config, platform.DeviceName(""), product, share.From, nil, timeout, bridgeSideDevice)
	if ref != nil {
		return nil
	}
	obj, ok := ans.JSON.(map[string]any)
	if !ok {
		return nil
	}
	s, ok := obj[share.Field].(string)
	if !ok {
		return nil
	}
	return &s
}

func bridgeRoles() map[string]string {
	out := map[string]string{}
	loaded, err := loadFleetFile()
	if err != nil {
		return out
	}
	for _, d := range loaded.File.Device {
		if d.Role != "" {
			out[d.Name] = d.Role
		}
	}
	return out
}

func bridgeOnDevices(config string, product *bridgeProduct, word *bridgeWordDef, sub string, args, devices []string, keep *bridgeKeep) []bridgeFleetAnswer {
	here := platform.DeviceName("")
	timeout := time.Duration(word.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	var share *bridgeShare
	if word.Share != nil && slices.Contains(word.Share.Subwords, sub) {
		for _, d := range devices {
			if d != here {
				share = word.Share
				break
			}
		}
	}
	var settings *string
	if share != nil {
		settings = bridgeShared(config, product, share, timeout)
	}
	var roles map[string]string
	if word.Role != nil {
		roles = bridgeRoles()
	}
	results := make([]bridgeFleetAnswer, len(devices))
	var wg sync.WaitGroup
	for i, dev := range devices {
		wg.Add(1)
		go func(i int, dev string) {
			defer wg.Done()
			devArgs := slices.Clone(args)
			if word.Role != nil {
				if role, ok := roles[dev]; ok {
					devArgs = append(devArgs, *word.Role, role)
				}
			}
			var stdin *string
			if share != nil && settings != nil && dev != here {
				devArgs = append(devArgs, share.Flag...)
				stdin = settings
			}
			setStr := ""
			if settings != nil {
				setStr = *settings
			}
			input := fmt.Sprintf("%q\n%s", devArgs, setStr)
			run := func() (bridgeAnswerResult, *bridgeRefused) {
				return bridgeCall(config, dev, product, devArgs, stdin, timeout, bridgeSideDevice)
			}
			var ans bridgeAnswerResult
			var ref *bridgeRefused
			var age *uint64
			if keep != nil {
				ans, ref, age = keep.ask(dev, input, run)
			} else {
				ans, ref = run()
			}
			results[i] = bridgeFleetAnswer{Device: dev, Answer: ans, Refused: ref, Age: age}
		}(i, dev)
	}
	wg.Wait()
	return results
}

func bridgeTimerName(name string) string {
	return "lmice-" + name
}

func bridgeScheduled(name string) bool {
	home := fleetHome()
	if home == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(home, ".config", "systemd", "user", "timers.target.wants", bridgeTimerName(name)+".timer"))
	return err == nil
}

func bridgeSchedule(name string, nightly *bridgeNightly, on bool, opts cli.Options) (string, error) {
	runLine := fmt.Sprintf("lmice %s %s", name, strings.Join(nightly.Run, " "))
	question := fmt.Sprintf("Stop the nightly `%s`?", runLine)
	if on {
		question = fmt.Sprintf("Run `%s` every night (about %s)?", runLine, nightly.At)
	}
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	unit := bridgeTimerName(name)
	var script string
	if on {
		service := attentionUnit(`"$d/`+unit+`.service"`, fmt.Sprintf(
			"[Unit]\nDescription=LinuxMice: %s (%s)\n\n[Service]\nType=oneshot\nNice=15\nIOSchedulingClass=idle\nExecStart=@LMICE@ %s %s --yes\n",
			nightly.About, runLine, name, strings.Join(nightly.Run, " "),
		))
		script = fmt.Sprintf(`set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
%scat > "$d/%s.timer" <<'EOF'
[Unit]
Description=LinuxMice: %s, nightly

[Timer]
OnCalendar=*-*-* %s
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now %s.timer >/dev/null
echo "%s runs nightly at about %s"
`, service, unit, nightly.About, nightly.At, unit, runLine, nightly.At)
	} else {
		script = fmt.Sprintf("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; systemctl --user disable --now %s.timer >/dev/null 2>&1 || true; echo 'the nightly %s is off'\n", unit, runLine)
	}
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		return "", errors.New(strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// bridgeLongForms expands short flag bundles (-yo -> --yes --format, -d -> --device, etc.)
// before `--`, matching Rust's cli::long_forms.
func bridgeLongForms(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w == "--" {
			out = append(out, args[i:]...)
			break
		}
		if len(w) >= 2 && w[0] == '-' && w[1] != '-' {
			allShort := true
			for j := 1; j < len(w); j++ {
				if !strings.ContainsRune("dynohv", rune(w[j])) {
					allShort = false
					break
				}
			}
			if allShort {
				for j := 1; j < len(w); j++ {
					switch w[j] {
					case 'd':
						out = append(out, "--device")
					case 'y':
						out = append(out, "--yes")
					case 'n':
						out = append(out, "--dry-run")
					case 'o':
						out = append(out, "--format")
					case 'h':
						out = append(out, "--help")
					case 'v':
						out = append(out, "-v")
					}
				}
				continue
			}
		}
		out = append(out, w)
	}
	return out
}

// bridgeAsked is what `lmice WORD ...` was asked: lmice's options and the rest for the product.
type bridgeAsked struct {
	Devices []string
	Fleet   bool
	Config  string
	JSON    bool
	Yes     bool
	DryRun  bool
	Help    bool
	Rest    []string
}

func parseBridgeAsked(args []string) (bridgeAsked, error) {
	var a bridgeAsked
	words := bridgeLongForms(args)
	for i := 0; i < len(words); i++ {
		w := words[i]
		if flag, given, ok := strings.Cut(w, "="); ok && (flag == "--device" || flag == "--config" || flag == "--format") {
			switch flag {
			case "--device":
				a.Devices = append(a.Devices, given)
			case "--config":
				a.Config = given
			case "--format":
				a.JSON = given == "json"
			}
			continue
		}
		nextVal := func(flag string) (string, error) {
			if i+1 >= len(words) {
				return "", cli.UsageError(flag + " needs a value")
			}
			i++
			return words[i], nil
		}
		switch w {
		case "--device":
			v, err := nextVal("--device")
			if err != nil {
				return a, err
			}
			a.Devices = append(a.Devices, v)
		case "--config":
			v, err := nextVal("--config")
			if err != nil {
				return a, err
			}
			a.Config = v
		case "--format":
			v, err := nextVal("--format")
			if err != nil {
				return a, err
			}
			a.JSON = v == "json"
		case "--json":
			a.JSON = true
		case "--fleet":
			a.Fleet = true
		case "--yes":
			a.Yes = true
		case "--dry-run":
			a.DryRun = true
		case "--help", "-h":
			a.Help = true
		case "--":
			a.Rest = append(a.Rest, words[i+1:]...)
			i = len(words)
		default:
			a.Rest = append(a.Rest, w)
		}
	}
	return a, nil
}

// bridgeAskedFlags reports whether a bridged word invocation asked for -n and -o json.
func bridgeAskedFlags(words []string) (dryRun, jsonOut bool) {
	if len(words) == 0 {
		return false, false
	}
	if _, _, ok := bridgeWord(words[0]); !ok {
		return false, false
	}
	a, err := parseBridgeAsked(words[1:])
	if err != nil {
		return false, false
	}
	return a.DryRun, a.JSON
}

// bridgeHelp builds `lmice WORD --help`: LinuxMice's part, then the product's own help.
func bridgeHelp(name string) (string, bool) {
	product, word, ok := bridgeWord(name)
	if !ok {
		return "", false
	}
	runParts := append([]string{product.Bridge.Command}, word.Run...)
	runLine := strings.Join(runParts, " ")
	fleetHint := ""
	jsonHint := ""
	if word.Fleet {
		fleetHint = "; --fleet or several -d for more"
		jsonHint = fmt.Sprintf(" in linuxmice.%s.v1, one entry per device", name)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nAnswered by %s (components/%s.toml): lmice runs `%s` on the device asked (-d D, this one by default%s) over the fleet's SSH and shows what it answers; every other word goes to it as it is. A change asks first: -y approves, -n shows the plan. -o json gives its JSON%s. Without it on a device, %s is off there and lmice says how to install it.\n\nExamples:\n",
		word.About, product.Name, product.ID, runLine, fleetHint, jsonHint, product.Bridge.Off)
	for _, ex := range strings.Split(word.Example, "; ") {
		fmt.Fprintf(&b, "  %s\n", ex)
	}
	home := fleetHome()
	own := ""
	if bin := integrationBinary(product.Bridge.Command, home); bin != "" {
		cmdArgs := append(slices.Clone(word.Run), "--help")
		if out, err := exec.Command(bin, cmdArgs...).Output(); err == nil {
			own = strings.TrimSpace(string(out))
		}
	}
	if own != "" {
		fmt.Fprintf(&b, "\n%s's own help (`%s --help`):\n%s", product.Name, runLine, own)
	} else {
		fmt.Fprintf(&b, "\n%s is not installed here: %s", product.Name, product.Bridge.Setup)
	}
	return b.String(), true
}

func bridgePassedFlag(word *bridgeWordDef, name, sub string, yes, dryRun bool) (string, error) {
	change := slices.Contains(word.Changes, sub)
	logged := slices.Contains(word.Logged, sub)
	switch {
	case dryRun && (change || logged):
		return "--dry-run", nil
	case dryRun:
		words := name
		if sub != "" {
			words = name + " " + sub
		}
		return "", fmt.Errorf("lmice %s has no plan to show: -n is for a change; run it without -n", words)
	case logged || (change && yes):
		return "--yes", nil
	default:
		return "", nil
	}
}

func bridgeBackgroundLimitKbps() uint64 {
	loaded, err := loadFleetFile()
	if err == nil && loaded.File.Fleet.UploadLimitKBps != nil {
		return *loaded.File.Fleet.UploadLimitKBps
	}
	return 1000
}

func bridgeOwnPack(word string) string {
	script := fmt.Sprintf(
		`for l in "$HOME/.local/bin/lmice" /opt/homebrew/bin/lmice /usr/local/bin/lmice /usr/bin/lmice; do [ -x "$l" ] && exec "$l" %s pack --format json "$@"; done; echo 'error=lmice is not installed there'; exit 127`,
		shellQuote(word),
	)
	return "sh -c " + shellQuote(script) + " sh"
}

func bridgeReachArgs(config string, reach *bridgeReach, here, word string) []string {
	args := []string{reach.Bwlimit, strconv.FormatUint(bridgeBackgroundLimitKbps(), 10)}
	_, machines, err := loadMachinesFrom(config)
	if err != nil {
		return args
	}
	for _, m := range machines {
		if m.Kind != "device" || m.ID == here || m.Windows {
			continue
		}
		shell, target, err := rsyncSSH(m)
		if err != nil {
			continue
		}
		args = append(args,
			reach.Rsh, fmt.Sprintf("%s=%s", m.ID, shell),
			reach.Host, fmt.Sprintf("%s=%s", m.ID, target),
		)
		if reach.Pack != nil {
			args = append(args, *reach.Pack, fmt.Sprintf("%s=%s", m.ID, bridgeOwnPack(word)))
		}
	}
	return args
}

// bridgeDataMarkScript mirrors Rust's data_boundary::MARK_SCRIPT.
const bridgeDataMarkScript = `set -eu
d="${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice"
f="$d/data.toml"
mkdir -p "$d"
umask 077
if [ -f "$f" ] && grep -qx 'data = "local"' "$f"; then chmod 600 "$f"; echo data-mark=kept; exit 0; fi
printf '%s\n' '# LinuxMice: the data of this device stays on it (ADR 0120). Written by the' '# fleet controller (lmice fleet apply, join, skills install); removed only from' '# there, by lmice fleet apply once the fleet file no longer says data = "local".' 'data = "local"' > "$f.tmp"
chmod 600 "$f.tmp"
mv -f "$f.tmp" "$f"
echo data-mark=written
`

func bridgeCarryDataMark(config, device string) (string, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return "", nil
	}
	marked := false
	for _, d := range loaded.File.Device {
		if d.Name == device && d.Data == dataLocal {
			marked = true
			break
		}
	}
	if !marked {
		return "", nil
	}
	this := platform.DeviceName("")
	var stdout string
	if device == this {
		code, out, stderr, ref := bridgeRunLocal(bridgeDataMarkScript, 60*time.Second)
		if ref != nil {
			return "", fmt.Errorf("%s: %s", device, ref.Detail)
		}
		if code != 0 {
			return "", fmt.Errorf("%s: the mark could not be written: %s", device, strings.TrimSpace(out+stderr))
		}
		stdout = out
	} else {
		m, _, err := bridgeFindMachine(config, device)
		if err != nil {
			return "", fmt.Errorf("%s: %v", device, err)
		}
		r := bridgeRunRemote(m, this, []string{"sh", "-c", shellQuote(bridgeDataMarkScript)}, "", 60*time.Second)
		code, out, stderr, ref := bridgeEnded(r)
		if ref != nil {
			return "", fmt.Errorf("%s: %s", device, ref.Detail)
		}
		if code != 0 {
			return "", fmt.Errorf("%s: the mark could not be written: %s", device, strings.TrimSpace(out+stderr))
		}
		stdout = out
	}
	if strings.Contains(stdout, "data-mark=kept") {
		return fmt.Sprintf(`%s carries its data boundary (~/.config/linuxmice/data.toml, data = "local")`, device), nil
	}
	return fmt.Sprintf(`%s carries its data boundary now: ~/.config/linuxmice/data.toml (data = "local", mode 0600), so its own runs refuse to move its data without a fleet file there`, device), nil
}

func bridgeShowOne(name string, word *bridgeWordDef, sub, device string, ans bridgeAnswerResult, ref *bridgeRefused, jsonOut bool, out io.Writer) error {
	if ref != nil {
		return ref.intoError(device)
	}
	if word.Nightly != nil && sub == "" && device == platform.DeviceName("") {
		on := bridgeScheduled(name)
		if obj, ok := ans.JSON.(map[string]any); ok {
			obj["scheduled"] = on
		}
		nightlyLine := fmt.Sprintf("off (lmice %s schedule on)", name)
		if on {
			nightlyLine = fmt.Sprintf("on (about %s)", word.Nightly.At)
		}
		ans.Text = strings.TrimRight(ans.Text, "\n\r\t ") + "\n  nightly: " + nightlyLine
	}
	if jsonOut {
		if err := cli.WriteJSON(out, ans.JSON); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(out, strings.TrimRight(ans.Text, "\n\r\t "))
	}
	if ans.Code != 0 {
		return cli.CommandExit{Code: ans.Code, Msg: ans.Error}
	}
	return nil
}

// bridgeWordBoundaryCheck enforces ADR 0120 before running a bridged word.
func bridgeWordBoundaryCheck(name string, asked bridgeAsked, devices []string, thisDevice string) error {
	words := append([]string{name}, asked.Rest...)
	data, ok := bridgeWordData(words)
	if !ok || data == dataMachine || data == dataSettings {
		return nil
	}
	shown := name
	if len(asked.Rest) > 0 && !strings.HasPrefix(asked.Rest[0], "-") {
		shown = name + " " + asked.Rest[0]
	}
	if data == dataMoves && bridgeDeviceStays(thisDevice, asked.Config) {
		return errors.New(dataRefusal(dataMoves, shown, thisDevice, false))
	}
	for _, dev := range devices {
		if !bridgeDeviceStays(dev, asked.Config) {
			continue
		}
		here := dev == thisDevice
		if data == dataMoves || (data == dataShows && (!here || overSSH())) {
			return errors.New(dataRefusal(data, shown, dev, here && data == dataShows))
		}
	}
	return nil
}

// bridgeFirstWord inspects args for a component-declared external word
// (including `help WORD`), returning (word, isHelp, ok).
func bridgeFirstWord(args []string) (string, bool, bool) {
	words := bridgeLongForms(args)
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			return "", false, false
		}
		if w == "--device" || w == "--config" || w == "--format" || w == "--in" {
			i++
			continue
		}
		if strings.HasPrefix(w, "-") {
			continue
		}
		if w == "help" {
			if i+1 < len(words) {
				if _, _, ok := bridgeWord(words[i+1]); ok {
					return words[i+1], true, true
				}
			}
			return "", false, false
		}
		if _, _, ok := bridgeWord(w); ok {
			return w, false, true
		}
		return "", false, false
	}
	return "", false, false
}

// bridgeCommand dispatches component-declared external words (`lmice WORD ...`
// and `lmice help WORD`) directly in Go.
func bridgeCommand(args []string, out io.Writer) (bool, error) {
	words := bridgeLongForms(args)
	nameIdx := -1
	var leading []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			return false, nil
		}
		if w == "--device" || w == "--config" || w == "--format" || w == "--in" {
			leading = append(leading, w)
			if i+1 < len(words) {
				i++
				leading = append(leading, words[i])
			}
			continue
		}
		if strings.HasPrefix(w, "-") {
			leading = append(leading, w)
			continue
		}
		if w == "help" {
			if i+1 < len(words) {
				if text, ok := bridgeHelp(words[i+1]); ok {
					fmt.Fprintln(out, text)
					return true, nil
				}
			}
			return false, nil
		}
		if _, _, ok := bridgeWord(w); ok {
			nameIdx = i
			break
		}
		return false, nil
	}
	if nameIdx < 0 {
		return false, nil
	}
	name := words[nameIdx]
	leadAsked, err := parseBridgeAsked(leading)
	if err != nil {
		return true, err
	}
	opts := cli.Options{
		Devices: leadAsked.Devices,
		Fleet:   leadAsked.Fleet,
		Config:  leadAsked.Config,
		JSON:    leadAsked.JSON,
		Yes:     leadAsked.Yes,
		DryRun:  leadAsked.DryRun,
	}
	return true, bridgeRunWord(name, words[nameIdx+1:], opts, out)
}

// bridgeRunWord executes `lmice WORD ...` for a word declared in components/*.toml.
func bridgeRunWord(name string, restArgs []string, opts cli.Options, out io.Writer) error {
	product, word, ok := bridgeWord(name)
	if !ok {
		return fmt.Errorf("no integration answers lmice %s", name)
	}
	asked, err := parseBridgeAsked(restArgs)
	if err != nil {
		return err
	}
	// Merge global flags parsed before the word (e.g. `lmice -o json router` or `lmice help router`).
	if opts.JSON {
		asked.JSON = true
	}
	if opts.Yes {
		asked.Yes = true
	}
	if opts.DryRun {
		asked.DryRun = true
	}
	if opts.Fleet {
		asked.Fleet = true
	}
	if opts.Config != "" && asked.Config == "" {
		asked.Config = opts.Config
	}
	if len(opts.Devices) > 0 {
		asked.Devices = append(slices.Clone(opts.Devices), asked.Devices...)
	}
	if asked.Help || (len(opts.Rest) == 1 && opts.Rest[0] == "--help") {
		text, _ := bridgeHelp(name)
		fmt.Fprintln(out, text)
		return nil
	}
	sub := ""
	if len(asked.Rest) > 0 && !strings.HasPrefix(asked.Rest[0], "-") {
		sub = asked.Rest[0]
	}
	here := platform.DeviceName("")
	elsewhere := ""
	for _, d := range asked.Devices {
		if d != here {
			elsewhere = d
			break
		}
	}
	if word.Nightly != nil && sub == "schedule" {
		if elsewhere != "" {
			return cli.UsageError(fmt.Sprintf("the timer is this device's; run it on %s: lmice fleet exec %s -- lmice %s schedule …", elsewhere, elsewhere, name))
		}
		var on bool
		if len(asked.Rest) >= 2 && asked.Rest[1] == "on" {
			on = true
		} else if len(asked.Rest) >= 2 && asked.Rest[1] == "off" {
			on = false
		} else {
			return cli.UsageError(fmt.Sprintf("usage: lmice %s schedule on|off", name))
		}
		if err := bridgeWordBoundaryCheck(name, asked, []string{here}, here); err != nil {
			return err
		}
		approveOpts := cli.Options{Yes: asked.Yes, DryRun: asked.DryRun, JSON: asked.JSON}
		line, err := bridgeSchedule(name, word.Nightly, on, approveOpts)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, line)
		return nil
	}
	if elsewhere != "" && slices.Contains(word.Here, sub) {
		return cli.UsageError(fmt.Sprintf("run it on %s: lmice fleet exec %s -- lmice %s %s …", elsewhere, elsewhere, name, sub))
	}
	var devices []string
	switch {
	case asked.Fleet:
		_, machines, err := loadMachinesFrom(asked.Config)
		if err != nil {
			return err
		}
		for _, m := range machines {
			if m.Kind == "device" {
				devices = append(devices, m.ID)
			}
		}
	case len(asked.Devices) == 0:
		devices = []string{here}
	default:
		devices = slices.Clone(asked.Devices)
	}
	if !word.Fleet && len(devices) != 1 {
		return cli.UsageError(fmt.Sprintf("lmice %s asks one device (-d D)", name))
	}
	if err := bridgeWordBoundaryCheck(name, asked, devices, here); err != nil {
		return err
	}
	args := append(slices.Clone(word.Run), asked.Rest...)
	if word.Reach != nil && slices.Contains(word.Reach.Subwords, sub) {
		args = append(args, bridgeReachArgs(asked.Config, word.Reach, here, name)...)
	}
	change := slices.Contains(word.Changes, sub)
	flag, err := bridgePassedFlag(word, name, sub, asked.Yes, asked.DryRun)
	if err != nil {
		return cli.UsageError(err.Error())
	}
	if flag != "" {
		args = append(args, flag)
	}
	if !change {
		results := bridgeOnDevices(asked.Config, product, word, sub, args, devices, nil)
		if !word.Fleet {
			return bridgeShowOne(name, word, sub, devices[0], results[0].Answer, results[0].Refused, asked.JSON, out)
		}
		if len(results) == 1 && results[0].Refused != nil && results[0].Refused.Kind == bridgeRefusedFailed && (results[0].Refused.Code == 2 || results[0].Refused.Code == 3) {
			return results[0].Refused.intoError(devices[0])
		}
		code := bridgeReportCode(results)
		rep := bridgeBuildReport(name, devices, results)
		if asked.JSON {
			if err := cli.WriteJSON(out, rep); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(out, strings.Join(rep.texts, "\n\n"))
		}
		if code != 0 {
			return cli.CommandExit{Code: code, Msg: ""}
		}
		return nil
	}
	for _, dev := range devices {
		one := func(extra string) bridgeFleetAnswer {
			callArgs := slices.Clone(args)
			if extra != "" {
				callArgs = append(callArgs, extra)
			}
			return bridgeOnDevices(asked.Config, product, word, sub, callArgs, []string{dev}, nil)[0]
		}
		res := one("")
		if res.Refused != nil && res.Refused.Kind == bridgeRefusedFailed && res.Refused.Code == 3 && !asked.Yes && !asked.DryRun {
			plan := one("--dry-run")
			if plan.Refused != nil {
				return plan.Refused.intoError(dev)
			}
			if !asked.JSON && plan.Answer.Text != "" {
				fmt.Fprintln(out, strings.TrimRight(plan.Answer.Text, "\n\r\t "))
			}
			question := fmt.Sprintf("Run `lmice %s %s` on %s?", name, strings.Join(asked.Rest, " "), dev)
			if obj, ok := plan.Answer.JSON.(map[string]any); ok {
				if q, ok := obj["question"].(string); ok && q != "" {
					question = q
				}
			}
			if err := cli.Approve(cli.Options{Yes: false, DryRun: asked.DryRun, JSON: asked.JSON}, question); err != nil {
				return err
			}
			res = one("--yes")
		}
		if res.Refused == nil && !asked.DryRun && word.Data == dataSettings {
			line, cerr := bridgeCarryDataMark(asked.Config, dev)
			if cerr != nil {
				fmt.Fprintf(os.Stderr, "lmice: %v; `lmice fleet apply --device %s` writes it\n", cerr, dev)
			} else if line != "" {
				fmt.Fprintf(os.Stderr, "lmice: %s\n", line)
			}
		}
		if err := bridgeShowOne(name, word, sub, dev, res.Answer, res.Refused, asked.JSON, out); err != nil {
			return err
		}
	}
	return nil
}

// bridgeAgentUses returns (name, how) for integrations installed and enabled here.
func bridgeAgentUses() [][2]string {
	home := fleetHome()
	var out [][2]string
	for _, p := range bridgeProducts() {
		if p.Bridge.Agent != "" && bridgeIntegrationAllowed(p.ID, home) && integrationBinary(p.Bridge.Command, home) != "" {
			out = append(out, [2]string{p.Name, p.Bridge.Agent})
		}
	}
	return out
}

// bridgeKeptDevice records a device whose cached bridge answer was reused, with its age in seconds.
type bridgeKeptDevice struct {
	Device string
	Age    uint64
}

// bridgeFindingsResult is one integration word's findings report for Attention.
type bridgeFindingsResult struct {
	Name   string
	Report bridgeFleetReport
	Kept   []bridgeKeptDevice
	Err    error
}

// bridgeFindings runs every integration word marked `findings = true` across the
// devices it covers (every fleet device for a fleet word, else this device),
// reusing each device's answer while younger than every seconds (0 disables reuse).
// Words rejected by allowed are skipped without running.
func bridgeFindings(config string, every uint64, allowed func(string) bool) []bridgeFindingsResult {
	var out []bridgeFindingsResult
	for _, entry := range bridgeWords() {
		if !entry.Word.Findings {
			continue
		}
		if allowed != nil && !allowed(entry.Name) {
			continue
		}
		keep := newBridgeKeep("findings-"+entry.Name, every, "")
		var devices []string
		if entry.Word.Fleet {
			_, machines, err := loadMachinesFrom(config)
			if err != nil {
				out = append(out, bridgeFindingsResult{Name: entry.Name, Err: err})
				continue
			}
			for _, m := range machines {
				if m.Kind == "device" {
					devices = append(devices, m.ID)
				}
			}
		} else {
			devices = []string{platform.DeviceName("")}
		}
		results := bridgeOnDevices(config, entry.Product, entry.Word, "", entry.Word.Run, devices, keep)
		rep := bridgeBuildReport(entry.Name, devices, results)
		var kept []bridgeKeptDevice
		for i, r := range results {
			if r.Age != nil {
				kept = append(kept, bridgeKeptDevice{Device: devices[i], Age: *r.Age})
			}
		}
		out = append(out, bridgeFindingsResult{Name: entry.Name, Report: rep, Kept: kept})
	}
	return out
}

// bridgeFleet runs the integration word providing capability across every fleet device.
func bridgeFleet(config, capability string) (bridgeFleetReport, error) {
	product, _, wordName, ok := bridgeProvider(capability)
	if !ok {
		return bridgeFleetReport{}, fmt.Errorf("no integration in components/ provides %s", capability)
	}
	if wordName == "" {
		return bridgeFleetReport{}, fmt.Errorf("%s is not an lmice word", capability)
	}
	_, word, ok := bridgeWord(wordName)
	if !ok {
		return bridgeFleetReport{}, fmt.Errorf("%s word %s not found", capability, wordName)
	}
	_, machines, err := loadMachinesFrom(config)
	if err != nil {
		return bridgeFleetReport{}, err
	}
	var devices []string
	for _, m := range machines {
		if m.Kind == "device" {
			devices = append(devices, m.ID)
		}
	}
	results := bridgeOnDevices(config, product, word, "", word.Run, devices, nil)
	return bridgeBuildReport(wordName, devices, results), nil
}

// bridgeNightlyOn reports whether the word providing capability has its nightly timer enabled here.
func bridgeNightlyOn(capability string) bool {
	word, ok := bridgeWordFor(capability)
	return ok && bridgeScheduled(word)
}

// Ensure fleetfile import is referenced for OwnFile consumers in guard.go.
var _ = fleetfile.OwnFile
