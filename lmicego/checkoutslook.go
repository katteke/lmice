// lmice checkouts on lmice.exe: the look and update the Linux lmice has
// (crates/lmice/src/features/checkouts.rs), for the PC lmice.exe runs on:
// the fleet file's checkouts of this device, read (or fast-forwarded) by the
// integration that answers git.checkouts.read (git.checkouts.update), as
// lmice never does the git work itself; its answer in the Linux lmice's
// report (linuxmice.checkouts.v1).
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	checkoutsRead      = "git.checkouts.read"
	checkoutsCached    = "git.checkouts.cached"
	checkoutsSchema    = "linuxmice.checkouts.v1"
	checkoutsReadLimit = 3 * time.Minute
)

// CheckoutRow is one checkout, as the Linux lmice's Checkout.
type CheckoutRow struct {
	Device     string `json:"device"`
	Entry      string `json:"entry"`
	State      string `json:"state"`
	Branch     string `json:"branch"`
	Behind     int    `json:"behind"`
	Ahead      int    `json:"ahead"`
	Changed    int    `json:"changed"`
	Head       string `json:"head"`
	Upstream   string `json:"upstream"`
	Detail     string `json:"detail"`
	NotFetched bool   `json:"not_fetched"`
}

// CheckoutsReport is lmice checkouts' answer.
type CheckoutsReport struct {
	SchemaVersion string        `json:"schema_version"`
	Checkouts     []CheckoutRow `json:"checkouts"`
	Detail        string        `json:"detail"`
}

// runIntegration runs an integration's program; a variable: tests answer.
var runIntegration = func(program string, args []string, timeout time.Duration) ([]byte, error) {
	cmd := exec.Command(program, args...)
	if home, err := os.UserHomeDir(); err == nil {
		cmd.Dir = home
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil && out.Len() == 0 {
			return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(errOut.String()))
		}
		return out.Bytes(), nil
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("no answer within %s", timeout)
	}
}

// checkoutsLook reads this PC's checkouts as word asks: read (fetched
// first), cached (as of the last fetch) or update (fast-forwards).
func checkoutsLook(opts cli.Options, out io.Writer, word string) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this := platform.DeviceName("")
	paths, err := checkoutsOf(this)
	if err != nil {
		return err
	}
	update := word == checkoutsUpdate
	a, ok := bridgeFor(componentsDir(), word, disabledIntegrations(home))
	if !ok {
		return fmt.Errorf("nothing answers %s here (git management is off or not installed): lmice integrations names what does", word)
	}
	program := findProgram(home, a.Command)
	if program == "" {
		return fmt.Errorf("%s is not installed here: %s", a.Command, cmp.Or(a.Install, "lmice tools roll "+a.Command))
	}
	if update {
		question := fmt.Sprintf("Fast-forward the checkouts of %s that are behind and have no local changes or commits, and follow a rewritten upstream where the checkout has nothing of its own, its old history kept in a bundle beside it (%s, through %s)?", this, strings.Join(paths, ", "), a.Command)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("checkouts.update", question, err) }()
	}
	args := append(append(append([]string{}, a.Words...), paths...), "--format", "json")
	raw, err := runIntegration(program, args, checkoutsReadLimit)
	if err != nil {
		return fmt.Errorf("%s %s: %v", a.Command, strings.Join(a.Words, " "), err)
	}
	report, err := checkoutsReportFrom(this, raw)
	if err != nil {
		return fmt.Errorf("%s's answer did not read: %v", a.Command, err)
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, checkoutsText(report))
	return err
}

// checkoutsReportFrom reads an integration's answer (its data.checkouts,
// its own response schema) into the Linux lmice's report.
func checkoutsReportFrom(device string, raw []byte) (CheckoutsReport, error) {
	var answer struct {
		Outcome string `json:"outcome"`
		Data    struct {
			Checkouts []struct {
				Path     string `json:"path"`
				State    string `json:"state"`
				Branch   string `json:"branch"`
				Behind   int    `json:"behind"`
				Ahead    int    `json:"ahead"`
				Changed  int    `json:"changed"`
				Head     string `json:"head"`
				Upstream string `json:"upstream"`
				Detail   string `json:"detail"`
			} `json:"checkouts"`
		} `json:"data"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	start := bytes.IndexByte(raw, '{')
	if start < 0 {
		return CheckoutsReport{}, fmt.Errorf("no JSON in %q", strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw[start:], &answer); err != nil {
		return CheckoutsReport{}, err
	}
	if answer.Error != nil && answer.Error.Message != "" {
		return CheckoutsReport{}, fmt.Errorf("%s", answer.Error.Message)
	}
	r := CheckoutsReport{SchemaVersion: checkoutsSchema, Checkouts: []CheckoutRow{}}
	counts := map[string]int{}
	for _, c := range answer.Data.Checkouts {
		r.Checkouts = append(r.Checkouts, CheckoutRow{Device: device, Entry: c.Path, State: c.State, Branch: c.Branch, Behind: c.Behind, Ahead: c.Ahead, Changed: c.Changed, Head: c.Head, Upstream: c.Upstream, Detail: c.Detail})
		counts[c.State]++
	}
	var parts []string
	for _, s := range []string{"current", "followed", "behind", "rewritten", "rewritten-left", "ahead", "diverged", "changed", "missing", "no-upstream", "error"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	r.Detail = fmt.Sprintf("%d checkout(s) on %s: %s", len(r.Checkouts), device, strings.Join(parts, ", "))
	return r, nil
}

func checkoutsText(r CheckoutsReport) string {
	var b strings.Builder
	b.WriteString(r.Detail + "\n")
	width := 0
	for _, c := range r.Checkouts {
		width = max(width, len(c.Entry))
	}
	for _, c := range r.Checkouts {
		detail := c.Detail
		if detail == "" {
			detail = c.Head
		}
		fmt.Fprintf(&b, "  %-*s  %-14s %s\n", width, c.Entry, c.State, detail)
	}
	return b.String()
}
