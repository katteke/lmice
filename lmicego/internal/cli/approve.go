package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Hooks main sets at startup, so the question names the fleet on a machine
// of several fleets (main's fleetnamed.go and fleetword.go). Without them
// the question is printed as it is.
var (
	// FleetNamed is text with the fleet word in each of its lmice commands.
	FleetNamed = func(text string) string { return text }
	// FleetTag is the "[fleet] " before a question on stream, "" with none.
	FleetTag = func(stream *os.File) string { return "" }
)

// ChangeApproved is set once this run's change is approved (Approve said
// yes): from then on a held device takes no step (main's runOn,
// Machine.leftAlone). main's run sets it back for each command.
var ChangeApproved bool

// PlanDoc is a plan with -o json, when the command printed no JSON of its
// own: the plan line and the whole question, nothing done.
type PlanDoc struct {
	Schema   string `json:"schema_version"`
	DryRun   bool   `json:"dry_run"`
	Executed bool   `json:"executed"`
	Plan     string `json:"plan"`
	Question string `json:"question"`
}

// PendingPlan is the plan Approve said under -n -o json, for main's run to
// write when stdout is still empty.
var PendingPlan *PlanDoc

// Approve is the one question before a change, the same as lmice's: -n says
// what it would do and answers no (exit 0), -y answers yes, a terminal is
// asked [y/N], and without one it says what it would do and answers no
// (exit 3).
func Approve(opts Options, question string) error {
	plan := FleetNamed(strings.TrimSpace(strings.SplitN(question, "?", 2)[0]))
	// A machine of several fleets says in which one (main's fleetword.go).
	tag := FleetTag(os.Stderr)
	switch {
	case opts.DryRun:
		fmt.Fprintln(os.Stderr, tag+"dry run, would:", plan)
		if opts.JSON {
			// -o json answers in JSON, a plan too: run writes it when the
			// command wrote no JSON of its own.
			PendingPlan = &PlanDoc{"linuxmice.plan.v1", true, false, plan, question}
		}
		return ErrPlanned
	case opts.Yes:
		ChangeApproved = true
		return nil
	case !Terminal(os.Stdin) || !Terminal(os.Stderr):
		fmt.Fprintln(os.Stderr, tag+"needs approval:", plan)
		return ErrNeedsApproval
	}
	fmt.Fprintf(os.Stderr, "%s%s [y/N] ", tag, FleetNamed(question))
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes", "j", "ja":
		ChangeApproved = true
		return nil
	}
	return ErrDeclined
}
