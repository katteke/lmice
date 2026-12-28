// Package cli is the command-line core every lmice command shares: the
// options a command gets (Options) and how a command line becomes them
// (Parse, ParseExecAware), how it ends (UsageError, Answered, ErrPlanned,
// ErrNeedsApproval, ErrDeclined, ErrFound, RemoteExit, CommandExit, and
// ExitCode, which turns each into lmice's exit code), the one question
// before a change (Approve), JSON output (WriteJSON), and the small checks
// every command makes (WantsHelp, PlainName, Terminal).
//
// What belongs here: code a feature package (vault, backups, ...) needs to
// be an lmice command, that reads nothing of the fleet. What does not: the
// command list, choosing the command a line names, devices, fleets, the
// change log (internal/changes) and anything that reads a config file.
// Where the core needs the fleet, main sets a hook at startup (FleetNamed,
// FleetTag in approve.go) and the core works without it.
package cli

// Options are the global flags lmice passes on, plus the command's own.
type Options struct {
	JSON bool
	Yes  bool
	// DryRun makes approve answer no after saying what would be done:
	// --dry-run used to be dropped, so --dry-run --yes changed the power
	// profile.
	DryRun  bool
	Devices []string
	Fleet   bool
	// In is the fleet a PC that reaches several runs the command in
	// (--in NAME, reachfleets.go).
	In string
	// Config is another fleet inventory file than this device's own.
	Config string
	Rest   []string
	// NameAt is where the command's name stands in the command line (the
	// fleet word is taken out there, main's fleetword.go). Set by main's
	// parse; a command does not read it.
	NameAt int
}
