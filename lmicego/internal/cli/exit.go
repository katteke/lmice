package cli

import (
	"errors"
	"fmt"
)

// Exit codes, the same as lmice's: 0 done, 1 failed, 2 usage error, 3 needs
// approval, 4 found something. ExitCode maps an error to one of them.

// Answered is how a command ended after it printed its answer (clean's
// plan, shown when the removal needs approval or was declined): with -o
// json stdout stays that one document, as lmice keeps it.
type Answered struct{ Err error }

func (a Answered) Error() string { return a.Err.Error() }

func (a Answered) Unwrap() error { return a.Err }

// UsageError is a command line lmice-go cannot read: exit 2.
type UsageError string

func (e UsageError) Error() string { return string(e) }

var (
	// ErrPlanned: -n stopped a change after saying what it would do (exit 0).
	ErrPlanned = errors.New("dry run: nothing changed")
	// ErrNeedsApproval: no terminal to ask on and no -y (exit 3).
	ErrNeedsApproval = errors.New("not done: it needs approval")
	// ErrDeclined: the person said no (exit 1).
	ErrDeclined = errors.New("nothing changed")
	// ErrFound ends a look that found something (exit 4), after its answer.
	ErrFound = errors.New("found something")
)

// RemoteExit is how a command run on the fleet ended: with its own exit
// code, its output already shown.
type RemoteExit struct{ Code int }

func (e RemoteExit) Error() string {
	return fmt.Sprintf("the fleet's lmice ended with exit %d", e.Code)
}

// CommandExit is a command's own exit code passed on (1 to 255): lmice
// vault run's command, lmice sandbox run's script.
type CommandExit struct {
	Code int
	Msg  string
}

func (e CommandExit) Error() string { return e.Msg }

// ExitCode is the exit code lmice ends with after err.
func ExitCode(err error) int {
	var usage UsageError
	var remote RemoteExit
	var command CommandExit
	switch {
	case err == nil, errors.Is(err, ErrPlanned):
		return 0
	case errors.As(err, &remote):
		// The fleet's lmice said it already; its code is the answer.
		return remote.Code
	case errors.As(err, &command):
		// lmice vault run passes its command's own code on.
		return min(max(command.Code, 1), 255)
	case errors.As(err, &usage):
		return 2
	case errors.Is(err, ErrNeedsApproval):
		return 3
	case errors.Is(err, ErrFound):
		return 4
	}
	return 1
}
