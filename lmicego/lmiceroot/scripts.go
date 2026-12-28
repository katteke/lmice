package lmiceroot

import _ "embed"

// What lmice-go uses of this package on every system, Windows too: the
// shell scripts it sends to a Linux machine and where lmice-root lives
// there. The helper itself (every other file here) is for Linux and macOS
// only: it has no meaning on Windows, so those files carry `!windows` and
// lmice.exe builds without them (ADR 0122's addendum).

// Path is where lmice-root is installed, root-owned, and the one program
// the sudoers line names.
const Path = "/usr/libexec/linuxmice/lmice-root"

// CallerScript is caller.sh, the same choice for shell scripts: `lmroot
// VERB` and `$lmr`. Probes and lmice's own scripts start with it.
//
//go:embed caller.sh
var CallerScript string

// SnapshotReadOnly is the line a read-only shell script puts before
// CallerScript: with a fresh snapshot of the probe service (ADR 0123 part
// a), caller.sh then asks sudo nothing first ($lmr is "snapshot", and lmroot
// sends a read the snapshot lacks through sudo -n), as ReadAccess does in Go.
const SnapshotReadOnly = "lmr_reads=1\n"

// InstallScript installs lmice-root on a machine, run as root there by
// `lmice root install` (and by the container test, the same way).
//
//go:embed install.sh
var InstallScript string

// ProbeInstallScript installs lmice-probe.service (ADR 0123 part a), run
// as root there by `lmice root install --probe`.
//
//go:embed probe-install.sh
var ProbeInstallScript string

// FactsScript is the root-only half of lmice describe, and UserFactsScript
// one account's own files. lmice-go sends both inside describe's probe for
// a machine without lmice-root, where they run through sudo -n as before.
//
// It starts with PacmanLib, for an Arch family system.
var FactsScript = PacmanLib + factsText

//go:embed facts.sh
var factsText string

// PacmanLib is pacman.sh: the readers of pacman's own files (its database,
// log and settings) that the probes of an Arch family system use, put
// before each probe that needs them.
//
//go:embed pacman.sh
var PacmanLib string

//go:embed facts-user.sh
var UserFactsScript string

// ActorsScript is actors.sh: what the units a person added act on (lmice
// describe, tweaks, events, services logs). lmice-go sends it after
// describe's probe; lmice-probe.service runs it as root over the system's
// units for the snapshot (actors.go), so a root-only script a unit names is
// read without sudo.
//
//go:embed actors.sh
var ActorsScript string
