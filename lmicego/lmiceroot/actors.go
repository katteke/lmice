//go:build !windows

package lmiceroot

// The snapshot's acts of the system's units (ADR 0123 part a): actors.sh
// run as root over /etc/systemd/system, so the scripts root alone may read
// (a hook in /etc/wireguard, 0700) are read here and not through sudo in
// every describe, services and tweaks run, three sudo commands a script
// each before. Only actors.sh's acts lines are kept: what a unit acts on
// and through which script, never a line of a script.

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"
)

// ActorsFile holds actors.sh's "runs<TAB>acts<TAB>..." lines for the
// system's units, as root read them.
const ActorsFile = "actors"

// actorsEnv is added to the script's environment (a test points
// ACTORS_ROOT at a made-up system).
var actorsEnv []string

func takeActors(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// $ACTS is restarts.sh's; the probe has no use for it.
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "ACTORS_SCOPE=system\nT=\n"+ActorsScript+"\nrm -f \"$ACTS\"\n")
	cmd.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}, actorsEnv...)
	cmd.Dir = "/"
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, nil
	if err := cmd.Run(); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, line := range lines(out.String()) {
		if strings.HasPrefix(line, "runs\tacts\t") {
			b.WriteString(line + "\n")
		}
	}
	return b.String(), nil
}
