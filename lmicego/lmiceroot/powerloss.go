//go:build !windows

package lmiceroot

// The snapshot's read of the firmware's power-loss setting (ADR 0123 part
// a): what the machine does when power comes back (After Power Loss, AC
// Recovery ...). The kernel shows a firmware attribute's current value to
// root alone; lmice power recover reads it in every Attention run, a sudo
// command each before.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PowerLossFile holds the attribute lmice power recover judges, two lines:
//
//	attr PATH    the attribute's folder in /sys/class/firmware-attributes
//	value VALUE  its current value
//
// No lines where the firmware offers none.
const PowerLossFile = "power-loss"

// firmwareAttributes is where the kernel lists them (tests point it
// elsewhere).
var firmwareAttributes = "/sys/class/firmware-attributes"

// PowerLossName: an attribute's name is the power-loss setting, as
// powerrecover.go's probe matches it (lower case, without spaces, _ and -).
func PowerLossName(name string) bool {
	n := strings.NewReplacer(" ", "", "_", "", "-", "").Replace(strings.ToLower(name))
	for _, part := range []string{"afterpowerloss", "acrecovery", "acpwrrcvry", "acpowerrecovery", "restoreonacpowerloss", "afterpowerfailure"} {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

func takePowerLoss(context.Context) (string, error) {
	attrs, _ := filepath.Glob(filepath.Join(firmwareAttributes, "*", "attributes", "*"))
	for _, a := range attrs {
		if info, err := os.Stat(a); err != nil || !info.IsDir() || !PowerLossName(filepath.Base(a)) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(a, "current_value"))
		if err != nil {
			return "", err
		}
		value := strings.TrimSpace(string(raw))
		if strings.ContainsAny(a+value, "\n") {
			return "", nil
		}
		return fmt.Sprintf("attr %s\nvalue %s\n", a, value), nil
	}
	return "", nil
}
