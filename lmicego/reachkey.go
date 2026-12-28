package main

// `lmice fleet reach PC --controller -y` for a Windows PC of the fleet that
// handed in no key: this controller reaches the PC over its SSH already
// (lmice's join put the fleet key there), so it makes the PC's own key on
// the PC itself, as the reach line would (reach-key.ps1), reads its public
// line and the PC's address on the fleet's networks, and goes on as with
// --key and --from. It extends fleet reach's controller path (reach.go,
// reachcontroller.go): without it the reach line had to be run at the PC
// for this one step.

import (
	"cmp"
	_ "embed"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"net"
	"net/netip"
	"strings"
	"time"
)

//go:embed reach-key.ps1
var reachKeyScript string

// reachKeyFor is reach-key.ps1 filled in: make the key or only read it, and
// the PC's name for the key's comment (a cli.PlainName, so nothing in it ends
// the quotes). Its comment lines stay here, as wsl-stop.ps1's do.
func reachKeyFor(create bool, pc string) string {
	var code []string
	for _, line := range strings.Split(reachKeyScript, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	s := strings.Replace(strings.Join(code, "\n"), "@MAKE@", map[bool]string{true: "$true", false: "$false"}[create], 1)
	return strings.Replace(s, "@NAME@", pc, 1)
}

// pcKey is what reach-key.ps1 answered.
type pcKey struct {
	Pub, Made, None string
	IPs             []string
}

// parsePCKey reads reach-key.ps1's lines.
func parsePCKey(output string) (pcKey, error) {
	var k pcKey
	for _, kv := range probe.TrimmedLines(output) {
		name, value := kv.Key, kv.Value
		switch name {
		case "ip":
			k.IPs = append(k.IPs, value)
		case "pub":
			k.Pub = value
		case "made":
			k.Made = value
		case "none":
			k.None = value
		case "error":
			return k, fmt.Errorf("%s", value)
		}
	}
	if k.Pub == "" && k.None == "" {
		return k, fmt.Errorf("no key was read: %s", cmp.Or(lastLine(output), "no answer"))
	}
	return k, nil
}

// readPCKey runs reach-key.ps1 on the PC over its SSH (a variable: a test
// never reaches a device).
var readPCKey = func(m Machine, this string, create bool) (pcKey, error) {
	output, _, err := scriptOn(m, this, "", reachKeyFor(create, m.ID), 60*time.Second)
	if err != nil {
		return pcKey{}, err
	}
	return parsePCKey(output)
}

// pcFleetAddress is the PC's first address on the fleet's networks, in the
// networks' order, as the reach line picks it (install.ps1's
// Get-FleetAddress); "" when it has none there.
func pcFleetAddress(nets []netip.Prefix, ips []string) string {
	for _, n := range nets {
		for _, s := range ips {
			if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
				if p, ok := fleetNetworkOf([]netip.Prefix{n}, ip); ok && p == n {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// pcKeyPending is a controller PC whose key this controller reads or makes
// over its SSH: the PC, its address, the key line when it is there already,
// and what the plan says about it.
type pcKeyPending struct {
	m    Machine
	this string
	line string
	from string
	said string
}

// controllerKeyFromPC reads a Windows PC of the fleet over its SSH for its
// own key and its address on the fleet's networks, making nothing. why is
// reachRequest's error, returned when the PC is no Windows PC of the fleet
// that this controller can reach, so the step to take stays as it was.
func controllerKeyFromPC(pc string, nets []netip.Prefix, why error) (pcKeyPending, error) {
	this, machines, err := loadMachines()
	if err != nil {
		return pcKeyPending{}, why
	}
	m, err := findMachine(machines, pc)
	if err != nil || !m.Windows || m.Refused != "" || strings.EqualFold(m.ID, this) {
		return pcKeyPending{}, why
	}
	if m.leftAlone() != "" {
		return pcKeyPending{}, cli.UsageError(fmt.Sprintf("%s; and %s is offline (%s), so its key cannot be made over its SSH either", why.Error(), pc, m.leftAlone()))
	}
	k, err := readPCKey(m, this, false)
	if err != nil {
		return pcKeyPending{}, fmt.Errorf("%s did not answer over its SSH for its key (%v); %s", pc, err, why.Error())
	}
	p := pcKeyPending{m: m, this: this, from: pcFleetAddress(nets, k.IPs)}
	if p.from == "" {
		return pcKeyPending{}, fmt.Errorf("%s has no IPv4 address on %s (it named %s), so its key could be let in from nowhere: sign it in to the fleet's network, then lmice fleet reach %s --controller -y again", pc, networksText(nets), cmp.Or(strings.Join(k.IPs, ", "), "none"), pc)
	}
	if k.Pub != "" {
		p.line = k.Pub
		p.said = fmt.Sprintf(" (its own key, read on %s over its SSH from %%USERPROFILE%%\\.local\\state\\linuxmice\\fleet\\id_ed25519.pub)", pc)
	} else {
		p.said = fmt.Sprintf(" (made on %s itself over its SSH first, as its reach line would: Windows' ssh-keygen, ed25519, no passphrase, comment lmice-reach@%s, at %s; the private key never leaves the PC)", pc, pc, k.None)
	}
	return p, nil
}

// makeKey makes the key on the PC (a key there is never replaced) and returns
// its public line.
func (p *pcKeyPending) makeKey() (string, error) {
	k, err := readPCKey(p.m, p.this, true)
	if err != nil {
		return "", fmt.Errorf("%s: making its key over its SSH: %v", p.m.ID, err)
	}
	if k.Pub == "" {
		return "", fmt.Errorf("%s: its key was not made (%s)", p.m.ID, cmp.Or(k.None, "no answer"))
	}
	return k.Pub, nil
}

// pcKeyLine is the PC's public line as fleet reach takes it: the key with
// lmice's own comment (as the reach line prints it), whatever comment the
// file had.
func pcKeyLine(pub, pc string) string {
	f := strings.Fields(pub)
	if len(f) < 2 {
		return pub
	}
	return f[0] + " " + f[1] + " lmice-reach@" + pc
}
