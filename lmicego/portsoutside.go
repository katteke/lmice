// lmice ports outside: a machine's listeners tried from outside it. From
// the machine lmice runs on, a TCP connection to each public IPv4 address
// of the machine (the probe's ipv4= facts) on each port that listens on
// every interface and that its public_ports do not list: such a port
// should not answer, whatever ufw, Docker's DOCKER-USER chain or a
// provider's firewall in front were read to say. A port that answers is a
// finding (lmice services --fleet, so Attention, on its regular run).
//
// It sees what an outsider sees over IPv4 only: IPv6 is tried from
// nowhere (there is no outside vantage point with IPv6 here), and UDP not
// at all (a dropped datagram and a closed port look alike); the report
// says so instead of reading as clean.
//
//	lmice ports outside -d D [-o json]
package main

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// outsideTimeout is how long one connection may take: a port the firewall
// drops never answers, so this is what a dropped port costs (all are tried
// at once).
const outsideTimeout = 3 * time.Second

// outsideDial tries one TCP connection over IPv4 and says whether it was
// accepted; a variable the tests replace (they reach no network).
var outsideDial = func(address string) bool {
	c, err := net.DialTimeout("tcp4", address, outsideTimeout)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// OutsideProbe is what lmice ports outside found, in lmice ports' JSON as
// outside and in lmice services --fleet's finding.
type OutsideProbe struct {
	// From is the machine the connections came from.
	From string `json:"from"`
	// Addresses are the machine's public IPv4 addresses.
	Addresses []string `json:"addresses"`
	// Tried are the ADDRESS:PORT tried over TCP, each meant to be closed.
	Tried []string `json:"tried"`
	// Answered are those that accepted a connection.
	Answered []string `json:"answered"`
	// NotProbed is what this probe cannot see, said plainly.
	NotProbed []string `json:"not_probed"`
	Detail    string   `json:"detail"`
}

// publicIPv4 are the public IPv4 addresses among the probe's ipv4= facts
// (`eth0 192.0.2.10/32`): global ones that are not private, the tailnet's
// (100.64.0.0/10) or link-local.
func publicIPv4(facts []string) []string {
	var out []string
	for _, a := range facts {
		fields := strings.Fields(a)
		if len(fields) < 2 {
			continue
		}
		host, _, _ := strings.Cut(fields[1], "/")
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			continue
		}
		if !slices.Contains(out, ip.String()) {
			out = append(out, ip.String())
		}
	}
	return out
}

// declaredPublic: public_ports lists the port for the protocol (PORT/PROTO
// or PORT alone, for both).
func declaredPublic(public []string, port uint16, proto string) bool {
	return slices.Contains(public, fmt.Sprintf("%d/%s", port, proto)) || slices.Contains(public, fmt.Sprint(port))
}

// outsideProbe tries the machine's closed ports from here (from names this
// machine); nil when the machine has no public IPv4 address or is this
// machine (a connection to itself proves nothing).
func outsideProbe(from string, r PortsReport, public []string) *OutsideProbe {
	addresses := publicIPv4(r.IPv4)
	if len(addresses) == 0 || from == r.Device {
		return nil
	}
	var ports []int
	udp := false
	for _, p := range r.Ports {
		if !reachedFromOutside(p.Reach) || portFamily(p.Address) == "ipv6" || declaredPublic(public, p.Port, p.Proto) {
			continue
		}
		if p.Proto != "tcp" {
			udp = true
			continue
		}
		if !slices.Contains(ports, int(p.Port)) {
			ports = append(ports, int(p.Port))
		}
	}
	sort.Ints(ports)
	o := &OutsideProbe{From: from, Addresses: addresses, Tried: []string{}, Answered: []string{}, NotProbed: []string{}}
	for _, a := range addresses {
		for _, p := range ports {
			o.Tried = append(o.Tried, net.JoinHostPort(a, strconv.Itoa(p)))
		}
	}
	answered := make([]bool, len(o.Tried))
	var wg sync.WaitGroup
	for i, target := range o.Tried {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answered[i] = outsideDial(target)
		}()
	}
	wg.Wait()
	for i, target := range o.Tried {
		if answered[i] {
			o.Answered = append(o.Answered, target)
		}
	}
	if publicIPv6(r.IPv6) {
		o.NotProbed = append(o.NotProbed, "IPv6: no vantage point outside with IPv6 here, so lmice ports' reading of the rules is all there is")
	}
	if udp {
		o.NotProbed = append(o.NotProbed, "UDP: a dropped datagram and a closed port look alike")
	}
	switch {
	case len(o.Tried) == 0:
		o.Detail = fmt.Sprintf("from %s over IPv4 (%s): no TCP port meant to be closed listens on every interface", from, strings.Join(addresses, ", "))
	case len(o.Answered) == 0:
		o.Detail = fmt.Sprintf("from %s over IPv4: %d tried (%s), none answered", from, len(o.Tried), strings.Join(o.Tried, ", "))
	default:
		o.Detail = fmt.Sprintf("from %s over IPv4: %s answered (%d tried)", from, strings.Join(o.Answered, ", "), len(o.Tried))
	}
	if len(o.NotProbed) > 0 {
		o.Detail += "; not tried: " + strings.Join(o.NotProbed, "; ")
	}
	return o
}

// outsideFinding is a probe's answered ports as one critical finding of
// lmice services --fleet (rule answers-outside); none when nothing
// answered.
func outsideFinding(m Machine, o *OutsideProbe) (ServiceFinding, bool) {
	if o == nil || len(o.Answered) == 0 {
		return ServiceFinding{}, false
	}
	return ServiceFinding{
		Rule:      "answers-outside",
		Key:       m.ID,
		Severity:  "critical",
		Device:    m.ID,
		Instances: []ServiceInstance{},
		Title:     fmt.Sprintf("%s: %s answers from the internet", m.ID, strings.Join(o.Answered, ", ")),
		Detail:    "A connection " + o.Detail + ". Each is a port public_ports does not list.",
		Fix: fmt.Sprintf("lmice ports -d %s shows the rules: close it in ufw (in DOCKER-USER for a port Docker forwards) and in the provider's firewall (lmice ports wall -d %s), or, when it is meant to be public, list it in public_ports; lmice ports outside -d %s tries again",
			m.ID, m.ID, m.ID),
	}, true
}

// runPortsOutside is lmice ports outside -d D: exit 4 when a port answers.
func runPortsOutside(opts cli.Options, out io.Writer) error {
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		return cli.UsageError("lmice ports outside reads a Linux machine's listeners; " + m.ID + " is a Windows PC")
	}
	output, err := portsAnswer(m, this)
	if err != nil {
		return err
	}
	r := parsePorts(m.ID, output)
	decls, _ := fleetDeclarations()
	o := outsideProbe(this, r, decls[m.ID].PublicPorts)
	if o == nil {
		reason := "it has no public IPv4 address (behind a router or NAT: the router decides)"
		if m.ID == this {
			reason = "it is this machine; run it from another one"
		}
		return fmt.Errorf("%s is not tried from outside: %s", m.ID, reason)
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, o); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(out, "%s from outside: %s\n", m.ID, o.Detail); err != nil {
		return err
	}
	if len(o.Answered) > 0 {
		return cli.ErrFound
	}
	return nil
}
