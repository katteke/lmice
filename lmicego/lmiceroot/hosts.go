//go:build !windows

package lmiceroot

// The verb itself (the block's text is hostsblock.go's, which lmice-go also
// reads on any system).

import (
	"fmt"
	"os"
	"time"
)

func runHosts(c *call, args []string) error {
	if len(args) == 0 {
		return refuse("hosts block HOST..., hosts off or hosts status")
	}
	switch args[0] {
	case "status":
		if len(args) > 1 {
			return refuse("hosts status takes no arguments")
		}
		raw, err := os.ReadFile(HostsFile)
		if err != nil {
			return err
		}
		for _, h := range HostsBlocked(string(raw)) {
			fmt.Fprintln(c.stdout, "blocked="+h)
		}
		return nil
	case "block", "off":
		var hosts []string
		if args[0] == "block" {
			hosts = args[1:]
			if len(hosts) == 0 {
				return refuse("hosts block names the hosts (hosts off takes the block out)")
			}
		} else if len(args) > 1 {
			return refuse("hosts off takes no arguments")
		}
		raw, err := os.ReadFile(HostsFile)
		if err != nil {
			return err
		}
		text, err := HostsWithBlock(string(raw), hosts)
		if err != nil {
			return refuse("%v", err)
		}
		c.words = append(c.words, args...)
		if text == string(raw) {
			fmt.Fprintln(c.stdout, "unchanged=yes")
			return nil
		}
		info, err := os.Stat(HostsFile)
		if err != nil {
			return err
		}
		if bak := HostsFile + ".bak-" + time.Now().Format("20060102"); !exists(bak) {
			if err := writeFile(bak, string(raw), info.Mode().Perm()); err != nil {
				return fmt.Errorf("keeping the old file as %s: %w", bak, err)
			}
		}
		if err := writeFile(HostsFile, text, info.Mode().Perm()); err != nil {
			return err
		}
		fmt.Fprintf(c.stdout, "blocked_count=%d\n", len(HostsBlocked(text)))
		return nil
	}
	return refuse("hosts %q: block, off or status", args[0])
}
