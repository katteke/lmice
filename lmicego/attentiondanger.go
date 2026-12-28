package main

// attentionServers are the names of the fleet's servers (kind "server" in
// the fleet file), for attention.Danger; none when the list can't be read.
var attentionServers = func(config string) map[string]bool {
	servers := map[string]bool{}
	inv, err := goFleetList(config)
	if err != nil {
		return servers
	}
	for _, m := range inv.Machines {
		if m.Kind == "server" {
			servers[m.ID] = true
		}
	}
	return servers
}
