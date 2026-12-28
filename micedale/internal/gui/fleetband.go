package gui

// Which fleet this GUI is of, never hidden (a colour per fleet, so it is
// always clear which lmice the user is on): every page carries its
// fleet's name in its colour as a band at the top and in the tab's title. One
// GUI per fleet, each its own server, address and sign-in: this one is the
// fleet of the machine it runs on, as `lmice gui -o json` names it (its
// [fleet] name, label and color, or a colour made from its name).

import (
	"context"
	"encoding/json"
	"html"
	"regexp"
	"strings"
	"sync"
	"time"
)

// fleetIdentity is the fleet a page is of.
type fleetIdentity struct{ Name, Label, Color string }

var bandColor = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// fleetIdentityFrom reads `lmice gui -o json`: this machine's own fleet (or
// the one it is a member of); none when it names no such fleet.
func fleetIdentityFrom(raw []byte) fleetIdentity {
	var r struct {
		Fleets []struct {
			Name, Label, Color, Kind string
		} `json:"fleets"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return fleetIdentity{}
	}
	for _, f := range r.Fleets {
		if (f.Kind == "own" || f.Kind == "member") && f.Name != "" && bandColor.MatchString(f.Color) {
			label := f.Label
			if label == "" {
				label = f.Name
			}
			return fleetIdentity{f.Name, label, f.Color}
		}
	}
	return fleetIdentity{}
}

// fleetIdentityLookup asks lmice which fleet this machine's is (a variable:
// a test runs no lmice).
var fleetIdentityLookup = func(ctx context.Context) fleetIdentity {
	view := RunLinuxMiceView(ctx, "gui", []string{"gui", "--format", "json"}, 5*time.Second)
	return fleetIdentityFrom(view.Data)
}

var fleetIdentityCache struct {
	sync.Mutex
	id fleetIdentity
	at time.Time
	// looking: a lookup runs in the background.
	looking bool
}

// fleetIdentityTTL is how long the fleet's identity counts as fresh.
const fleetIdentityTTL = 5 * time.Minute

// currentFleetIdentity is the fleet's, looked up again every five minutes.
// Only the very first page waits for lmice (about 0.4 s, up to 5 s on a
// busy machine); after that a page is served with the last answer at once
// and an expired one is looked up again in the background, so no page
// waits for it.
func currentFleetIdentity(ctx context.Context) fleetIdentity {
	fleetIdentityCache.Lock()
	defer fleetIdentityCache.Unlock()
	if fleetIdentityCache.at.IsZero() {
		fleetIdentityCache.id, fleetIdentityCache.at = fleetIdentityLookup(ctx), time.Now()
		return fleetIdentityCache.id
	}
	if time.Since(fleetIdentityCache.at) >= fleetIdentityTTL && !fleetIdentityCache.looking {
		fleetIdentityCache.looking = true
		go func() {
			id := fleetIdentityLookup(context.Background())
			fleetIdentityCache.Lock()
			fleetIdentityCache.id, fleetIdentityCache.at, fleetIdentityCache.looking = id, time.Now(), false
			fleetIdentityCache.Unlock()
		}()
	}
	return fleetIdentityCache.id
}

// fleetIdentity is currentFleetIdentity, and after a restart it starts from
// the answer to `lmice gui` the server keeps (its "local" view, made on the
// warm cycle and kept on disk) instead of waiting for lmice: the first page
// after an update is served at once too, and the answer is looked up again
// in the background when it is past its time.
func (s *Server) fleetIdentity(ctx context.Context) fleetIdentity {
	if s != nil && s.linuxmice != nil {
		fleetIdentityCache.Lock()
		unknown := fleetIdentityCache.at.IsZero()
		fleetIdentityCache.Unlock()
		if unknown {
			view, _, ok := s.linuxmice.getAny(strings.Join(linuxmiceViews["local"], "\x00"))
			made, err := time.Parse(time.RFC3339, view.GeneratedAt)
			if id := fleetIdentityFrom(view.Data); ok && err == nil && id.Name != "" {
				fleetIdentityCache.Lock()
				if fleetIdentityCache.at.IsZero() {
					fleetIdentityCache.id, fleetIdentityCache.at = id, made
				}
				fleetIdentityCache.Unlock()
			}
		}
	}
	return currentFleetIdentity(ctx)
}

// withFleetBand puts the fleet's name in its colour at the top of a page
// and in its title; a page of no known fleet stays as it is. The fleet's
// own name follows its label only where the two differ.
func withFleetBand(page string, id fleetIdentity) string {
	if id.Name == "" || !bandColor.MatchString(id.Color) {
		return page
	}
	label := html.EscapeString(id.Label)
	name := ""
	if !strings.EqualFold(strings.TrimSpace(id.Label), id.Name) {
		name = ` <span style="font-weight:400;opacity:.85">· fleet ` + html.EscapeString(id.Name) + `</span>`
	}
	band := `<div class="fleet-band" role="note" aria-label="Fleet" style="background:` + id.Color + `;color:#fff;font:600 14px/1.6 system-ui,sans-serif;padding:4px 14px;letter-spacing:.02em">` + label + name + `</div>`
	page = strings.Replace(page, "<body>", "<body>\n  "+band, 1)
	if i := strings.Index(page, "<title>"); i >= 0 {
		page = page[:i+len("<title>")] + label + " · " + page[i+len("<title>"):]
	}
	return page
}
