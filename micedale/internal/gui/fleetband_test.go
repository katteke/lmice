package gui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// No test asks a real lmice which fleet this is.
func init() {
	fleetIdentityLookup = func(context.Context) fleetIdentity { return fleetIdentity{} }
}

func TestThePageSaysWhichFleetItIs(t *testing.T) {
	raw := []byte(`{"fleets":[{"name":"acmefleet","label":"Acmefleet <b>","color":"#2563eb","kind":"reached"},{"name":"workfleet","label":"","color":"#0f766e","kind":"own"}]}`)
	id := fleetIdentityFrom(raw)
	if id != (fleetIdentity{"workfleet", "workfleet", "#0f766e"}) {
		t.Fatalf("the GUI is this machine's own fleet's, never a reached one's: %+v", id)
	}
	for _, bad := range []string{`{"fleets":[{"name":"x","color":"red","kind":"own"}]}`, `{"fleets":[{"name":"x","color":"#123456","kind":"reached"}]}`, `nonsense`} {
		if got := fleetIdentityFrom([]byte(bad)); got.Name != "" {
			t.Fatalf("%s: %+v", bad, got)
		}
	}
	page := withFleetBand("<html><head><title>lmice</title></head><body>\n<header>", fleetIdentity{"acmefleet", "Acmefleet <b>", "#2563eb"})
	for _, want := range []string{"<title>Acmefleet &lt;b&gt; · lmice</title>", `style="background:#2563eb;`, "Acmefleet &lt;b&gt; <span", "· fleet acmefleet</span>"} {
		if !strings.Contains(page, want) {
			t.Fatalf("lacks %q:\n%s", want, page)
		}
	}
	if got := withFleetBand("<body>", fleetIdentity{}); got != "<body>" {
		t.Fatalf("no fleet known: %s", got)
	}
	if got := withFleetBand("<body>", fleetIdentity{"x", "x", "red;}"}); got != "<body>" {
		t.Fatalf("a colour that is no #rrggbb went into a style: %s", got)
	}
}

// The GUI's own pages, the fleet's page and its sign-in, both carry it.
func TestEveryPageCarriesTheBand(t *testing.T) {
	old := fleetIdentityLookup
	defer func() { fleetIdentityLookup = old }()
	fleetIdentityLookup = func(context.Context) fleetIdentity { return fleetIdentity{"acmefleet", "Acmefleet", "#2563eb"} }
	fleetIdentityCache.Lock()
	fleetIdentityCache.at = time.Time{}
	fleetIdentityCache.Unlock()
	defer func() {
		fleetIdentityCache.Lock()
		fleetIdentityCache.at = time.Time{}
		fleetIdentityCache.Unlock()
	}()
	s := &Server{}
	for _, c := range []struct {
		path  string
		serve func(http.ResponseWriter, *http.Request)
	}{{"/fleet", s.handleFleetPage}} {
		w := httptest.NewRecorder()
		c.serve(w, httptest.NewRequest("GET", c.path, nil))
		if body := w.Body.String(); !strings.Contains(body, `class="fleet-band"`) || !strings.Contains(body, "<title>Acmefleet · lmice</title>") {
			t.Fatalf("%s has no band", c.path)
		}
	}
	if page := withFleetBand(signinHTML, currentFleetIdentity(context.Background())); !strings.Contains(page, `class="fleet-band"`) || !strings.Contains(page, "<title>Acmefleet · Sign in to lmice</title>") {
		t.Fatal("the sign-in page has no band")
	}
}

// After a restart the first page carries the band from the kept answer to
// lmice gui, without waiting for lmice; an old one is looked up again behind
// it.
func TestTheFirstPageAfterARestartTakesTheKeptBand(t *testing.T) {
	old := fleetIdentityLookup
	defer func() { fleetIdentityLookup = old }()
	release := make(chan struct{})
	looked := make(chan struct{}, 4)
	fleetIdentityLookup = func(context.Context) fleetIdentity {
		looked <- struct{}{}
		<-release
		return fleetIdentity{}
	}
	fleetIdentityCache.Lock()
	fleetIdentityCache.id, fleetIdentityCache.at = fleetIdentity{}, time.Time{}
	fleetIdentityCache.Unlock()
	defer func() {
		fleetIdentityCache.Lock()
		fleetIdentityCache.id, fleetIdentityCache.at = fleetIdentity{}, time.Time{}
		fleetIdentityCache.Unlock()
	}()
	s := &Server{linuxmice: &linuxmiceCache{dir: t.TempDir()}}
	key := strings.Join(linuxmiceViews["local"], "\x00")
	s.linuxmice.keep("local", key, LinuxMiceView{View: "local", Available: true, GeneratedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), Data: []byte(`{"fleets":[{"name":"acmefleet","label":"Acmefleet","color":"#2563eb","kind":"own"}]}`)})
	restarted := &Server{linuxmice: &linuxmiceCache{dir: s.linuxmice.dir}}
	done := make(chan string)
	go func() {
		w := httptest.NewRecorder()
		restarted.handleFleetPage(w, httptest.NewRequest("GET", "/fleet", nil))
		done <- w.Body.String()
	}()
	select {
	case body := <-done:
		if !strings.Contains(body, "<title>Acmefleet · lmice</title>") {
			t.Fatal("the kept band is not on the page")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first page after a restart waited for lmice")
	}
	select {
	case <-looked:
	case <-time.After(2 * time.Second):
		t.Fatal("an hour-old band is not looked up again")
	}
	// The lookup ends before the next test.
	close(release)
	for looking := true; looking; time.Sleep(5 * time.Millisecond) {
		fleetIdentityCache.Lock()
		looking = fleetIdentityCache.looking
		fleetIdentityCache.Unlock()
	}
}

// A page never waits for lmice once the fleet is known: an expired answer
// is served at once and looked up again in the background.
func TestTheBandNeverWaitsOnceKnown(t *testing.T) {
	old := fleetIdentityLookup
	defer func() { fleetIdentityLookup = old }()
	release := make(chan struct{})
	looks := make(chan struct{}, 4)
	fleetIdentityLookup = func(context.Context) fleetIdentity {
		looks <- struct{}{}
		<-release
		return fleetIdentity{"newfleet", "Newfleet", "#0f766e"}
	}
	fleetIdentityCache.Lock()
	fleetIdentityCache.id, fleetIdentityCache.at = fleetIdentity{"acmefleet", "Acmefleet", "#2563eb"}, time.Now().Add(-time.Hour)
	fleetIdentityCache.Unlock()
	defer func() {
		fleetIdentityCache.Lock()
		fleetIdentityCache.id, fleetIdentityCache.at = fleetIdentity{}, time.Time{}
		fleetIdentityCache.Unlock()
	}()
	done := make(chan fleetIdentity)
	go func() { done <- currentFleetIdentity(context.Background()) }()
	select {
	case id := <-done:
		if id.Name != "acmefleet" {
			t.Fatalf("an expired band is served while it is looked up again: %+v", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the page waited for lmice")
	}
	// A second page while the lookup runs starts no second one.
	if id := currentFleetIdentity(context.Background()); id.Name != "acmefleet" {
		t.Fatalf("%+v", id)
	}
	<-looks
	close(release)
	for start := time.Now(); time.Since(start) < 2*time.Second; time.Sleep(10 * time.Millisecond) {
		if currentFleetIdentity(context.Background()).Name == "newfleet" {
			if n := len(looks); n != 0 {
				t.Fatalf("%d more lookups ran", n)
			}
			return
		}
	}
	t.Fatal("the background lookup's answer is not served")
}
