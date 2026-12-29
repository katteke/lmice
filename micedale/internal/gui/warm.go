package gui

// Views kept warm. Every view's last answer is shown at once, whatever its
// age (the page says how old it is), and made again in the background:
// when a page asks for an answer past its time (linuxmiceTTL), and, for the
// views of the main pages, on a cycle of their own while micedale runs
// (warmCycle), so a page is seldom opened on an answer more than its cycle
// old. One build per view at a time; a failed one keeps the last answer.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// warmCycleEntry is one view warmed on a background cycle.
type warmCycleEntry struct {
	name  string
	every time.Duration
}

// warmCycle is how often each main page's view is made again while
// micedale runs, in this order on each pass: Attention first (its record,
// about 0.2 s), then the views that ask every device (seconds to a minute
// each). A view a page asked for within its cycle is not made again.
var warmCycle = []warmCycleEntry{
	{"attention", 5 * time.Minute},
	{"local", 60 * time.Minute},
	{"devices", 30 * time.Minute},
	{"health", 30 * time.Minute},
	{"tools", 30 * time.Minute},
	{"find", 30 * time.Minute},
	{"agents", 60 * time.Minute},
	{"backups", 60 * time.Minute},
	{"projects", 60 * time.Minute},
	{"integrations", 60 * time.Minute},
	{"servers", 60 * time.Minute},
	{"selfhost", 60 * time.Minute},
	{"upkeep", 60 * time.Minute},
	{"deps", 60 * time.Minute},
	{"ssh", 60 * time.Minute},
	{"intrusion", 60 * time.Minute},
	{"events", 60 * time.Minute},
	{"privacy", 60 * time.Minute},
	{"runtimes", 60 * time.Minute},
	{"eol", 60 * time.Minute},
	{"harden", 60 * time.Minute},
	{"space", 60 * time.Minute},
	{"hardware", 60 * time.Minute},
	{"browsers", 60 * time.Minute},
	{"map", 60 * time.Minute},
}

// windowsWarmViews are the lightweight core views kept warm on Windows:
// skipping attention fallback thrashing and Linux-only or optional-module
// views prevents spawning dozens of failing lmice.exe processes every minute.
var windowsWarmViews = map[string]bool{
	"local":   true,
	"devices": true,
	"health":  true,
	"find":    true,
}

const (
	// At most this many of the cycle's builds run at once.
	warmBuildsAtOnce = 2
	// Back off background warming for views that are disabled by module
	// settings or unsupported on this OS.
	warmSkipDuration = 6 * time.Hour
)

// warmTick is how often the cycle looks for a view past its time (a
// variable: a test turns it faster).
var warmTick = time.Minute

// warmGOOS is the OS used by KeepWarm (a variable so tests cover every OS).
var warmGOOS = runtime.GOOS

// warmCycleFor returns the views KeepWarm runs on goos.
func warmCycleFor(goos string) []warmCycleEntry {
	if goos != "windows" {
		return warmCycle
	}
	out := make([]warmCycleEntry, 0, len(windowsWarmViews))
	for _, w := range warmCycle {
		if windowsWarmViews[w.name] {
			out = append(out, w)
		}
	}
	return out
}

// warmSkippableError reports whether a view error indicates a disabled
// module or an OS-unsupported command that should back off from warming.
func warmSkippableError(why string) bool {
	if why == "" {
		return false
	}
	return strings.Contains(why, "is off on this device") ||
		strings.Contains(why, "lmice modules on ") ||
		strings.Contains(why, "reads Linux and macOS") ||
		strings.Contains(why, "only on Linux") ||
		strings.Contains(why, "not supported on Windows") ||
		strings.Contains(why, "reads this PC alone") ||
		strings.Contains(why, "unrecognized subcommand")
}

// machineBusy: the load of the last minute is above the CPU count. The
// cycle then makes only Attention. A variable: a test sets the load.
var machineBusy = func() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return false
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return false
	}
	load, err := strconv.ParseFloat(fields[0], 64)
	return err == nil && load > float64(runtime.NumCPU())
}

// KeepWarm makes the main pages' views again on their cycle until ctx
// ends, and stops the builds it started with it. It starts no timer of
// the system's: it lives and ends with micedale.
func (c *linuxmiceCache) KeepWarm(ctx context.Context) {
	c.mu.Lock()
	c.ctx = ctx
	c.mu.Unlock()
	if LinuxMiceBinary() == "" {
		return
	}
	slots := make(chan struct{}, warmBuildsAtOnce)
	tried := map[string]time.Time{}
	var builds sync.WaitGroup
	defer builds.Wait()
	tick := time.NewTicker(warmTick)
	defer tick.Stop()
	for {
		c.warmPass(ctx, slots, tried, &builds)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// warmPass starts the build of each view past its cycle, in warmCycle's
// order, waiting for a free slot before each.
func (c *linuxmiceCache) warmPass(ctx context.Context, slots chan struct{}, tried map[string]time.Time, builds *sync.WaitGroup) {
	for _, w := range warmCycleFor(warmGOOS) {
		if ctx.Err() != nil {
			return
		}
		args, ok := linuxmiceViews[w.name]
		if !ok {
			continue
		}
		key := strings.Join(args, "\x00")
		if c.warmSkipped(key) {
			continue
		}
		last := tried[w.name]
		if made, ok := c.madeAt(key); ok && made.After(last) {
			last = made
		}
		if time.Since(last) < w.every || (w.name != "attention" && machineBusy()) {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		if !c.claim(key) {
			// A page's refresh of it runs already.
			<-slots
			continue
		}
		tried[w.name] = time.Now()
		builds.Add(1)
		go func(name string) {
			defer builds.Done()
			defer func() { <-slots }()
			c.build(name, key, args)
		}(w.name)
	}
}

func (c *linuxmiceCache) warmSkipped(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.warmSkip[key]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(c.warmSkip, key)
		return false
	}
	return true
}

func (c *linuxmiceCache) markWarmSkip(key string, duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.warmSkip == nil {
		c.warmSkip = map[string]time.Time{}
	}
	c.warmSkip[key] = time.Now().Add(duration)
}

func (c *linuxmiceCache) clearWarmSkip(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.warmSkip, key)
}

// madeAt is when a view's answer shown now was made: in memory, else kept
// on disk.
func (c *linuxmiceCache) madeAt(key string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	view, ok := c.entries[key].view, false
	if _, in := c.entries[key]; in && len(view.Data) > 0 {
		ok = true
	} else {
		view, ok = c.keptLocked(key)
	}
	if !ok {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, view.GeneratedAt)
	return at, err == nil
}

// refresh makes a view again in the background, once at a time per view.
func (c *linuxmiceCache) refresh(name, key string, args []string) {
	if c.claim(key) {
		go c.build(name, key, args)
	}
}

// claim marks a view's build as running; false when one runs already.
func (c *linuxmiceCache) claim(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refreshing == nil {
		c.refreshing = map[string]bool{}
	}
	if c.refreshing[key] {
		return false
	}
	c.refreshing[key] = true
	return true
}

// build makes a claimed view again. A fresh answer replaces the last one,
// on disk first (once it is fresh in memory it is kept too); a failure
// keeps the last answer, with why beside it, and is tried again a minute
// later at the soonest.
func (c *linuxmiceCache) build(name, key string, args []string) {
	c.mu.Lock()
	ctx := c.ctx
	c.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	view := RunLinuxMiceView(ctx, name, args, viewTimeout(name))
	if view.Error == "" && ctx.Err() == nil {
		c.clearWarmSkip(key)
		c.keep(name, key, view)
		c.put(key, view, linuxmiceTTL(name))
	} else if ctx.Err() == nil {
		if warmSkippableError(view.Error) {
			c.markWarmSkip(key, warmSkipDuration)
		}
		c.failed(key, view.Error)
	}
	c.mu.Lock()
	delete(c.refreshing, key)
	c.mu.Unlock()
}

// failed notes a refresh that failed beside the answer shown now.
func (c *linuxmiceCache) failed(key, why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return
	}
	entry.refreshErr = Shorten(why, 300)
	entry.expires = time.Now().Add(linuxmiceRetryAfter)
	c.entries[key] = entry
}

// lmiceBuild names the lmice installed now by its file's size and time:
// an answer kept by another build may have another schema.
func lmiceBuild() string {
	path := LinuxMiceBinary()
	if path == "" {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", info.Size(), info.ModTime().UnixNano())
}

// viewSchema is an answer's schema_version (or schema), "" without one.
func viewSchema(data json.RawMessage) string {
	var answer struct {
		SchemaVersion json.RawMessage `json:"schema_version"`
		Schema        json.RawMessage `json:"schema"`
	}
	if json.Unmarshal(data, &answer) != nil {
		return ""
	}
	if len(answer.SchemaVersion) > 0 {
		return string(answer.SchemaVersion)
	}
	return string(answer.Schema)
}

// learnSchemaLocked notes the schema a view answers with from the lmice
// installed now.
func (c *linuxmiceCache) learnSchemaLocked(name, schema string) {
	if name == "" || schema == "" {
		return
	}
	if c.schemas == nil {
		c.schemas = map[string]string{}
	}
	c.schemas[name] = schema
}
