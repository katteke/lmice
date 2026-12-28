package attention

// Reminder is what marks an item as a reminder.
const Reminder = "reminder"

// Action is an item's button in the GUI: a safe one-click fix (a
// GUI job kind with its id and device), or kind `open`, which takes the
// person to a GUI page (its id).
type Action struct {
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	Device string `json:"device,omitempty"`
	// Label is what the button says.
	Label string `json:"label"`
	// A reminder's job: the lmice command it runs as typed, what the
	// person sees before and while it runs, and the GUI route that
	// explains it.
	Command string `json:"command,omitempty"`
	Note    string `json:"note,omitempty"`
	Page    string `json:"page,omitempty"`
}

// Item is one finding.
type Item struct {
	// ID is stable across runs: source:subject:code.
	ID string `json:"id"`
	// Severity is critical, warn or info.
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	// Fix is what fixes it: a command, or a plain step.
	Fix    string  `json:"fix"`
	Action *Action `json:"action,omitempty"`
	// Network marks a finding that a device's internet is down or cut (a
	// VPN that broke or holds the internet off, no default route): the
	// GUI's Attention page puts these first, each with its one button,
	// since the GUI is reached over the tailnet, which keeps working when
	// the internet does not.
	Network bool `json:"network,omitempty"`
	// Kind is `reminder` for a step only the person can take, else empty.
	Kind string `json:"kind,omitempty"`
	// Repair marks a repair lmice made by itself on a device (a USB
	// network adapter reset on its port): the regular run records each new
	// one in the change log (never pushed: a repair is no danger).
	Repair bool `json:"repair,omitempty"`
	// Since is when Attention's regular run first saw it (Unix seconds),
	// kept in its state while it stays open: its age.
	Since *int64 `json:"since,omitempty"`
	// Pushed is when a danger item last reached the phone: in the state
	// only, for the push again once a day while it stays open.
	Pushed *int64 `json:"pushed,omitempty"`
	// Off is since when the device it is about is off or held, while it
	// is: the item stays as last seen and a critical one is not pushed
	// again until the device is back.
	Off *int64 `json:"off,omitempty"`
	// Unchecked is since when the check that found it has not answered
	// (its source failed, or its device could not be read): the item
	// stays as last seen, and its title says since when.
	Unchecked *int64 `json:"unchecked,omitempty"`
}

// Group is one line of Attention: a single item, or several of one
// kind (groups.go).
type Group struct {
	// ID is a single item's own id; a group's group:SOURCE[/CODE]:DEVICE,
	// or ...:fleet for the same finding on several devices.
	ID string `json:"id"`
	// Kind is the source of its items (the id's first part).
	Kind string `json:"kind"`
	// Severity is the worst of its items.
	Severity string `json:"severity"`
	// Rank is security, health or other: what is at stake.
	Rank string `json:"rank"`
	// Reminder: a step only the person can take.
	Reminder bool   `json:"reminder,omitempty"`
	Title    string `json:"title"`
	// Detail is a single item's detail; a group's members' titles, one per
	// line.
	Detail string `json:"detail"`
	// Fix is a single item's fix; a group's read-only command that lists
	// its members, each with its fix.
	Fix string `json:"fix"`
	// Command is the read-only command for its kind, on its device or the
	// fleet.
	Command string `json:"command,omitempty"`
	// Page is the GUI page that shows its kind.
	Page    string   `json:"page,omitempty"`
	Devices []string `json:"devices"`
	Action  *Action  `json:"action,omitempty"`
	// Since is its oldest member's first sighting.
	Since *int64 `json:"since,omitempty"`
	Off   *int64 `json:"off,omitempty"`
	// Members are its items' ids, in the order the detail lists them.
	Members []string `json:"members"`
}
