// lmice attention: one list of what needs a person, across every device,
// server, backup and deploy, each with what fixes it (ADR 0132 step 3: the
// whole of it is here, in Go). On Linux it is the fleet's Attention
// (attentionfleet.go): all source readers (attentionsources.go,
// attentionsources_fleet.go), its state between runs, the pushes of what is
// imminent danger (internal/attention/danger.go), and its regular run's timer. Where lmice is its Go part alone
// (Windows, macOS) it is this machine's own (attentionlocal.go).
//
// A reminder (an item of kind `reminder`, at info) is a step only the person
// can take, derived from a fact that ends it on its own once it is done (a
// password never changed, an app not moved to single sign-on); the GUI and
// `lmice attention` show reminders first, with the GUI page and button that
// do it, and they are never pushed.
package main

import "linuxmice/lmicego/internal/attention"

const attentionSchema = "linuxmice.attention.v1"

const attentionReminder = attention.Reminder

type AttentionItem = attention.Item
type AttentionAction = attention.Action
type attentionGroup = attention.Group

// AttentionSource is what was checked and whether the check worked.
type AttentionSource struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// AttentionReport is `lmice attention -o json` (linuxmice.attention.v1).
type AttentionReport struct {
	SchemaVersion string `json:"schema_version"`
	GeneratedAt   int64  `json:"generated_at"`
	// Status is ok (nothing to do), info, warn or critical.
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Items is every finding, one item each.
	Items []AttentionItem `json:"items"`
	// Groups are the same findings to read at a glance (attentiongroups.go);
	// Detail counts these.
	Groups []attentionGroup `json:"groups"`
	// Sources is what was checked and whether the check itself worked.
	Sources []AttentionSource `json:"sources"`
	// Recent is the newest events of the logbook first.
	Recent []attentionEvent `json:"recent"`
	// Notify is where imminent danger is pushed (internal/attention/danger.go).
	Notify    string `json:"notify"`
	Scheduled bool   `json:"scheduled"`
	// Changes is filled by notify: what changed in this run.
	Changes []attentionEvent `json:"changes"`
	// Away is the fleet devices off or held now, with why; their items are
	// listed as last seen, marked off.
	Away map[string]string `json:"away,omitempty"`
	// Held is the devices held now (lmice hold), with why.
	Held map[string]string `json:"held,omitempty"`
}

func attentionItem(source, subject, code, severity, title, detail, fix string) AttentionItem {
	return AttentionItem{ID: source + ":" + subject + ":" + code, Severity: severity, Subject: subject, Title: title, Detail: detail, Fix: fix}
}

// attentionButton is a button of kind with its id and device.
func attentionButton(kind, id, device, label string) *AttentionAction {
	return &AttentionAction{Kind: kind, ID: id, Device: device, Label: label}
}

// attentionReminderItem is a reminder: at info (never pushed), of kind
// reminder, with a button that opens the GUI page that does it when page
// names one: the page's route, PAGE or PAGE/SECTION.
func attentionReminderItem(source, subject, code, title, detail, fix, page, pageName string) AttentionItem {
	it := attentionItem(source, subject, code, "info", title, detail, fix)
	it.Kind = attentionReminder
	if page != "" {
		it.Action = attentionButton("open", page, "", "Open "+pageName)
	}
	return it
}

// attentionSourceLine is a source's line.
func attentionSourceLine(name, status, detail string) AttentionSource {
	return AttentionSource{Name: name, Status: status, Detail: detail}
}
