package attention

// Event is one line of the logbook, as Attention writes it.
type Event struct {
	At       int64  `json:"at"`
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}
