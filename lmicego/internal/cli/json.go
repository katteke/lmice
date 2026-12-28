package cli

import (
	"encoding/json"
	"io"
)

// WriteJSON writes value as indented JSON, the form every -o json answer
// takes.
func WriteJSON(out io.Writer, value any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	// < > & as they are, as lmice's Rust side writes them.
	enc.SetEscapeHTML(false)
	return enc.Encode(value)
}
