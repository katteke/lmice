package cli

import "strings"

// PlainName: a name lmice puts in a file or folder name and on a command
// line: letters, digits, - _ and ., not starting with -, not ending with .
// (Windows drops it from a folder's name, so acme. would share acme's
// folders; . and .. are folders already) and not a name Windows keeps for a
// device (con, nul, com1 and the like, with or without an extension). A
// space is no plain letter, so none ends one either.
func PlainName(value string) bool {
	if value == "" || len(value) > 64 || strings.HasPrefix(value, "-") || strings.HasSuffix(value, ".") {
		return false
	}
	for _, r := range value {
		if !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	base, _, _ := strings.Cut(strings.ToLower(value), ".")
	switch base {
	case "con", "prn", "aux", "nul":
		return false
	}
	if len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) && base[3] >= '0' && base[3] <= '9' {
		return false
	}
	return true
}
