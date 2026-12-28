package cli

// WantsHelp: the command's help was asked for, first (`lmice NAME help`)
// or after a verb (`lmice services logs --help`) where it takes words.
func WantsHelp(rest []string, words bool) bool {
	for i, arg := range rest {
		switch {
		case arg == "--":
			return false
		case arg == "--help" || arg == "-h" || arg == "help" && i == 0:
			return i == 0 || words
		}
	}
	return false
}
