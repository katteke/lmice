package main

import (
	"regexp"
	"sync"
)

// Large counted repetitions expand into hundreds of instructions. Compile
// these validators only when their command first needs them.
func matchOnDemand(pattern string) func(string) bool {
	re := sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(pattern) })
	return func(value string) bool { return re().MatchString(value) }
}
