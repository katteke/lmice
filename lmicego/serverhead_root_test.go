package main

import (
	"regexp"
	"strings"
	"testing"
)

// Root never writes in the head's home (the head may have planted a link
// there for root to follow, ~/.local/bin to /usr/local/bin): head-lmice
// writes there only as the head (hrun, hrun_in), and the probe is never
// installed from the head's own build. The container test
// (tools/server-head-test.sh) plants the links and checks root followed none.
func TestHeadLmiceRootWritesNothingInTheHeadsHome(t *testing.T) {
	body := serverHeadScript[strings.Index(serverHeadScript, "head_lmice() {"):]
	body = body[:strings.Index(body, "\n}\n")]
	write := regexp.MustCompile(`\$s (install|tee|chown|chmod|cp|mv|ln|rm|mkdir|touch|git)\b`)
	for _, line := range strings.Split(body, "\n") {
		if !strings.Contains(line, "$hh") && !strings.Contains(line, `"$d`) && !strings.Contains(line, `"$hf`) && !strings.Contains(line, `"$dst`) {
			continue
		}
		if write.MatchString(line) {
			t.Errorf("root writes in the head's home: %s", strings.TrimSpace(line))
		}
	}
	for _, want := range []string{"hrun_in sh -c", "HEAD_READ=hrun head_source", `head_keylines "$u"`} {
		if !strings.Contains(serverHeadScript, want) {
			t.Errorf("server-head.sh lacks %q", want)
		}
	}
	facts := serverHeadScript[strings.Index(serverHeadScript, "head_facts() {"):]
	facts = facts[:strings.Index(facts, "\n}\n")]
	if strings.Contains(facts, `for h in "$(getent passwd "$HEAD"`) {
		t.Error("head_facts looks for the probe's build in the head's home")
	}
	if !strings.Contains(serverHeadScript, `fail head-probe "$PROBE_SRC is in $HEAD's home`) {
		t.Error("head-probe does not refuse a build in the head's home")
	}
}
