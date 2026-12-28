//go:build !windows

package vault

import (
	"os/exec"
	"strings"
	"testing"
)

// The passphrase reaches the program through the descriptor
// AGE_PASSPHRASE_FD names, and is in no environment variable.
func TestBatchpassGivesThePhraseThroughAPipe(t *testing.T) {
	cmd := exec.Command("sh", "-c", `env | grep -c '^AGE_PASSPHRASE=' ; eval "cat <&$AGE_PASSPHRASE_FD"`)
	env, done, err := batchpassGive(cmd, []string{"PATH=/usr/bin:/bin"}, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = env
	out, _ := cmd.Output()
	done()
	if got := strings.TrimSpace(string(out)); got != "0\ncorrect horse battery staple" {
		t.Errorf("the program read %q", got)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "AGE_PASSPHRASE=") {
			t.Errorf("the phrase is in the environment: %s", kv)
		}
	}
}
