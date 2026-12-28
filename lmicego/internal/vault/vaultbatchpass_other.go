//go:build !windows

package vault

import (
	"os"
	"os/exec"
	"strconv"
)

// batchpassGive hands age-plugin-batchpass the passphrase through a pipe
// (AGE_PASSPHRASE_FD, age 1.3 and later): age gets the pipe's read end as
// its descriptor 3, which the plugin it starts inherits, and the phrase is
// in the pipe only until the plugin reads it, never in an environment
// (/proc/PID/environ) for age's whole run. The phrase is written and the
// write end closed before age starts; it fits in the pipe's buffer. done
// closes the read end once age has ended.
func batchpassGive(cmd *exec.Cmd, env []string, phrase []byte) ([]string, func(), error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	_, werr := w.Write(phrase)
	cerr := w.Close()
	if werr != nil || cerr != nil {
		r.Close()
		if werr == nil {
			werr = cerr
		}
		return nil, nil, werr
	}
	cmd.ExtraFiles = []*os.File{r}
	fd := 3 + len(cmd.ExtraFiles) - 1
	return append(env, "AGE_PASSPHRASE_FD="+strconv.Itoa(fd)), func() { r.Close() }, nil
}
