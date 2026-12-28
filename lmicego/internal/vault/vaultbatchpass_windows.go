package vault

import "os/exec"

// batchpassGive hands age-plugin-batchpass the passphrase in AGE_PASSPHRASE,
// in age's environment alone (and the plugin's, which age starts). Windows
// has no descriptor that reaches the plugin: the plugin reads
// AGE_PASSPHRASE_FD as a handle, and age, a Go program, gives a program it
// starts only its standard handles. So the phrase is in age's environment
// for age's run, one seal or one open (seconds), where another process of
// this account could read it (docs/security-model.md says so).
func batchpassGive(cmd *exec.Cmd, env []string, phrase []byte) ([]string, func(), error) {
	return append(env, "AGE_PASSPHRASE="+string(phrase)), func() {}, nil
}
