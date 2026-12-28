//go:build unix

package main

import "log/syslog"

// systemLog writes one line to the system's log, tag lmice-read (the auth
// facility, beside sshd's own lines); nothing when there is no log.
func systemLog(warning bool, line string) {
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "lmice-read")
	if err != nil {
		return
	}
	if warning {
		_ = w.Warning(line)
	} else {
		_ = w.Info(line)
	}
	_ = w.Close()
}
