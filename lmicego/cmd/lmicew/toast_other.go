//go:build !windows

package main

import "errors"

// showToast: lmicew runs on Windows only; elsewhere there is nothing to show.
func showToast(title, body string) error {
	return errors.New("notifications are Windows' only")
}
