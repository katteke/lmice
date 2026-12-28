//go:build !unix

package main

import "os"

// ownedHere: on Windows a file under the account's own profile is the
// account's (the Rust lmice, which checks owners, does not run there).
func ownedHere(info os.FileInfo) bool { return true }
