//go:build !unix

package main

import "errors"

func trustedAdapterFile(string) error {
	return errors.New("adapter trust checks require Unix ownership semantics")
}
