//go:build !linux

package main

import "errors"

func boxSelectedFiles(string, string, []string, []boxFile) ([]boxFile, error) {
	return nil, errors.New("agent boxes require Linux")
}
