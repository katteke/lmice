//go:build !windows

package main

import "time"

func readProcessSample(time.Duration) ([]procRow, int, error) { return nil, 0, nil }
func readProcessImage(uint32) string                          { return "" }
func readProcessFile(string) ProcessFile                      { return ProcessFile{} }
func readProcessServices() map[uint32][]string                { return nil }
func readProcessAccount(uint32) string                        { return "" }
