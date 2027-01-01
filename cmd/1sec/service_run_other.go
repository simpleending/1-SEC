//go:build !windows

package main

func runAsWindowsService([]string) bool { return false }
