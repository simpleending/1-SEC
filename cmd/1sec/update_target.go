package main

import (
	"errors"
	"fmt"
	"io"
	"runtime"

	"github.com/1sec-project/1sec/internal/installownership"
)

type updateTarget int

const (
	manualSteps updateTarget = iota
	managedLinux
	standaloneUser
)

func currentUpdateTarget() updateTarget {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return manualSteps
	}
	if installownership.Managed() {
		return managedLinux
	}
	if installownership.Portable() {
		return standaloneUser
	}
	return manualSteps
}

// Verify the current release independently of the replacement. A signed current
// archive must match this exact file before we fetch the proposed version.
type programFetch func(tag string, use func(io.Reader) error) error
type archiveUpgrade interface {
	VerifyCurrent(io.Reader) error
	Apply(io.Reader, func(string) error) error
}

func updateStandalone(u archiveUpgrade, current, tag string, get programFetch, confirm func(string) error) error {
	if !releaseTag.MatchString(current) || !releaseTag.MatchString(tag) || !isNewer(tag, current) {
		return errors.New("no eligible release pair")
	}
	if err := get(current, u.VerifyCurrent); err != nil {
		return fmt.Errorf("verifying installed %s: %w", current, err)
	}
	return get(tag, func(program io.Reader) error { return u.Apply(program, confirm) })
}
