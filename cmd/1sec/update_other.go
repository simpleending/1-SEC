//go:build !linux

package main

import "github.com/1sec-project/1sec/internal/installownership"

func installUpdate(string) error { return installownership.ErrUnsupported }
