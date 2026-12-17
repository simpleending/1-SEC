//go:build !windows

package main

import "context"

func bindNativeProviderKeyTerminal(context.Context) (providerKeyTerminal, error) {
	return providerKeyTerminal{}, errProviderUnapproved
}
