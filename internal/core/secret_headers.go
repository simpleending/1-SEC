package core

import (
	"regexp"
	"strings"
)

var (
	// Who knows the value behind such a name can act as the visitor.
	secretHeader = regexp.MustCompile(`^(?:set-)?cookie2?$|authori[sz]ation|authenticat|(?:^|[-_])(?:x?auth|session|sid|jwt|otp|pin|credentials?|signature)(?:$|[-_])|token|secret|passw|passphrase|key$`)
	publicKey    = regexp.MustCompile(`idempotency|websocket|cache|surrogate|public`)
)

// SecretHeader tells whether the value of a head line must never reach an event,
// a log or the disk.
func SecretHeader(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	// Browsers can send a token of a WebSocket only as the name of its language.
	return name == "sec-websocket-protocol" || secretHeader.MatchString(name) && !publicKey.MatchString(name)
}
