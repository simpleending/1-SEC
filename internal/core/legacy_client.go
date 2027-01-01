package core

import "regexp"

// legacyClient lists the old mail protocols as Microsoft Entra ID writes them.
var legacyClient = regexp.MustCompile(`(?i)^(exchange activesync|imap4?|pop3?|mapi( over http)?|(authenticated )?smtp|other clients?|exchange web services|autodiscover|outlook anywhere.*|offline address book)$`)

// LegacySignInClient is true for a client that signs in with a protocol that can
// ask for no second factor.
func LegacySignInClient(client string) bool {
	return len(client) < 100 && legacyClient.MatchString(client)
}
