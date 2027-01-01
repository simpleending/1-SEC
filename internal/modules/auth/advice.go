package auth

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"service_account_signin": {
		"Change the password or key of this account and end its sessions",
		"Check what it read and changed since this sign-in",
		"Turn off sign-in by hand for service accounts",
	},
	"decoy_account_tried": {
		"Find out which computer and account this address belongs to, and look at what else it did",
		"Check where the name of the decoy stands, because somebody read it there",
		"If one of your own scanners or scripts did it, take the decoy out of its list",
	},
	"decoy_account_used": {
		"Turn the decoy account off now and end its sessions",
		"Take the computer that it was used from off the network and examine it",
		"Assume that the other passwords from the same place are known too, and change them",
	},
	"mfa_removed": {
		"Call the person on the number in your own directory and ask whether they wanted it",
		"If not, end all sessions, reset the password and set up the second factor again",
		"Let the help desk check who calls before it removes a second factor",
	},
	"provider_warning": {
		"Open the same record in the log of the sign-in service, which knows more",
		"Ask the person or administrator it names",
		"Undo the change or end the sessions if nobody knows about it",
	},
	"new_sign_in_place": {
		"Ask the person, over a way you already know, whether it was them",
		"If not, end the sessions, change the password and check the sign-in methods",
		"List the exits of your VPN under sign_in_history.trusted_ranges",
	},
	"risky_sign_in": {
		"Ask the person whether this sign-in was theirs",
		"End the session and reset the password if not",
		"Let the sign-in service ask for a second factor at this risk level",
	},
	"legacy_sign_in": {
		"Find out which printer or program uses this account with the old protocol",
		"Move it to a modern way of signing in, or limit it to one address",
		"Block old protocols for everybody else at the sign-in service",
	},
	"ntlmv1_sign_in": {
		"Find the device or program that still uses NTLM version 1 and update it",
		"Set the LAN Manager authentication level to refuse LM and NTLM",
		"Turn NTLM off where Kerberos works",
	},
	"phishing_site_refused": {
		"Find the message with the link and remove it from all mailboxes",
		"Ask who typed a password there, and change it",
		"Report the false page to its host and block its name",
	},
	"mfa_fatigue_approved": {
		"End all sessions of the person and change the password",
		"Look at what was opened since the approval, and remove new sign-in methods",
		"Use number matching or passkeys, which nobody approves by mistake",
	},
	"distant_login": {
		"Ask the person whether both sign-ins are theirs",
		"End the newer session and reset the password if not",
		"Ask for a second factor that cannot be passed on, such as a passkey",
	},
	"distributed_brute_force": {
		"Tell the person, and check that a second factor is on",
		"Slow down or lock sign-ins for this account, not only for each address",
		"Check whether one of these addresses got in",
	},
	"lockout_violation": {
		"Check whether the lock works on every way in, such as mail and VPN",
		"Look at the sign-ins that came after the lock",
		"Unlock only after talking to the person",
	},
	"saml_suspicious_claims": {
		"Look for this sign-in in the identity provider's own log; if it is not there, the signing key is stolen",
		"End the session and replace the token signing certificate, twice on AD FS",
		"Make the service refuse answers that hold longer than an hour or that it did not ask for",
	},
	"unsigned_token": {
		"Reject tokens with the algorithm none; name the allowed algorithms in the code",
		"Look at what this token was used for, and end those sessions",
		"Update the library that checks tokens",
	},
	"slow_brute_force": {
		"Block the address",
		"Check the accounts it tried for a sign-in that worked",
		"Ask for a second factor everywhere",
	},
}
