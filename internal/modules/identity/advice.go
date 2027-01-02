package identity

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"account_lifecycle_state": {
		"Compare the account with your staff list",
		"Close it if the person has left",
		"Look at what it did since then",
	},
	"service_account_memory_state": {
		"Find out who changed or removed the file, and when",
		"Look at what your service accounts did since the last start, and from which addresses",
		"Move the file and its .key file away and restart, so that 1-SEC learns again",
	},
	"second_root_account": {
		"Take the number 0 away from the account, or delete it",
		"Look at who was signed in as root at that time",
		"Look for other accounts with number 0: awk -F: '$3==0' /etc/passwd",
	},
	"host_account_created": {
		"Ask who made the account",
		"Delete it if nobody knows it, and look at what was done at that time",
	},
	"account_weakened": {
		"Set the shell back to nologin",
		"Look for new keys in the home folder of the account",
	},
	"dormant_account_active": {
		"Ask the owner whether the sign-in was theirs",
		"End the sessions and change the password if nobody answers",
		"Close accounts that nobody needs: 1sec check --accounts lists them",
	},
	"mailbox_right": {
		"Ask the owner of the mailbox and the person who gave the right",
		"Take it away if nobody needs it: Remove-MailboxPermission in Exchange",
		"Look at what was read or sent since then",
	},
	"open_link": {
		"Ask the person whether the file may be public",
		"Remove the link, or limit it to people of your company",
		"Set in SharePoint whether such links are allowed, and that they end by themselves",
	},
	"self_privilege_grant": {
		"Take the right away and keep the account locked until you spoke to the person",
		"Look at what the account did with it",
		"Let a second person approve every such right",
	},
	"sensitive_permission": {
		"Ask who approved it",
		"Take it away when the task is done",
		"Give such rights only for a limited time",
	},
	"svc_high_volume": {
		"Ask the owner of the service whether a new job runs",
		"If not, replace its key",
		"Set a limit that fits its normal work",
	},
	"svc_unusual_ip": {
		"Check whether the service moved to a new machine",
		"If not, replace its key now",
		"Allow the account only from its own network",
	},
	"unusual_svc_activity": {
		"Ask the owner of the service about this action",
		"If nobody knows it, replace its key",
		"Remove rights that the service never uses",
	},
}
