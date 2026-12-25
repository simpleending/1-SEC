package identity

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"account_lifecycle_state": {
		"Compare the account with your staff list",
		"Close it if the person has left",
		"Look at what it did since then",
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
