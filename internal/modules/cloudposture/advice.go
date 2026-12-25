package cloudposture

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"cloud_backup_weakened": {
		"Set the protection or versioning again, and stop the deletions",
		"Sign out the account that did this, and look at what else it changed",
		"Keep one copy in a second account that nobody here can delete",
	},
	"cloud_identity_stolen": {
		"Take the machine off the network, because its key was read there",
		"End the sessions of this role",
		"Allow only the newer metadata service that needs a token (IMDSv2)",
	},
	"cloud_ransom": {
		"Switch off the key that did this at once",
		"Stop rules that delete the files, and keep every old version",
		"Call the provider's support, and restore from a copy in another account",
	},
	"cloud_keys_unwrapped": {
		"End the sessions of the account that unlocked the keys",
		"Find out which records went with them, to know whom to inform",
		"Allow the key to be used only from your own network",
	},
	"compliance_failure": {
		"Open the failed checks and fix the ones on public systems first",
		"Give each remaining one an owner and a date",
		"Scan again to confirm",
	},
	"container_profile_bypass": {
		"Stop the container and look at what it did on the host",
		"Set a security profile that a container cannot turn off",
		"Refuse containers without one in the admission rules",
	},
	"critical_misconfigs": {
		"Fix critical findings on public systems today",
		"Check the access logs for the time they were open",
		"Block the same setting in your deployment templates",
	},
	"k8s_exposed_service": {
		"Check that this service is meant for the internet",
		"Put a sign-in or an ingress with rules before it",
		"Use an internal service type if it is not",
	},
	"k8s_privileged_pod": {
		"Remove the privileged setting, or name the one right the pod needs",
		"Refuse privileged pods in the admission rules",
		"Look at what the pod did on its node",
	},
	"k8s_restore_privilege_escalation": {
		"Undo the roles that the restore brought back",
		"Allow restores only to administrators",
		"Read a backup before you restore roles from it",
	},
	"k8s_root_pod": {
		"Set runAsNonRoot and a user number",
		"Remove rights that the program does not need",
		"Use an image that does not need root",
	},
	"role_trust_opened": {
		"Set the old trust rules of the role back",
		"Ask who owns the added account, on another channel",
		"Read the log for uses of this role since the change",
	},
	"role_trust_used": {
		"Remove the outside account from the trust rules",
		"End all sessions of this role",
		"Read what the role did since then, and replace secrets it could read",
	},
	"sign_in_rule_weakened": {
		"Set the rule back",
		"Ask the person who changed it, on another channel",
		"Look for sign-ins that would have been refused before",
	},
}
