package cloudposture

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"cloud_backup_weakened": {
		"Set the protection or versioning again, and stop the deletions",
		"Sign out the account that did this, and look at what else it changed",
		"Keep one copy in a second account that nobody here can delete",
	},
	"cloud_contents_unknown": {
		"Open the firewall rule or the storage container and look at who may reach it",
		"Ask the person who changed it",
		"Send 1-SEC all records of the Activity Log, also those with the status Start",
	},
	"cloud_rights_unknown": {
		"Open the list of roles of this account or project and look for new ones",
		"Ask the person who changed it",
		"Send the log in a form that holds the request too",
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
	"k8s_anonymous_access": {
		"Remove every binding for system:anonymous and system:unauthenticated that you did not make on purpose",
		"Start the API server with anonymous access off, or only for its health pages",
		"Let only your own network reach the API server, and look for objects that the stranger made",
	},
	"k8s_contents_unknown": {
		"Look at the object itself in the cluster",
		"Set the level Request for roles, bindings and workloads in the audit policy",
		"Keep the level Metadata for secrets, so that the log holds none",
	},
	"k8s_exec": {
		"Ask the person whose account this is",
		"Replace the pod, because its contents may have changed",
		"Give the right pods/exec to few people, and to no program",
	},
	"k8s_open_to_everyone": {
		"Delete the binding",
		"Look in the audit log for calls that used it",
		"Bind roles to named people and accounts only",
	},
	"k8s_secrets_read": {
		"Stop the account and delete its tokens",
		"Replace the passwords and keys that it could read",
		"Let each program read only its own secrets, by name",
	},
	"k8s_system_certificate": {
		"Ask the person who approved it, on another channel",
		"Look in the audit log for calls with this name from new addresses",
		"Let only the cluster itself approve certificates for its own names",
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
