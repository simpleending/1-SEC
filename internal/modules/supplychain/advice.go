package supplychain

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"branch_protection_off": {
		"Turn the branch rules on again",
		"Ask the person who turned them off, on another channel",
		"Read every change that went in while they were off",
	},
	"build_mining": {
		"Cancel the run and remove the runner and the workflow file",
		"Remove the account that added them, and end its tokens",
		"Replace the secrets that this runner could read",
	},
	"release_lost_provenance": {
		"Stay on the last version that shows where it was built",
		"Read what the new install step does before anybody runs it",
		"If it already ran, replace the keys of that computer",
	},
	"release_new_part": {
		"Stay on the last version that shows where it was built",
		"Remove the new part and do not let it run",
		"If it already ran, replace the keys of that computer",
	},
	"startup_hook": {
		"Do not install the release until you have read the file",
		"Delete the file where it was already installed",
		"Ask the project why it ships this file",
	},
	"release_without_review": {
		"Compare what was shipped with the last reviewed version",
		"Go back to that version if a change has no good reason",
		"Allow shipping only from protected branches",
	},
	"build_inventory_difference": {
		"Compare the build with your list of approved builds",
		"Stop the release until the difference is clear",
		"Correct the list if the change was planned",
	},
	"dangerous_code_default": {
		"Change the unsafe default in this program",
		"Find places that rely on it",
		"Add a check to your code review",
	},
	"integrity_violation": {
		"Do not install or deliver this file",
		"Download or build it again and compare",
		"If it was installed, check those computers",
	},
	"workflow_weak_settings": {
		"Name actions of other people by their full commit",
		"Give the workflow only the rights it needs",
		"Keep your own runners away from outside pull requests",
	},
	"workflow_script_injection": {
		"Pass the text through an environment variable, not into the command",
		"Give the workflow only reading rights",
		"Look at earlier runs that strangers started",
	},
}
