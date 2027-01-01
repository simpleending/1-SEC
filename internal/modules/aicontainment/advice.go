package aicontainment

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"agent_approval_disabled": {
		"Stop the agent and set its approval question back on",
		"Check every command it ran after the change",
		"Do not let an agent write to its own settings",
	},
	"agent_sends_after_outside_text": {
		"Read what the agent fetched, and look for orders in it",
		"Check what the agent tried to send and to whom",
		"Start a new session for the sending step, with only the facts it needs",
	},
	"unauthorized_mcp_routing": {
		"Check who added this server and what its tools do",
		"Add it to allowed_mcp_servers if you chose it, or remove it from the agent",
		"Let people, not agents, add MCP servers",
	},
	"assistant_mcp_server_changed": {
		"Find out who added or changed this server, and when",
		"If nobody did, remove it from the file and replace the keys that the assistant can reach",
		"Put a server that you keep behind 1sec mcp-gateway",
	},
	"assistant_new_hook": {
		"Read the command in the file before you use the assistant again",
		"If nobody added it, remove it and look at what else changed in that folder",
		"An installed tool often adds such a hook, so check what was installed lately",
	},
	"assistant_setting_risky": {
		"Set the setting back if nobody changed it on purpose",
		"Check what the assistant did since the last check",
		"Run 1sec check --ai-tools for the advice about each setting",
	},
	"agent_ran_unauthorized": {
		"Stop the agent and take back its tokens",
		"Undo what the step changed or read",
		"Make the tool runner refuse a step that is not authorized",
	},
	"agent_rights_escalation": {
		"Remove the helper agent or cut its rights",
		"Check what it did with them",
		"Let a helper get only rights that its creator has",
	},
	"model_key_abuse": {
		"Replace the key now",
		"Check the logging setting and the bill",
		"Allow the key only the models and the networks you use",
	},
	"model_logging_disabled": {
		"Switch the record of model calls back on",
		"Replace the key that was used if nobody planned this",
		"Let only administrators change the logging setting",
	},
	"agent_deletes_data": {
		"Stop the agent and take away its access to the live system",
		"Restore the table from the last backup, or undo the change if the database can",
		"Give agents a copy to work on, and let a person approve every deletion",
	},
	"agent_lateral_movement": {
		"Stop the agent and read the page that gave it orders",
		"Check what it opened on the inside after that page",
		"Do not let one agent read the open web and the intranet in the same task",
	},
	"agent_tool_payload_injection": {
		"Check whether the tool runner executed this command",
		"Run agent commands in a container without keys and without open internet access",
		"Allow the tool only the commands that the task needs",
	},
	"agent_unrecorded_approval": {
		"Ask the person who has to approve it whether they did",
		"If nobody did, undo the change or stop the payment, and take the agent's access away",
		"Let the tool runner refuse the action without an approval, and record who gave it",
	},
	"mcp_answer_planted_orders": {
		"Find the page, file or message that the tool read, and who wrote it",
		"Check what the agent did after this answer",
		"Start the gateway with --planted-orders refuse for tools that read text from strangers",
	},
	"mcp_private_data": {
		"Replace the key if the assistant sends its text to a provider that must not have it",
		"Take the key out of the file or record that the tool reads",
		"Start the gateway with --private-data hide, so that a placeholder is passed on",
	},
	"mcp_tool_not_approved": {
		"Compare the tool with your approved list",
		"Remove the server that offers it if nobody added it on purpose",
		"Add the tool to the list only after somebody has read its description",
	},
	"mcp_tool_tamper": {
		"Stop using the tool until its new description has been read",
		"Compare it with the approved text",
		"Pin the version of the tool server",
	},
	"model_key_tested": {
		"Replace the key now",
		"Look for calls with this key that worked, and at the bill",
		"Set a spending limit, and allow the key only the models you use",
	},
	"shared_model_key": {
		"Ask the owner of the key whether these places are theirs",
		"Replace the key if not",
		"Keep keys on a server and never in an app that others can open",
	},
	"token_scope_wider": {
		"Revoke the token",
		"Ask the service why it granted more than was asked for",
		"Let the agent refuse a token that is wider than its task",
	},
}
