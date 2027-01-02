package runtime

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"windows_task": {
		"Look at the task in the Task Scheduler and at the file that it starts",
		"If nobody knows it, switch it off, keep a copy of the file, then delete both",
		"Look at what the account did at that time",
	},
	"windows_service_created": {
		"Look at the service in the list of services and at the file that it starts",
		"If nobody knows it, stop it, keep a copy of the file, then delete both",
		"Only an administrator can add a service, so find out who used such an account",
	},
	"log_cleared": {
		"Ask the named account why the log was erased",
		"Look for the records in a central log server or in a backup",
		"If nobody knows about it, treat the computer as broken into",
	},
	"audit_policy_reduced": {
		"Ask the named account, and look at the group policies that changed",
		"Switch the auditing on again with a group policy, so that a single computer cannot change it",
	},
	"accounts_locked": {
		"Look at the named computer: it may guess passwords, or a program there has an old one",
		"Unlock the accounts only when the cause is known",
	},
	"admin_share_program": {
		"Check whether the address belongs to your software distribution or to an administrator",
		"If not, take both computers off the network and set a new password for the account",
		"Keep a copy of the file, and look whether a new service or task starts it",
	},
	"registry_guarded": {
		"Find out which program made the change, and why",
		"Put the old value back if nobody knows it, and keep a copy of the file that it names",
	},
	"sysmon_lead": {
		"Look at the program and at who started it",
		"If nobody knows it, keep a copy for analysis and remove it",
	},
	"attack_tool_script": {
		"Ask whether a security test is running",
		"If not, take the computer off the network and set new passwords for the accounts that used it",
		"The whole script is in the PowerShell log of Windows, under record 4104",
	},
	"coin_miner": {
		"If you do not mine yourself, stop the program and keep a copy of its file",
		"Find out how it came here, for example an open service, a weak password or a bad package, and close that way",
		"Look for what starts it again: cron, services and sign-in files",
	},
	"kernel_module_loaded": {
		"Ask who loaded the module, and compare its name with what you installed",
		"If nobody knows it, take the computer off the network and start it from a clean disk to look at it",
		"On servers, forbid new modules after the start with kernel.modules_disabled=1",
	},
	"kernel_program_loaded": {
		"Check whether a monitoring, network or container tool that you use needs it",
		"List all such programs with bpftool prog",
		"Keep kernel.unprivileged_bpf_disabled at 1 or 2",
	},
	"root_without_known_way": {
		"Treat the computer as taken over until you know better: take it off the network",
		"Find out what the program is and how it came here",
		"Install the newest kernel and restart",
	},
	"process_memory_write": {
		"Check whether a debugger, a game tool or wine was in use",
		"If not, stop both programs and look at how the first one started",
		"Keep kernel.yama.ptrace_scope at 1 or higher",
	},
	"hidden_process": {
		"Take the computer off the network",
		"Start it from a clean disk and look at it from there, because its own tools may lie",
		"Plan to install it again and change the passwords that were used on it",
	},
	"watch_record_changed": {
		"Find out who could write to the data folder of 1-SEC, and when",
		"Compare start entries and important files with a backup or a clean computer",
		"If you restored or moved the data folder yourself, no action is needed",
	},
	"known_malicious_file": {
		"Take the computer off the network and stop the program if it runs",
		"Keep a copy of the file for analysis, then remove it",
		"Find out how the file arrived and which other computers have it",
	},
	"known_files_unread": {
		"Repair the file, or write the last one back",
		"Replace such files by renaming a complete new one, not by writing into the old one",
	},
	"removable_storage_connected": {
		"Ask who connected it and why",
		"Do not open files on a drive that you do not know",
		"If it is expected, add it to usb_allowed in the settings",
	},
	"scheduled_task_open_folder": {
		"Delete the task and keep a copy of the file it starts",
		"Look at the file and at what started the command",
		"Allow programs to start only from folders that users cannot write to",
	},
	"amsi_bypass": {
		"Take the computer off the network, because its script check was switched off",
		"Find the script that did it and who started it",
		"Allow only signed scripts",
	},
	"boot_config_change": {
		"Find out who changed how this computer starts",
		"Set the value back",
		"Check for a new driver or service",
	},
	"byovd_driver_load": {
		"Take the computer off the network",
		"Turn on the driver block list of Windows",
		"Look for a security program that stopped after the driver was loaded",
	},
	"download_cradle": {
		"Find the program that started it, often a document or a web server",
		"Block the address it loaded from",
		"Look at what ran afterwards",
	},
	"driver_open_folder": {
		"Check who made the driver and whether you installed it",
		"Move drivers out of folders that everyone can write to",
		"Take the computer off the network if you do not know it",
	},
	"encoded_fileless_exec": {
		"Decode the command and read what it does",
		"Find the program that started it",
		"Take the computer off the network if nobody can explain it",
	},
	"encoded_powershell": {
		"Decode the text: it is base64 in UTF-16",
		"Find the program that started it",
		"Turn on the log for script blocks",
	},
	"etw_bypass": {
		"Take the computer off the network, because it no longer writes a full log",
		"Find the program that changed the log functions",
		"Use the logs of other systems for this time",
	},
	"external_finding_match": {
		"Open the finding in the tool that reported it",
		"Follow its advice first",
		"Compare the time with other alerts of this computer",
	},
	"library_path_hijack": {
		"Remove the library from the folder",
		"Find out who put it there",
		"Set the search path so that open folders come last",
	},
	"lolbin_abuse": {
		"Look at the whole command and at the program that started it",
		"Block the address or file it used",
		"Forbid this Windows tool for people who do not need it",
	},
	"lua_shellcode_loader": {
		"Take the computer off the network",
		"Find where the script came from, often a game cheat or a free tool",
		"Replace passwords saved in the browser",
	},
	"malicious_persistence": {
		"Remove the entry, but keep a copy of the file it starts",
		"Find out what else was set up at the same time",
		"Change the passwords used on this computer",
	},
	"persistence_created": {
		"Check which program now starts by itself and who set it up",
		"Remove it if nobody knows it",
		"Compare with other computers",
	},
	"remote_script": {
		"Read the script at this address before you trust it",
		"Look at what it changed on this computer",
		"Download scripts first, check them, and then run them",
	},
	"secure_boot_bypass": {
		"Take the computer off the network and do not trust its system",
		"Install the update of the maker and of the boot block list",
		"Install the system again from a clean medium",
	},
	"sensitive_file_read": {
		"Ask who started the program that read it",
		"If nobody did, change the passwords and keys in that file",
		"Look at what else this account did around that time",
	},
	"reverse_shell": {
		"Disconnect this computer from the network",
		"Stop the program and find out what started it",
		"Change the passwords and keys that were on this computer",
	},
	"path_climb": {
		"Check whether a website or app passed the path on from a visitor",
		"If so, let that app open files only in its own folder",
	},
	"container_raw_network": {
		"Ask whether somebody was looking for a network fault",
		"If not, take the NET_RAW right away from this container",
	},
	"container_cluster_access": {
		"Check whether this service needs the Kubernetes control address",
		"If not, turn off its service account token",
	},
	"process_attach": {
		"Ask whether somebody was looking for a fault",
		"If not, stop the program that attached and change the secrets the other one holds",
	},
	"container_new_program": {
		"Check who added the program and what it does",
		"Start the container again from its image",
	},
	"hidden_code": {
		"Unpack the text without running it and read what it does",
		"Find out which program or person started it",
		"If you do not know it, take the computer off the network and look for new files and accounts",
	},
	"account_weakened": {
		"Ask who changed the account, and why",
		"Undo the change and close open sessions of the account",
		"Look for other new accounts and keys",
	},
	"kernel_module_open_folder": {
		"Take the computer off the network",
		"Do not trust what its own tools show. Look at the disk from another system",
		"Install the computer again if you do not know the module",
	},
	"dns_tunnel_command": {
		"Unpack the text in the name to see what left the computer",
		"Find out which program or person started the lookup",
		"Let computers ask only your own name servers",
	},
	"credential_search": {
		"Ask who searched, and why",
		"Replace the keys that the search could find",
	},
	"sensitive_file_change": {
		"Ask who changed the file",
		"Compare it with the last backup",
		"Look for new accounts and keys",
	},
	"suspicious_file": {
		"Do not open the file",
		"Check its hash with your virus scanner",
		"Find out which program wrote it",
	},
	"symlink_creation": {
		"Check where the link points and who made it",
		"Remove it if a privileged program would follow it",
	},
	"symlink_privilege_escalation": {
		"Remove the link and stop the program that follows it",
		"Update that program",
		"Check the target for changes",
	},
	"uefi_modification": {
		"Do not trust this computer, even after a new installation",
		"Load the firmware of the maker",
		"Replace the keys and passwords used on it",
	},
	"wmi_execution": {
		"Find out from which computer the order came",
		"Check the account that was used",
		"Look for permanent WMI entries",
	},
	"ytdlp_rce": {
		"Update yt-dlp",
		"Check what the started command did",
		"Run it as a user without rights",
	},
}
