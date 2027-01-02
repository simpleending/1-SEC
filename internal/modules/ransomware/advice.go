package ransomware

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"backup_retention": {
		"Ask who shortened the time",
		"Set it back before old copies are deleted",
		"Keep one copy that nobody can delete",
	},
	"backup_missing": {
		"Check whether the backup job ran and where it writes",
		"Make one backup now and keep a copy that this computer cannot delete",
		"Restore one file as a test",
	},
	"backup_old": {
		"Look into the log of the backup program for the first failed run",
		"Make one backup now",
		"Set max_age_hours to fit your plan if this age is intended",
	},
	"backup_gone": {
		"Ask who removed it, and check the other copies now",
		"If nobody did, treat it as an attack: take the computer off the network, but leave it on",
		"Keep one copy that nobody can delete",
	},
	"backup_untested": {
		"Restore a few files into an empty folder and open them",
		"Then update restore_test_file, or send a backup_status event",
	},
	"backup_unknown": {
		"Check that the engine may read the file or folder named in the setting",
		"Look at the backup program itself until this works",
	},
	"canary_triggered": {
		"Take the computer off the network now, but leave it on",
		"Find the program that changed the decoy file",
		"Check shared folders and your backups before you restore",
	},
	"high_entropy": {
		"Check whether a program that compresses or encrypts was meant to run",
		"If not, take the computer off the network, but leave it on",
		"Compare the file with its last backup",
	},
	"lsass_query": {
		"Nothing to do if the built-in antivirus is meant to run here",
		"If it is switched off or replaced, check the program file that asked",
		"Turn on LSA protection so that other programs cannot read the passwords",
	},
	"password_store_read": {
		"Check what the named program is and whether you installed it",
		"If not, take the computer off the network, but leave it on",
		"Change the saved passwords and end open sign-ins from another computer",
	},
	"stolen_passwords_sent": {
		"Take the computer off the network now, but leave it on",
		"Block the address that received the data",
		"Change every password saved on this computer and end open sign-ins",
	},
	"mass_encryption": {
		"Take the computer off the network now, but leave it on: the key may still be in its memory",
		"Disconnect shared folders and backups",
		"Restore only after you know how they got in",
	},
	"ransom_note": {
		"Take the computer off the network now, but leave it on",
		"Look for the same note on shared folders and other computers",
		"Call the police and your insurer before you answer",
	},
	"ransomware_extension": {
		"Take the computer off the network now, but leave it on",
		"Stop shared folders until you know which account writes there",
		"Check whether a free key exists at nomoreransom.org",
	},
	"rapid_rename": {
		"Check whether a person or a tool renames these files on purpose",
		"If not, take the computer off the network, but leave it on",
		"Protect the backups first",
	},
	"share_encryption": {
		"Take the named computer off the network now, but leave it on",
		"Close the share, or lock the named account, until you know more",
		"Protect the backups that the same account can reach",
	},
	"files_erased": {
		"Ask whether somebody deleted these files for good on purpose",
		"If not, take the computer off the network, but leave it on",
		"Do not write to the disk until you have checked the backups",
	},
	"encrypted_with_tool": {
		"Ask whether somebody encrypted these files on purpose",
		"If not, take the computer off the network, but leave it on",
		"Keep the memory of the computer: the key may still be in it",
	},
	"strange_ending": {
		"Open one of the new files: can it still be read?",
		"If not, take the computer off the network now, but leave it on",
		"Protect the backups first",
	},
	"watched_folder_away": {
		"Check the folder name in the settings, and whether the disk or share is connected",
		"Check that the account of 1-SEC may read it",
		"Remove the folder from the settings if it is gone for good",
	},
	"tracking_capacity": {
		"More programs are active than the engine can follow",
		"Exclude folders of build or test jobs that write very many files",
		"Attacks on other files can be missed until this is over",
	},
}
