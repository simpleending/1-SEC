package injection

// ownAdvice holds the next steps for alerts whose answer is not the general one.
var ownAdvice = map[string][]string{
	"web_shell_upload": {
		"Delete the file and check whether anyone opened it",
		"Allow only known file endings, and give uploads new names",
		"Never run programs from the folder for uploaded files",
	},
	"web_probing": {
		"Look at which requests of this address were answered with 200",
		"Remove old copies, test pages and admin pages that nobody outside needs",
		"If it goes on, slow this address down at your web server or CDN",
	},
	"signin_refusals": {
		"Look in the log of your application for the accounts and for a sign-in that worked afterwards",
		"Limit sign-ins per address and per account, and turn on a second factor",
		"If it is your own program, give it a new password",
	},
	"web_shell_command": {
		"Take the server off the network and keep the script for the investigation",
		"Replace every password and key that the server could read",
		"Restore the server from a clean copy and fix the upload that let the file in",
	},
}
