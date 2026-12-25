package injection

// ownAdvice holds the next steps for alerts whose answer is not the general one.
var ownAdvice = map[string][]string{
	"web_shell_upload": {
		"Delete the file and check whether anyone opened it",
		"Allow only known file endings, and give uploads new names",
		"Never run programs from the folder for uploaded files",
	},
	"web_shell_command": {
		"Take the server off the network and keep the script for the investigation",
		"Replace every password and key that the server could read",
		"Restore the server from a clean copy and fix the upload that let the file in",
	},
}
