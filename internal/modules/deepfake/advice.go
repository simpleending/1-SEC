package deepfake

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"deepfake_video": {
		"End the call and call the person back on a number you know",
		"Do not act on anything the call asked for",
		"Keep the recording",
	},
	"help_desk_scam": {
		"Hang up and call your own help desk on its known number",
		"If somebody shared the screen or installed a program, take that computer off the network",
		"Warn colleagues, because these callers try many",
	},
	"disguised_attachment": {
		"Do not open the file, and remove the message from all mailboxes",
		"If somebody opened it, take that computer off the network",
		"Block programs inside attachments and archives that cannot be checked",
	},
	"lure_wave": {
		"Stop the mailbox from sending and end all its sessions",
		"Change its password and check its second factor and forwarding rules",
		"Remove the messages and warn the people who got them",
	},
	"reply_chain_anomaly": {
		"Ask the sender on another channel whether this reply is theirs",
		"Do not open its links or files",
		"Check whether the sender's mailbox is under somebody else's control",
	},
	"suspicious_request": {
		"Do not pay",
		"Call the person on a number from your own directory, not from the message",
		"If money has left, call the bank now: the first hours count",
	},
	"svg_attachment": {
		"Do not open the picture in a browser",
		"Block SVG files in mail if nobody needs them",
		"Check who already opened it and whether they typed a password",
	},
	"video_analysis_unavailable": {
		"Judge this call by calling the person back",
		"Connect a video check if you want one",
		"A call without a check is not proof of a fake or of a real person",
	},
}
