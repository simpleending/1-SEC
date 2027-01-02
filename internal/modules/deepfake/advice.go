package deepfake

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"brand_in_domain": {
		"Ask the company on an address or number that you already have",
		"If the name is real, add it to trusted_domains",
		"Look who else got mail from this domain",
	},
	"colleague_name": {
		"Ask the colleague on another channel whether they wrote it",
		"If the address is theirs, add it to mail.people",
		"Warn colleagues, because such mail goes to several people",
	},
	"risky_attachment": {
		"Ask the sender in another way what the file is",
		"Open it only on a machine that holds nothing of value",
		"Remove it from all mailboxes if nobody expected it",
	},
	"declared_ai_media": {
		"Nothing to do when everybody knows that it is made by AI",
		"Do not accept it as a proof of who somebody is or what happened",
	},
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
	"look_alike_link": {
		"Do not open the link, and remove the message from all mailboxes",
		"If somebody signed in there, change that password and end all sessions",
		"Block the domain and report it to its registrar",
	},
	"look_alike_registered": {
		"Look at the name without signing in anywhere, and ask the registrar who is behind it",
		"Warn the people who pay invoices, and block the name in your mail system",
		"If the name is yours, add it to trusted_domains",
	},
	"mail_record_weaker": {
		"Ask the people who look after your DNS whether they changed the record",
		"If nobody did, change the password of the DNS provider and look at all other records",
		"Put the record back and check it with 1sec check domain",
	},
	"short_link": {
		"Do not open the link; open the site of the company yourself",
		"Ask the sender on another channel whether the message is theirs",
		"If somebody signed in there, change that password and end all sessions",
	},
	"lure_wave": {
		"Stop the mailbox from sending and end all its sessions",
		"Change its password and check its second factor and forwarding rules",
		"Remove the messages and warn the people who got them",
	},
	"own_domain_forged": {
		"Ask the colleague on another channel whether they sent it",
		"Check with 1sec check domain which servers may send for your domain",
		"When every honest service passes, set the DMARC rule to quarantine or reject",
	},
	"own_domain_list": {
		"Nothing to do if colleagues use this list",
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
