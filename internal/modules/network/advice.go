package network

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"certificate_relay": {
		"Block sign-ins from this computer to the certificate server",
		"Revoke certificates that were issued since then",
		"Turn on extended protection on its web page, and turn off NTLM there",
	},
	"ddos": {
		"Tell your provider or protection service now",
		"Allow only the traffic your service needs",
		"Watch other systems, because floods are used to distract",
	},
	"dga_domain": {
		"Find the program on this computer that asks for these names",
		"Take the computer off the network if you do not know it",
		"Block the names at your name server",
	},
	"dynamic_ip_block": {
		"Check in the log why the address was blocked",
		"Remove the block if it is a partner or your own office",
		"Add addresses that must never be blocked to the allow list",
	},
	"forced_login": {
		"Block outgoing sign-ins (port 445) to this address",
		"Turn off the service that was used, such as the print spooler, on servers",
		"Change the password of the computer account if the answer left your network",
	},
	"geo_fence": {
		"Ask the person whether they travel",
		"Check what the address did before",
		"Change the country list if you have users there",
	},
	"internet_remote_access": {
		"Close this port for the internet today",
		"Let people in through a VPN or a gateway with a second factor",
		"Look for sign-ins from unknown addresses since it was open",
	},
	"ip_reputation": {
		"Look at what this address asked for and what it got",
		"Block it if there is no business reason",
		"Check your own computers if they made the connection",
	},
	"lateral_spread": {
		"Take the first computer off the network",
		"Change the password of the account that was used",
		"Check every computer it reached for new services and jobs",
	},
	"packet_anomaly": {
		"Find the program or device that sends these packets",
		"Block them at the border of the network",
		"Update the system that receives them",
	},
	"rate_limit": {
		"Look at what the sender asked for",
		"Slow it down or block it if nobody knows it",
		"Raise the limit if it is a partner",
	},
	"share_sweep": {
		"Take the computer off the network if nobody planned a scan or a rollout from it",
		"Check the computers it reached for new files, services and jobs",
		"Block file sharing between office computers that do not need it",
	},
	"half_open_flood": {
		"Block the address at the border of the network",
		"Turn on SYN cookies on the server it aimed at",
		"Check which ports answered it and close the ones nobody needs",
	},
	"tunnel_remote_access": {
		"Stop the tunnel program and take the computer off the network",
		"Change the password of the account that signed in, and check the computer it reached",
		"Block tunnel services at the firewall for servers",
	},
	stoppedScan: {
		"Nothing, if the firewall stopped it: every public address is scanned all day",
		"Check that no port is open that nobody needs",
		"Look at the address again if it also signs in somewhere",
	},
	scanGotThrough: {
		"Check whether this service must be open to the internet",
		"Look for sign-ins from this address and for failed ones",
		"Allow only known addresses, or put the service behind a VPN",
	},
	"slow_port_scan": {
		"Find out who runs the scan",
		"If it comes from inside, check that computer for foreign programs",
		"Close ports that nobody needs",
	},
	"tracking_capacity": {
		"More senders are active than the engine can follow; look for a flood",
		"Give the engine more limited sources, or filter before it",
		"Older senders are forgotten first, so slow attacks can be missed now",
	},
}
