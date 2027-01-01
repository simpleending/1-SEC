package iot

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"abnormal_payload_size": {
		"Look at the message and what device sent it",
		"Update the device, because long messages are used to break old ones",
		"Limit the message size at the gateway",
	},
	"activity_spike": {
		"Check whether an update or a new task explains it",
		"If not, take the device off the network and restart it",
		"Change its password",
	},
	"ot_new_contact": {
		"Ask the people who run the plant whether this computer may talk to the controller",
		"If yes, accept it with 1sec devices accept; if it is there only today, leave it as it is",
		"If nobody knows it, take it off the network and compare the program and the setpoints of the controller with your copy",
	},
	"s7_control_command": {
		"Ask the engineers whether they worked on this controller just now",
		"If not, take the sender off the network and compare the program in the controller with your copy",
		"Turn on the password and the write protection of the controller",
	},
	"cip_control_command": {
		"Ask the engineers whether they worked on this controller just now",
		"If not, take the sender off the network and compare the program and the tags with your copy",
		"Put the key switch of the controller on RUN, so that nobody changes it over the network",
	},
	"iec104_control_command": {
		"Ask the control centre whether it sent this order",
		"If not, cut the sender off and look at the state of the switches on site",
		"Let only the control centre reach port 2404 of the stations",
	},
	"ot_limit_unchecked": {
		"Read the value in the control room and compare it with your limit",
		"If a program always writes the two halves of this value apart, set the limit at the program or the controller",
		"If nobody in the plant sent it, take the sender off the network",
	},
	"device_address_twice": {
		"Look up both hardware addresses with 1sec devices and find the two devices",
		"Give one of them another address if the setting is wrong",
		"If nobody knows one of them, take it off the network and change passwords that went over it",
	},
	"device_list_problem": {
		"Look at the file that was put aside in the folder iot of the data folder",
		"Check the disk and who can write there",
		"If the list is full, look for the switch port or wireless network with very many hardware addresses",
	},
	"ot_identity_sweep": {
		"Find the machine that asked and who sits at it",
		"If it is not your inventory tool, take it off the network and look for what else it did",
		"Let only the engineering and inventory computers reach the controllers",
	},
	"bacnet_control_command": {
		"Ask building services whether they sent it",
		"Allow orders only from their own computer",
		"Block BACnet at the border of the network",
	},
	"bacnet_file_access": {
		"Ask building services whether a backup ran",
		"Block file access on controllers that do not need it",
		"Compare the program of the controller with your copy",
	},
	"bacnet_oversized_payload": {
		"Block the sender",
		"Update the controller",
		"Keep building controls in a network of their own",
	},
	"bacnet_recon": {
		"Find the program that searches",
		"Allow such searches only from known computers",
		"Block BACnet at the border of the network",
	},
	"coap_discovery": {
		"Find out who searches for devices",
		"Block CoAP from outside",
		"Ask for a key on devices that can",
	},
	"csaf_advisories_unusable": {
		"Read the named file and download it again",
		"Until then, a device without a finding may still have one",
	},
	"device_admin_login": {
		"Cut the device off the network",
		"Change the administrator password it used",
		"Look for encrypted or copied files on the server it reached",
	},
	"device_ip_change": {
		"Check whether the device moved or got a new address from the router",
		"If not, look for a second device with the same name",
		"Give important devices a fixed address",
	},
	"device_silent": {
		"Go and look whether the device runs and its cable is in",
		"If it was moved or replaced, write its new name or address into important_devices",
		"If nobody touched it, check who reached it before it went silent",
	},
	"dnp3_control_command": {
		"Ask the control room whether they sent it",
		"Allow orders only from the control server",
		"Use the signed version of DNP3 where you can",
	},
	"firmware_erased": {
		"Take the other devices of this model off the internet",
		"Find out who had access to the management page",
		"Load the maker's firmware and set a new password",
	},
	"firmware_mass_erase": {
		"Block the sender and its account at once",
		"Stop all other firmware work until you know which devices got the order",
		"Load the maker's firmware from a clean copy and set new passwords",
	},
	"firmware_dead_device": {
		"Send a person to the device or use its local console",
		"Load the maker's firmware from a clean copy",
		"Check the other devices that got the same order",
	},
	"ot_mass_switching": {
		"Call the control room now and compare with planned work",
		"If nobody planned it, switch the stations to local control",
		"Cut the sender off from the stations and keep its logs",
	},
	"firmware_inventory_difference": {
		"Compare the device with your list",
		"Correct the list if the change was planned",
		"If not, load the approved firmware again",
	},
	"modbus_broadcast": {
		"Ask the control room whether they sent it, because every device obeyed",
		"Block orders to unit 0 at the gateway",
		"Check the values of all devices on this line",
	},
	"modbus_write_command": {
		"Ask the control room whether they sent it",
		"Allow writing only from the control server",
		"Check the value in the plant itself",
	},
	"mqtt_sys_topic": {
		"Allow the $SYS topics only to administrators of the broker",
		"Find out which program reads them",
	},
	"mqtt_wildcard_sub": {
		"Check whether this is your own collector",
		"Give every client only its own topics",
		"Ask for a password at the broker",
	},
	"new_device": {
		"Find out who connected it",
		"Change its standard password and update it",
		"Put it into the network for devices",
	},
	"opcua_suspicious_op": {
		"Ask the control room whether they sent it",
		"Allow changes only to signed-in users with that role",
		"Turn off anonymous access at the server",
	},
	"ot_alarm_off": {
		"Call the control room and check the plant itself",
		"Turn the alarm on again when the reason is clear",
		"Let a second person approve silencing an alarm",
	},
	"ot_safety_off": {
		"Call the control room now and check the plant itself",
		"Turn the safety function on again, or stop the process by hand",
		"Find out who gave the order and from which computer",
	},
	"protocol_flood": {
		"Find the sender and disconnect it if the plant can run without it",
		"Check whether controllers still answer",
		"Limit messages at the gateway",
	},
	"unusual_hours": {
		"Ask who works with the device at this time",
		"If nobody does, change its password and check its settings",
	},
}
