// Package compliance relates the requirements of common frameworks to the
// modules, host checks and checks of settings of 1-SEC. It is supporting evidence only. The short
// descriptions are our own words, not the text of the frameworks.
package compliance

// Requirement is one requirement that 1-SEC can give some evidence for.
type Requirement struct {
	ID      string
	About   string
	Limit   string // what the listed modules and checks do not show
	Modules []string
	Checks  []string
	Topics  []string // checks of settings in AWS, clusters, files and GitHub
}

// Gap is something that 1-SEC does not cover.
type Gap struct {
	ID    string `json:"id"`
	About string `json:"about"`
}

// Framework is one mapping. Requirements that appear in neither list are not
// covered either.
type Framework struct {
	Key, Name    string
	Requirements []Requirement
	NotCovered   []Gap
}

var (
	signInChecks    = []string{"empty-passwords", "blank-passwords", "password-length", "ssh-password-auth", "ssh-empty-passwords", "auto-login"}
	privilegeChecks = []string{"root-accounts", "sudo-nopasswd", "sudoers-permissions", "passwd-permissions", "shadow-permissions", "uac", "uac-prompt"}
	firewallChecks  = []string{"firewall", "firewall-domain", "firewall-public", "firewall-service"}
	malwareChecks   = []string{"defender-realtime", "tamper-protection", "gatekeeper", "system-integrity"}
	updateChecks    = []string{"auto-updates", "update-download", "security-updates", "os-updates", "app-updates"}
	cryptoChecks    = []string{"ssh-old-algorithms", "ssh-quantum-safe"}
	logChecks       = []string{"audit-daemon", "powershell-logging"}
	hardeningChecks = []string{"ssh-root-login", "ssh-max-auth-tries", "path-writable", "aslr", "tmp-mount", "shm-mount", "setuid-core-dumps",
		"exposed-services", "docker-socket", "secure-boot", "system-integrity", "lsa-protection", "credential-guard", "wdigest", "ntlm-level",
		"smb1", "llmnr", "autorun", "remote-login", "file-sharing"}
)

func join(lists ...[]string) []string {
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	return all
}

// Frameworks lists the mappings. The source of the identifiers is noted above
// each one. Sources were read on 2027-01-01. Leave out what cannot be checked.
var Frameworks = []Framework{
	// PCI DSS 4.0.1. Identifiers as listed for PCI DSS 4.0 in
	// https://learn.microsoft.com/en-us/azure/governance/policy/samples/pci-dss-4-0
	// Version 4.0.1 added and removed no requirements:
	// https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1
	// 6.4.2 is not in that list. PCI SSC FAQ 1593 names it as the successor of
	// 6.4.1 from 31 March 2025: https://www.pcisecuritystandards.org/faqs/1593/
	{"pci", "PCI DSS 4.0.1", []Requirement{
		{ID: "1.4.1", About: "Network security controls sit between trusted and untrusted networks", Limit: "A firewall on this computer, and the cloud and cluster settings that were checked; not your network design.",
			Modules: []string{"network_guardian"}, Checks: firewallChecks, Topics: []string{topicNetwork}},
		{ID: "2.2.1", About: "Systems are set up and kept to a secure configuration standard", Limit: "A fixed list of settings, not your own standard.",
			Modules: []string{"cloud_posture"}, Checks: join(hardeningChecks, privilegeChecks), Topics: []string{topicHardening}},
		{ID: "4.2.1", About: "Strong cryptography protects card data on open networks", Limit: "Only the connections, servers and settings that are reported or that you let it check.",
			Modules: []string{"quantum_crypto"}, Checks: cryptoChecks, Topics: []string{topicTransport}},
		{ID: "5.2.1", About: "Anti-malware is in place on system components", Limit: "1-SEC is not a full anti-malware product.",
			Modules: []string{"ransomware", "runtime_watcher"}, Checks: malwareChecks},
		{ID: "6.3.3", About: "Security patches are installed against known weaknesses", Limit: "Says if updates are automatic, not if each patch is installed in time.",
			Checks: updateChecks},
		{ID: "6.4.2", About: "An automated tool in front of public web applications detects and stops attacks", Limit: "Detection works on the requests that reach the engine; stopping them needs enforcement or a gateway.",
			Modules: []string{"injection_shield", "api_fortress"}},
		{ID: "8.3.4", About: "Accounts lock after at most 10 wrong passwords", Limit: "The lockout check reads Windows only.",
			Modules: []string{"auth_fortress"}, Checks: []string{"account-lockout"}},
		{ID: "10.2.1", About: "Audit logs are turned on for system components", Limit: "Does not show what each application logs.",
			Checks: logChecks, Topics: []string{topicLogging}},
		{ID: "10.4.1", About: "Security logs are reviewed at least daily", Limit: "Shows automated analysis, not that your people read the alerts.",
			Modules: []string{"auth_fortress", "identity_monitor", "runtime_watcher", "network_guardian"}},
		{ID: "10.4.1.1", About: "Automated tools do the log review", Limit: "Only for the logs that are connected to the engine.",
			Modules: []string{"auth_fortress", "identity_monitor", "runtime_watcher", "network_guardian", "injection_shield"}},
		{ID: "10.6.1", About: "System clocks are kept in step by time synchronisation", Limit: "Read on Linux only.",
			Checks: []string{"time-sync"}},
		{ID: "11.5.1", About: "Intrusion detection watches traffic and alerts on suspected compromise", Limit: "Only the traffic that is reported to the modules; not proof of placement at your network edge.",
			Modules: []string{"network_guardian", "iot_shield"}},
		{ID: "11.5.2", About: "Changes to critical files are detected and reported", Limit: "File watching covers the paths you configure.",
			Modules: []string{"runtime_watcher", "ransomware"}},
	}, []Gap{
		{"3", "Protection of stored account data"},
		{"7", "Access limited by business need"},
		{"9", "Physical access"},
		{"12", "Policies and security programme"},
	}},

	// HIPAA Security Rule, 45 CFR part 164 subpart C, as amended at 78 FR 5694
	// (2013): https://www.law.cornell.edu/cfr/text/45/164.308 and
	// https://www.law.cornell.edu/cfr/text/45/164.312
	{"hipaa", "HIPAA Security Rule (45 CFR 164)", []Requirement{
		{ID: "164.308(a)(1)(ii)(D)", About: "Records of system activity are reviewed regularly", Limit: "Shows automated analysis, not your review procedure.",
			Modules: []string{"auth_fortress", "identity_monitor", "runtime_watcher", "network_guardian"}, Checks: logChecks},
		{ID: "164.308(a)(5)(ii)(B)", About: "Malicious software is guarded against, detected and reported", Limit: "1-SEC is not a full anti-malware product.",
			Modules: []string{"ransomware", "runtime_watcher"}, Checks: malwareChecks},
		{ID: "164.308(a)(5)(ii)(C)", About: "Sign-in attempts are monitored and problems reported",
			Modules: []string{"auth_fortress", "identity_monitor"}, Checks: []string{"account-lockout"}},
		{ID: "164.308(a)(6)(ii)", About: "Security incidents are identified, answered and recorded", Limit: "Shows detection; the response and the record are your procedure.",
			Modules: []string{"network_guardian", "auth_fortress", "runtime_watcher", "ransomware", "ai_analysis_engine"}},
		{ID: "164.312(a)(1)", About: "Only allowed people and programs get access", Limit: "Operating system accounts, and the cloud, cluster and repository rights that were checked; not access inside your applications.",
			Modules: []string{"identity_monitor"}, Checks: join(privilegeChecks, []string{"guest-account", "smb-guest"}), Topics: []string{topicAccess}},
		{ID: "164.312(a)(2)(iii)", About: "Sessions end or lock after a time without use", Limit: "Screen lock is read on macOS only.",
			Checks: []string{"screen-lock"}},
		{ID: "164.312(a)(2)(iv)", About: "Stored health information is encrypted", Limit: "The system disk, and the cloud storage that was checked.",
			Checks: []string{"disk-encryption"}, Topics: []string{topicEncryption}},
		{ID: "164.312(b)", About: "Activity in systems with health information is recorded and examined",
			Modules: []string{"auth_fortress", "identity_monitor", "runtime_watcher"}, Checks: logChecks, Topics: []string{topicLogging}},
		{ID: "164.312(c)(1)", About: "Health information is protected from wrong change or destruction", Limit: "Files you configure for watching; not data inside applications.",
			Modules: []string{"ransomware", "runtime_watcher"}},
		{ID: "164.312(d)", About: "People and systems prove who they are",
			Modules: []string{"auth_fortress"}, Checks: signInChecks, Topics: []string{topicSignIn}},
		{ID: "164.312(e)(1)", About: "Health information is protected while it is sent", Limit: "Weak cryptography that is reported or configured; not every connection.",
			Modules: []string{"quantum_crypto"}, Checks: join(cryptoChecks, []string{"smb1", "smb-signing"}), Topics: []string{topicTransport}},
	}, []Gap{
		{"164.308(a)(3)", "Workforce security"},
		{"164.308(a)(7)", "Contingency plan and recovery"},
		{"164.310", "Physical safeguards"},
		{"164.314", "Business associate and other organisational contracts"},
		{"164.316", "Policies, procedures and documentation"},
	}},

	// AICPA Trust Services Criteria (2017, points of focus revised 2022).
	// Identifiers as listed in
	// https://learn.microsoft.com/en-us/azure/governance/policy/samples/soc-2
	{"soc2", "SOC 2 (Trust Services Criteria 2017, revised 2022)", []Requirement{
		{ID: "CC6.1", About: "Logical access to systems is protected",
			Modules: []string{"auth_fortress", "identity_monitor"}, Checks: join(signInChecks, privilegeChecks, []string{"guest-account", "disk-encryption"}), Topics: []string{topicAccess, topicSignIn, topicEncryption, topicSecrets}},
		{ID: "CC6.6", About: "Systems are protected against threats from outside", Limit: "Stopping attacks needs enforcement or a gateway.",
			Modules: []string{"network_guardian", "api_fortress", "injection_shield"}, Checks: join(firewallChecks, []string{"exposed-services", "remote-login"}), Topics: []string{topicNetwork}},
		{ID: "CC6.8", About: "Unauthorised or malicious software is prevented or detected", Limit: "1-SEC is not a full anti-malware product.",
			Modules: []string{"runtime_watcher", "ransomware", "supply_chain"}, Checks: malwareChecks},
		{ID: "CC7.1", About: "Configuration changes and new weaknesses are noticed", Limit: "Run the host check on a schedule to notice a setting that changed.",
			Modules: []string{"cloud_posture", "supply_chain"}, Checks: join(hardeningChecks, updateChecks), Topics: []string{topicHardening}},
		{ID: "CC7.2", About: "System components are monitored for unusual behaviour",
			Modules: []string{"network_guardian", "runtime_watcher", "auth_fortress", "identity_monitor", "api_fortress", "ai_containment", "llm_firewall"}},
	}, []Gap{
		{"CC1-CC5", "Control environment, communication, risk assessment, monitoring of controls and control activities"},
		{"CC6.4, CC6.5", "Physical access and assets"},
		{"CC7.3-CC7.5", "Judging, answering and recovering from incidents"},
		{"CC8.1", "Change management"},
		{"A1, C1, privacy", "Availability, confidentiality and privacy criteria"},
	}},

	// NIST Cybersecurity Framework 2.0 (NIST CSWP 29, February 2024).
	// Identifiers checked at
	// https://csf.tools/reference/nist-cybersecurity-framework/v2-0/
	{"nist", "NIST Cybersecurity Framework 2.0", []Requirement{
		{ID: "PR.AA-03", About: "Users, services and hardware are authenticated",
			Modules: []string{"auth_fortress"}, Checks: signInChecks, Topics: []string{topicSignIn}},
		{ID: "PR.AA-05", About: "Access rights are limited to what is needed and reviewed", Limit: "No review of who should have which right.",
			Modules: []string{"identity_monitor", "ai_containment"}, Checks: privilegeChecks, Topics: []string{topicAccess}},
		{ID: "PR.DS-01", About: "Stored data is protected", Limit: "Disk encryption, the cloud storage that was checked, and ransomware warning only.",
			Modules: []string{"ransomware"}, Checks: []string{"disk-encryption"}, Topics: []string{topicEncryption}},
		{ID: "PR.DS-02", About: "Data is protected while it is sent",
			Modules: []string{"quantum_crypto"}, Checks: join(cryptoChecks, []string{"smb1", "smb-signing"}), Topics: []string{topicTransport}},
		{ID: "PR.PS-01", About: "Configuration management is in place", Limit: "A fixed list of settings, not your configuration process.",
			Modules: []string{"cloud_posture"}, Checks: join(hardeningChecks, firewallChecks, updateChecks), Topics: []string{topicHardening}},
		{ID: "PR.PS-04", About: "Log records are made and available for monitoring",
			Checks: join(logChecks, []string{"time-sync"}), Topics: []string{topicLogging}},
		{ID: "DE.CM-01", About: "Networks and network services are monitored",
			Modules: []string{"network_guardian", "iot_shield", "api_fortress"}},
		{ID: "DE.CM-03", About: "Activity of people and use of technology are monitored",
			Modules: []string{"identity_monitor", "auth_fortress", "llm_firewall", "ai_containment"}},
		{ID: "DE.CM-09", About: "Computers, software, runtime environments and data are monitored",
			Modules: []string{"runtime_watcher", "ransomware", "supply_chain", "cloud_posture", "data_poisoning"}},
		{ID: "DE.AE-02", About: "Possible attacks are analysed to understand them",
			Modules: []string{"ai_analysis_engine"}},
	}, []Gap{
		{"GV", "Govern"},
		{"ID", "Identify"},
		{"PR.AA-06", "Physical access"},
		{"PR.DS-11", "Backups"},
		{"RS", "Respond"},
		{"RC", "Recover"},
	}},

	// ISO/IEC 27001:2022 Annex A. Identifiers and titles checked at
	// https://isms.online/iso-27001/annex-a
	{"iso27001", "ISO/IEC 27001:2022 Annex A", []Requirement{
		{ID: "A.5.17", About: "Passwords and other sign-in secrets are managed well", Limit: "A few local password settings, and keys in the settings that were checked.",
			Checks: []string{"empty-passwords", "blank-passwords", "password-length"}, Topics: []string{topicSecrets}},
		{ID: "A.8.5", About: "Sign-in is secure",
			Modules: []string{"auth_fortress"}, Checks: join(signInChecks, []string{"account-lockout", "screen-lock"}), Topics: []string{topicSignIn}},
		{ID: "A.8.7", About: "Malware is protected against", Limit: "1-SEC is not a full anti-malware product.",
			Modules: []string{"ransomware", "runtime_watcher"}, Checks: malwareChecks},
		{ID: "A.8.8", About: "Technical weaknesses are found and fixed", Limit: "Not a vulnerability scan.",
			Modules: []string{"supply_chain"}, Checks: updateChecks},
		{ID: "A.8.9", About: "Secure configurations are set and watched",
			Modules: []string{"cloud_posture"}, Checks: join(hardeningChecks, privilegeChecks), Topics: []string{topicHardening}},
		{ID: "A.8.15", About: "Activity is logged",
			Checks: logChecks, Topics: []string{topicLogging}},
		{ID: "A.8.16", About: "Networks, systems and applications are watched for unusual behaviour",
			Modules: []string{"network_guardian", "runtime_watcher", "auth_fortress", "identity_monitor", "api_fortress"}},
		{ID: "A.8.17", About: "Clocks are synchronised", Limit: "Read on Linux only.",
			Checks: []string{"time-sync"}},
		{ID: "A.8.20", About: "Networks are secured",
			Modules: []string{"network_guardian"}, Checks: join(firewallChecks, []string{"exposed-services"}), Topics: []string{topicNetwork}},
		{ID: "A.8.24", About: "Cryptography is used by clear rules", Limit: "Weak algorithms, disk encryption and the settings that were checked; not your key rules.",
			Modules: []string{"quantum_crypto"}, Checks: join(cryptoChecks, []string{"disk-encryption"}), Topics: []string{topicEncryption, topicTransport}},
	}, []Gap{
		{"Clauses 4-10", "The management system itself"},
		{"A.6", "People controls"},
		{"A.7", "Physical controls"},
		{"A.8.13", "Information backup"},
		{"A.8.32", "Change management"},
	}},
}

// ByKey finds a framework.
func ByKey(key string) (Framework, bool) {
	for _, f := range Frameworks {
		if f.Key == key {
			return f, true
		}
	}
	return Framework{}, false
}
