package ransomware

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	systemDisk  = regexp.MustCompile(`(?i)(^|/dev/|/)(sda|vda|xvda|hda|nvme0n1|mmcblk0|r?disk0)(p?\d+|s\d+)?\b|/dev/(mapper|md)|physicaldrive0\b|\bc:`)
	diskTool    = regexp.MustCompile(`(?i)(^|[/\\])(parted|partprobe|fdisk|gdisk|sgdisk|sfdisk|cfdisk|diskpart|diskutil|mkfs(\.\w+)?|mke2fs|mdadm|lvm|pvcreate|installer|anaconda|subiquity)(\.exe)?$`)
	mkfsDevice  = regexp.MustCompile(`(^|[\s/&|;(])mkfs\.\S+\s.*?(/dev/\S+)`)
	noQuestions = regexp.MustCompile(`\s-(f|ff|force|\w*f)\s|\byes\s*\|`)

	bitlockerKeys = regexp.MustCompile(`\bmanage-bde\b.*\s-protectors\s+-delete\b|\bremove-bitlockerkeyprotector\b`)
	bitlockerLock = regexp.MustCompile(`\bmanage-bde\b.*\s-on\s.*\s-(pw|password)\b|\benable-bitlocker\b.*-passwordprotector\b`)
	scriptParent  = regexp.MustCompile(`(?i)(^|[/\\])(wscript|cscript|mshta|psexesvc|wmiprvse|w3wp)(\.exe)?$`)

	unsignedAllowed = regexp.MustCompile(`\besxcli\s+system\s+settings\s+(kernel\s+set\b.*\bexecinstalledonly\b.*\bfalse\b|advanced\s+set\b.*(execinstalledonly\b.*\s(-i|--int-value)[\s=]+0\b|\s(-i|--int-value)[\s=]+0\b.*execinstalledonly\b))`)
	buildMemory     = regexp.MustCompile(`(?i)\brunner\.(worker|listener)\b`)
	otherMemory     = regexp.MustCompile(`/proc/(\d+|\*|\$\w+)/mem\b`)

	domainServer = regexp.MustCompile(`(?i)(^|[^a-z])(p?dc|adds?|domain[_-]?controller)[_-]?\d*([^a-z]|$)`)
	diskOfVM     = regexp.MustCompile(`(?i)^\s*(?:\[[^\]]*\]\s*|.*/volumes/[^/]+/)?([^/\[\]]+)/[^/]+\.vmdk`)
)

// preparesDisk reports work on a disk that does not hold the system. New disks
// are set up this way. Whoever does it to several disks in an hour, or to the
// system disk, destroys data.
func (i *Interceptor) preparesDisk(event *core.SecurityEvent, device, command string) bool {
	if device == "" || systemDisk.MatchString(device) || noQuestions.MatchString(command) {
		return false
	}
	host := cmp.Or(realHost(event), event.Source)
	device = strings.TrimRight(device, "0123456789")
	if i.disks.Add(host, device) || i.disks.Full(host) {
		return false
	}
	if i.told.Add("disk "+host, device) {
		i.raiseAlert(event, core.SeverityLow,
			"Disk Prepared For Use",
			fmt.Sprintf("A new layout or file system was written to %s on %s. This is normal for a new disk and destroys what was on an old one.", device, host),
			"disk_prepared")
	}
	return true
}

// checkDiskKeys reports disks whose rescue keys are removed. Windows' own disk
// encryption then works for the attacker, and no foreign program is needed.
func (i *Interceptor) checkDiskKeys(event *core.SecurityEvent, line string) bool {
	if !bitlockerKeys.MatchString(line) && !bitlockerLock.MatchString(line) {
		return false
	}
	host := realHost(event)
	severity, why := core.SeverityMedium, "Administrators do this before they set new keys."
	many := i.lockedHosts.Add("all", host)
	switch {
	case many || i.lockedHosts.Full("all"):
		severity, why = core.SeverityCritical, fmt.Sprintf("It happened on %d or more computers within an hour.", manyLocked)
	case scriptParent.MatchString(getStringDetail(event, "parent_process")):
		severity, why = core.SeverityHigh, "A script started it."
	}
	if severity < core.SeverityCritical && !i.told.Add("keys "+host, "x") || severity == core.SeverityCritical && !i.told.Add("keys all", "x") {
		return true
	}
	i.raiseAlert(event, severity,
		"Rescue Keys Of A Disk Removed [T1486]",
		fmt.Sprintf("On %s the keys of the disk encryption were removed or replaced by a password. %s After the next start nobody can open the disk without the new password. Keep the computers switched on and stop the account that did it. MITRE ATT&CK T1486, T1490.", host, why),
		"disk_keys_removed")
	return true
}

const manyLocked = 5

// checkBuildMemory reports a program that reads the memory of the build agent.
// All secrets of the build are there in plain text.
func (i *Interceptor) checkBuildMemory(event *core.SecurityEvent, line string) bool {
	touched := getStringDetail(event, "path") + " " + line
	if !otherMemory.MatchString(touched) || !buildMemory.MatchString(getStringDetail(event, "target")+" "+line+" "+event.Summary) {
		return false
	}
	i.raiseAlert(event, core.SeverityCritical,
		"Secrets Read From The Build Agent [T1003]",
		fmt.Sprintf("%s reads the memory of the program that runs your builds. Every secret of the build is in there. Stop the build, remove the step that did it and replace all secrets. MITRE ATT&CK T1003.007, T1195.002.", cmp.Or(getStringDetail(event, "process_name"), "A program")),
		"credential_dump")
	return true
}

// checkMachineEvent judges what the management server reports about machines.
func (i *Interceptor) checkMachineEvent(event *core.SecurityEvent, action string) bool {
	name, manager := strings.ToLower(getStringDetail(event, "vm_name")), cmp.Or(getStringDetail(event, "hostname"), event.SourceIP)
	switch {
	case strings.Contains(action, "poweredoff"):
		i.stopped.Add(manager+"\x00"+name, time.Now())
		if i.machineStops.add(manager) == manyMachines {
			i.raiseAlert(event, core.SeverityCritical,
				"Many Virtual Machines Stopped [T1529]",
				fmt.Sprintf("%d virtual machines of %s were stopped within an hour. Their disks can only be encrypted while they are off. Check for planned maintenance.", manyMachines, manager),
				"vm_power_off")
		}
	case strings.Contains(action, "reconfigured"):
		disk := diskOfVM.FindStringSubmatch(getStringDetail(event, "path"))
		if disk == nil {
			return false
		}
		owner := strings.ToLower(strings.TrimSpace(disk[1]))
		at, off := i.stopped.Get(manager + "\x00" + owner)
		if owner == name || !off || time.Since(at) > 24*time.Hour {
			return false // backup programs attach the disks of running machines all night
		}
		severity := core.SeverityMedium
		if domainServer.MatchString(owner) {
			severity = core.SeverityCritical
		}
		i.raiseAlert(event.WithNames("host", owner), severity,
			"Disk Of A Stopped Machine Opened Elsewhere [T1003.003]",
			fmt.Sprintf("The disk of %q was attached to %q right after %q was switched off. All its files can be read there, and on a domain controller that means every password. Administrators do this to repair a machine. MITRE ATT&CK T1003.003, T1578.", owner, name, owner),
			"vm_disk_attached")
	case strings.Contains(action, "hostservicestarted") && strings.Contains(strings.ToLower(getStringDetail(event, "target")), "ssh"):
		who := cmp.Or(event.SourceIP, "somebody")
		if i.opened.Add(who, manager) {
			i.raiseAlert(event, core.SeverityHigh,
				"Remote Shell Opened On Many Hosts [T1021.004]",
				fmt.Sprintf("%s switched on the remote shell of %d virtual machine hosts within an hour. It is off by default, and ransomware needs it to reach the hosts. Switch it off again and ask who did it. MITRE ATT&CK T1021.004.", who, manyOpened),
				"esxi_config_tamper")
		}
	default:
		return false
	}
	return true
}

const manyOpened = 3

// realHost names the computer, or nothing. A collector that speaks for many
// computers is not one of them.
func realHost(event *core.SecurityEvent) string {
	return cmp.Or(getStringDetail(event, "host_id"), getStringDetail(event, "hostname"), event.SourceIP)
}

func (i *Interceptor) reportUnsigned(event *core.SecurityEvent) {
	host := realHost(event)
	if !i.told.Add("unsigned "+host, "x") {
		return
	}
	i.raiseAlert(event, core.SeverityHigh,
		"Host May Now Run Any Program [T1685]",
		fmt.Sprintf("On %s the rule was switched off that only installed programs may run. Ransomware for virtual machine hosts needs this. Switch it on again and look for new files in /tmp. MITRE ATT&CK T1685.", host),
		"esxi_config_tamper")
}
