package cloudposture

import (
	"cmp"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"regexp"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	manyDecrypts  = 500 // different data keys within an hour
	manyKeys      = 3   // keys switched off within an hour
	manyPoints    = 10  // recovery points deleted within an hour
	manySnapshots = 30  // disk or database copies deleted within an hour
)

var (
	// cloudCall is a cloud action that a key or storage monitor writes as the purpose.
	cloudCall = regexp.MustCompile(`(?i)\b(?:kms|s3):([A-Za-z]{4,40})|\b(CopyObject|PutObject|DisableKey|ScheduleKeyDeletion|PutBucketLifecycle(?:Configuration)?|DestroyCryptoKeyVersion)\b`)

	// Azure hands out a download link, Google writes a new access list.
	copyExport = regexp.MustCompile(`^microsoft\.(compute/(snapshots|disks)/begingetaccess|sql/servers/databases/export)/action$`)
	copyPolicy = regexp.MustCompile(`(snapshots|images|disks|machineimages)\.setiampolicy$`)

	lockRemoved = map[string]bool{"deletebackupvaultlockconfiguration": true, "deletebackupplan": true,
		"microsoft.dataprotection/backupvaults/backupinstances/delete": true}
	pointDeleted    = regexp.MustCompile(`(^|[.:/])deleterecoverypoint$|/recoverypoints/delete$|\bbackups\.delete$`)
	snapshotDeleted = regexp.MustCompile(`(^|[.:])delete(db|dbcluster)?snapshot$|compute\.snapshots\.delete$|^microsoft\.compute/snapshots/delete$`)
	versionsOff     = regexp.MustCompile(`(?i)"?(status|versioning|new_value)"?\s*[:=]\s*"?suspended`)

	keyOff    = map[string]bool{"disablekey": true, "disablecryptokeyversion": true}
	keyDelete = map[string]bool{"schedulekeydeletion": true, "destroycryptokeyversion": true, "purgedeletedkey": true,
		"microsoft.keyvault/vaults/keys/delete": true, "microsoft.keyvault/vaults/delete": true}

	siteName       = regexp.MustCompile(`(?i)(^|[\W_])(www|web-?site|web-?assets|static|cdn)([\W_]|$)`)
	heldName       = regexp.MustCompile(`(?i)(^|[\W_])(backups?|dumps?|db|database|customers?|private|internal|secrets?|invoices?|payroll|finance|logs?|exports?)([\W_]|$)`)
	backupService  = regexp.MustCompile(`(?i)^(backup|dlm)\.amazonaws\.com$|:assumed-role/(AWSServiceRoleForBackup|AWSServiceRoleForDataLifecycleManager)/|^AWSServiceRoleFor(Backup|DataLifecycleManager)$`)
	saysExpiry     = regexp.MustCompile(`(?i)lifecycle|retention|expir`)
	shortRetention = regexp.MustCompile(`(?i)\b(retention|expiry|after)\D{0,10}\b[0-6]\s*d`)
	shortLifecycle = regexp.MustCompile(`(?i)delete_?after_?days"?\s*[:=]\s*"?[0-6](\D|$)`)

	s3Right = regexp.MustCompile(`(?i)\bs3:[\w*]+|"Action"\s*:\s*(\[[^\]]{0,1000})?"\*"|\bNotAction\b|public-read-write|FULL_CONTROL`)
)

// checkKeyUse reads a cloud action that arrived as a report about keys or
// encryption, and judges it like a line of the cloud's own log.
func (m *Manager) checkKeyUse(event *core.SecurityEvent) {
	found := cloudCall.FindStringSubmatch(truncateText(getStringDetail(event, "purpose")))
	if found == nil {
		return
	}
	seen := *event
	seen.Details = maps.Clone(event.Details)
	seen.Details["action"] = cmp.Or(found[1], found[2])
	if getStringDetail(event, "resource") == "" {
		seen.Details["resource"] = getStringDetail(event, "component")
	}
	if cloudUser(event) == "" {
		seen.Details["user"] = event.SourceIP // the monitor names no account
	}
	m.checkCloudAction(&seen)
}

// checkKeysAndBackups reports what takes away the way back: keys that open the
// data, and the copies that could replace it.
func (m *Manager) checkKeysAndBackups(event *core.SecurityEvent, whole, short, user, resource string, what func() string) {
	is := func(names map[string]bool) bool { return names[whole] || names[short] }
	name := cmp.Or(resource, "the account")
	switch {
	case is(lockRemoved):
		m.observe(event, core.SeverityHigh, "Backup Protection Removed",
			fmt.Sprintf("%s ran %s on %s. Old copies can now be deleted, which intruders do before they encrypt or wipe. Set the protection again and check this account. MITRE ATT&CK T1490.", user, whole, name),
			"cloud_backup_weakened")
	case short == "putbucketversioning" && versionsOff.MatchString(unescaped(what())):
		m.observe(event, core.SeverityMedium, "Old File Versions No Longer Kept",
			fmt.Sprintf("%s switched off versioning on %s. A file that is overwritten or deleted from now on is gone. Turn it on again unless you planned this. MITRE ATT&CK T1490.", user, name),
			"cloud_backup_weakened")
	case (short == "updaterecoverypointlifecycle" || short == "updatebackupplan") && shortLifecycle.MatchString(unescaped(what())):
		m.observe(event, core.SeverityHigh, "Backups Set To Be Deleted Within Days",
			fmt.Sprintf("%s changed %s so that backups are deleted after less than a week. The backup service then removes them itself. Put the old time back and check this account. MITRE ATT&CK T1490, T1485.", user, name),
			"cloud_backup_weakened")
	case (pointDeleted.MatchString(whole) || snapshotDeleted.MatchString(whole)) && expiredByItself(event, user):
		m.observe(event, core.SeverityLow, "Old Backup Removed By Its Retention Rule",
			fmt.Sprintf("The cloud's backup service deleted %s because its keeping time ran out. Nothing to do unless somebody shortened that time.", name),
			"cloud_backup_weakened")
	case pointDeleted.MatchString(whole) && m.path.points.Add(user, resource):
		m.observe(event, core.SeverityHigh, "Many Backups Deleted",
			fmt.Sprintf("Within an hour %s deleted %d recovery points, the last one %s. Without them a wiped system cannot come back. Stop this account and check what is left. MITRE ATT&CK T1490, T1485.", user, manyPoints, name),
			"cloud_backup_weakened")
	case snapshotDeleted.MatchString(whole) && m.path.snapshots.Add(user, resource):
		m.observe(event, core.SeverityMedium, "Many Disk And Database Copies Deleted",
			fmt.Sprintf("Within an hour %s deleted %d snapshots, the last one %s. Cleanup jobs do this, and so do intruders before they ask for money. Ask who runs this account. MITRE ATT&CK T1490.", user, manySnapshots, name),
			"cloud_backup_weakened")
	case is(keyOff) || is(keyDelete):
		if user != "" && m.path.keys.Add(user, resource) {
			m.observe(event, core.SeverityHigh, "Several Encryption Keys Being Disabled Or Deleted",
				fmt.Sprintf("Within an hour %s switched off or scheduled the deletion of %d keys, the last one %s. Everything locked with them becomes unreadable. Cancel the deletion and stop this account. MITRE ATT&CK T1485, T1486.", user, manyKeys, name),
				"cloud_deletion_planned")
			return
		}
		severity, title := core.SeverityLow, "Encryption Key Disabled"
		if is(keyDelete) {
			severity, title = core.SeverityMedium, "Encryption Key Scheduled For Deletion"
		}
		m.observe(event, severity, title,
			fmt.Sprintf("%s ran %s on %s. Data locked with this key cannot be read without it. Undo it unless the key is really unused. MITRE ATT&CK T1485.", user, whole, name),
			"cloud_deletion_planned")
	case short == "decrypt" && publicAddress(event.SourceIP):
		// The same program names each key or customer it unlocks.
		context, _ := json.Marshal([]any{event.Details["request"], event.Details["purpose"]})
		item := fnv.New64a()
		item.Write([]byte(resource))
		item.Write(context)
		if m.path.decrypts.Add(event.SourceIP, strconv.FormatUint(item.Sum64(), 36)) {
			m.observe(event, core.SeverityMedium, "Keys Of Very Many Records Unlocked From Outside",
				fmt.Sprintf("Within an hour %s used %s to unlock %d different data keys with %s, from the public address %s. Somebody who copies a whole database does this. If this address is not your own service, end its sessions. MITRE ATT&CK T1555.006, T1530.", event.SourceIP, user, manyDecrypts, name, event.SourceIP),
				"cloud_keys_unwrapped")
		}
	}
}

// expiredByItself reports a deletion that the backup service made under its own
// retention rule. Both facts are needed, and a very short rule or an address
// from outside speaks against them.
func expiredByItself(event *core.SecurityEvent, user string) bool {
	if !backupService.MatchString(user) && !backupService.MatchString(getStringDetail(event, "user")) || publicAddress(event.SourceIP) {
		return false
	}
	why := truncateText(getStringDetail(event, "operation") + " " + getStringDetail(event, "reason") + " " + getStringDetail(event, "description"))
	return saysExpiry.MatchString(why) && !shortRetention.MatchString(why)
}

// wholeExpiry reads rules that delete stored files after some days. It returns
// the soonest one that covers the whole storage: a rule with an empty filter or
// with no prefix at all does. found is false when no rule could be read. Many
// teams delete replaced versions after a few days, so those count with oldToo.
func wholeExpiry(value any, depth int, oldToo bool) (days int, found bool) {
	if depth > 8 {
		return 0, false
	}
	keep := func(d int, f bool) {
		found = found || f
		if d > 0 && (days == 0 || d < days) {
			days = d
		}
	}
	switch v := value.(type) {
	case string:
		var inner any
		if text := strings.TrimSpace(v); len(text) <= core.LongText && text != "" && (text[0] == '{' || text[0] == '[') && json.Unmarshal([]byte(text), &inner) == nil {
			return wholeExpiry(inner, depth+1, oldToo)
		}
	case []any:
		for _, item := range v[:min(len(v), 1000)] {
			keep(wholeExpiry(item, depth+1, oldToo))
		}
	case map[string]any:
		expiry, _ := field(v, "Expiration").(map[string]any)
		old, _ := field(v, "NoncurrentVersionExpiration").(map[string]any)
		if expiry == nil && old == nil {
			// A rule that only moves files or clears half-sent ones deletes none.
			if field(v, "Transition") != nil || field(v, "Transitions") != nil || field(v, "AbortIncompleteMultipartUpload") != nil {
				return 0, true
			}
			for _, item := range v {
				keep(wholeExpiry(item, depth+1, oldToo))
			}
			return days, found
		}
		if status, _ := field(v, "Status").(string); strings.EqualFold(status, "Disabled") || narrowed(v) {
			return 0, true
		}
		keep(number(field(expiry, "Days")), true)
		if oldToo {
			keep(number(field(old, "NoncurrentDays")), true)
		}
	}
	return days, found
}

// narrowed reports a rule that covers only some of the files.
func narrowed(rule map[string]any) bool {
	filter, _ := field(rule, "Filter").(map[string]any)
	both, _ := field(filter, "And").(map[string]any)
	for _, part := range []map[string]any{rule, filter, both} {
		for _, name := range []string{"Prefix", "Tag", "Tags", "ObjectSizeGreaterThan", "ObjectSizeLessThan"} {
			switch v := field(part, name).(type) {
			case nil:
			case string:
				if v != "" {
					return true
				}
			default:
				return true
			}
		}
	}
	return false
}

func field(fields map[string]any, name string) any {
	for key, value := range fields {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return nil
}

func number(value any) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

// websiteFiles reports a storage named for a web site that only lets strangers
// read files. Both must hold: an attacker cannot rename a storage, and a grant
// that writes or lists is not what a web site needs.
func websiteFiles(event *core.SecurityEvent) bool {
	resource := getStringDetail(event, "resource")
	request, _ := json.Marshal(event.Details["request"])
	grant := unescaped(strings.Join([]string{getStringDetail(event, "new_value"), getStringDetail(event, "policy_document"), getStringDetail(event, "policy"), string(request)}, "\n"))
	if !siteName.MatchString(resource) || heldName.MatchString(resource) || heldName.MatchString(grant) {
		return false
	}
	rights := s3Right.FindAllString(grant, 100)
	for _, right := range rights {
		if !strings.EqualFold(right, "s3:GetObject") {
			return false
		}
	}
	if len(rights) > 0 {
		return true
	}
	// Some logs say it in words instead of a policy document.
	said := getStringDetail(event, "new_value")
	return readsOnly.MatchString(said) && !moreThanRead.MatchString(said+"\n"+grant)
}

var (
	readsOnly    = regexp.MustCompile(`(?i)\bpublic(ly)?[\s-]*read(able|[\s-]*only)?\b|\bread[\s-]*only\b|\bread (access )?(of|to|for) (the )?(objects?|files?|assets?)\b|\b(anyone|everyone) (can|may) (read|view|download)\b`)
	moreThanRead = regexp.MustCompile(`(?i)\b(writ(e|es|able|ing)|put(object)?|upload\w*|delet\w*|list(ing|bucket)?|full[\s_-]*(control|access)|all[\s_-]*(actions|permissions|access|users may)|modif\w*|edit\w*|overwrit\w*|admin\w*|owner)\b|public-read-write|"Action"|\*`)
)
