package cloudposture

import (
	"fmt"
	"testing"
)

func TestKeysBackupsAndSharedCopies(t *testing.T) {
	type d = map[string]any
	const away = "203.0.113.9"
	for _, c := range []struct {
		name  string
		lines []line
		want  map[string]int
	}{
		{"database snapshot shared", []line{{kind: "config_change", details: d{"action": "ModifyDBClusterSnapshotAttribute", "change_type": "add_restore_attribute", "new_value": "998877665544", "user": "u"}}},
			map[string]int{"MEDIUM cloud_disk_shared": 1}},
		{"an address is not an addition", []line{{kind: "config_change", details: d{"action": "ModifyDBSnapshotAttribute", "change_type": "remove", "description": "address list", "user": "u"}}},
			map[string]int{}},
		{"download link for a disk", []line{{kind: "audit_log", details: d{"operation": "Microsoft.Compute/snapshots/beginGetAccess/action", "user": "u"}}},
			map[string]int{"MEDIUM cloud_disk_shared": 1}},
		{"Google snapshot access list", []line{{kind: "audit_log", details: d{"operation": "v1.compute.snapshots.setIamPolicy", "user": "u"}}},
			map[string]int{"MEDIUM cloud_disk_shared": 1}},

		{"vault lock removed", []line{{kind: "config_change", details: d{"action": "DeleteBackupVaultLockConfiguration", "resource": "v", "user": "u"}}},
			map[string]int{"HIGH cloud_backup_weakened": 1}},
		{"versioning suspended", []line{{kind: "config_change", details: d{"action": "PutBucketVersioning", "resource": "b", "user": "u", "request": d{"VersioningConfiguration": d{"Status": "Suspended"}}}}},
			map[string]int{"MEDIUM cloud_backup_weakened": 1}},
		{"versioning switched on", []line{{kind: "config_change", details: d{"action": "PutBucketVersioning", "resource": "b", "user": "u", "old_value": "Suspended", "new_value": "Enabled"}}},
			map[string]int{}},
		{"many recovery points", []line{{kind: "audit_log", details: d{"action": "backup:DeleteRecoveryPoint", "resource": "rp/{i}", "user": "u"}, times: 35}},
			map[string]int{"HIGH cloud_backup_weakened": 1}},
		{"a few old recovery points", []line{{kind: "audit_log", details: d{"action": "DeleteRecoveryPoint", "resource": "rp/{i}", "user": "u"}, times: manyPoints - 1}},
			map[string]int{}},
		{"backup service removes expired copies", []line{{kind: "audit_log", details: d{"action": "backup:DeleteRecoveryPoint", "resource": "rp/{i}", "user": "backup.amazonaws.com", "operation": "lifecycle_expiry (retention 35d)"}, times: 35}},
			map[string]int{"LOW cloud_backup_weakened": 35}},
		{"service name without a reason", []line{{kind: "audit_log", details: d{"action": "DeleteRecoveryPoint", "resource": "rp/{i}", "user": "backup.amazonaws.com"}, times: manyPoints}},
			map[string]int{"HIGH cloud_backup_weakened": 1}},
		{"a person who writes retention", []line{{kind: "audit_log", details: d{"action": "DeleteRecoveryPoint", "resource": "rp/{i}", "user": "arn:aws:iam::1:user/backup.amazonaws.com", "reason": "retention"}, times: manyPoints}},
			map[string]int{"HIGH cloud_backup_weakened": 1}},
		{"expiry after one day", []line{{kind: "audit_log", details: d{"action": "DeleteRecoveryPoint", "resource": "rp/{i}", "user": "backup.amazonaws.com", "operation": "lifecycle_expiry (retention 1d)"}, times: manyPoints}},
			map[string]int{"HIGH cloud_backup_weakened": 1}},
		{"backups set to go within a day", []line{{kind: "config_change", details: d{"action": "UpdateRecoveryPointLifecycle", "resource": "rp/1", "user": "u", "request": d{"lifecycle": d{"deleteAfterDays": 1}}}}},
			map[string]int{"HIGH cloud_backup_weakened": 1}},
		{"backups kept a year", []line{{kind: "config_change", details: d{"action": "UpdateRecoveryPointLifecycle", "resource": "rp/1", "user": "u", "request": d{"lifecycle": d{"deleteAfterDays": 365}}}}},
			map[string]int{}},
		{"old snapshots cleaned up", []line{{kind: "audit_log", details: d{"action": "DeleteSnapshot", "resource": "snap-{i}", "user": "u"}, times: manySnapshots - 1}},
			map[string]int{}},

		{"one key retired", []line{{kind: "crypto_usage", ip: away, details: d{"purpose": "kms:DisableKey", "component": "kms/old"}}},
			map[string]int{"LOW cloud_deletion_planned": 1}},
		{"master keys disabled", []line{{kind: "key_generation", ip: away, details: d{"purpose": "kms:DisableKey", "component": "kms/{i}"}, times: 6}},
			map[string]int{"HIGH cloud_deletion_planned": 1, "LOW cloud_deletion_planned": 5}},
		{"Google key destroyed", []line{{kind: "audit_log", details: d{"operation": "google.cloud.kms.v1.KeyManagementService.DestroyCryptoKeyVersion", "resource": "k", "user": "u"}}},
			map[string]int{"MEDIUM cloud_deletion_planned": 1}},

		{"every customer key unlocked", []line{{kind: "encryption_operation", ip: away, details: d{"purpose": "kms:Decrypt data key for tenant-{i}", "component": "kms/customers"}, times: manyDecrypts + 10}},
			map[string]int{"MEDIUM cloud_keys_unwrapped": 1}},
		{"own servers unlock keys all day", []line{{kind: "encryption_operation", ip: "10.1.2.3", details: d{"purpose": "kms:Decrypt data key for tenant-{i}", "component": "kms/customers"}, times: manyDecrypts + 10}},
			map[string]int{}},
		{"one key used again and again", []line{{kind: "encryption_operation", ip: away, details: d{"purpose": "kms:Decrypt session key", "component": "kms/app"}, times: manyDecrypts + 10}},
			map[string]int{}},
		{"files copied with a key of the caller", []line{
			{kind: "encryption_operation", ip: away, details: d{"purpose": "CopyObject with customer-provided key", "component": "s3://b/{i}"}, times: 60},
			{kind: "crypto_usage", ip: away, details: d{"purpose": "PutBucketLifecycleConfiguration: delete objects after 7 days", "component": "s3://b"}}},
			map[string]int{"CRITICAL cloud_ransom": 1, "CRITICAL cloud_deletion_planned": 1}},
		{"ordinary use of a cipher", []line{{kind: "crypto_usage", ip: away, details: d{"purpose": "encrypt session cookies", "algorithm": "AES-256-GCM"}, times: 40}},
			map[string]int{}},

		{"web site files opened", []line{{kind: "config_change", details: d{"resource": "arn:aws:s3:::shop-www-static", "operation": "PutBucketPolicy", "public_access": true, "new_value": "Allow s3:GetObject on shop-www-static/assets/*"}}},
			map[string]int{"LOW public_bucket": 1}},
		{"web site that strangers may write to", []line{{kind: "config_change", details: d{"resource": "shop-www-static", "operation": "PutBucketPolicy", "public_access": true, "new_value": "Allow s3:GetObject and s3:PutObject"}}},
			map[string]int{"CRITICAL public_bucket": 1}},
		{"backups named like a web site", []line{{kind: "config_change", details: d{"resource": "www-db-backups", "operation": "PutBucketPolicy", "public_access": true, "new_value": "Allow s3:GetObject"}}},
			map[string]int{"CRITICAL public_bucket": 1}},
		{"files moved to cheaper storage", []line{{kind: "config_change", details: d{"action": "PutBucketLifecycle", "resource": "b", "user": "u", "request": d{"LifecycleConfiguration": d{"Rule": d{"Status": "Enabled", "Transition": d{"Days": 1, "StorageClass": "GLACIER"}}}}}}},
			map[string]int{}},
		{"web site policy with every action beside it", []line{{kind: "config_change", details: d{"resource": "shop-www-static", "operation": "PutBucketPolicy", "public_access": true, "policy_document": `{"Statement":[{"Action":"s3:GetObject"},{"Action":["*"]}]}`}}},
			map[string]int{"CRITICAL public_bucket": 1}},
		{"other storage made readable", []line{{kind: "config_change", details: d{"resource": "ledger", "operation": "PutBucketPolicy", "public_access": true, "new_value": "Allow s3:GetObject"}}},
			map[string]int{"CRITICAL public_bucket": 1}},

		{"routine compliance scan", []line{{kind: "compliance_scan", details: d{"framework": "CIS", "pass_count": 371, "fail_count": 41, "total_checks": 412, "critical_count": 0}}},
			map[string]int{"LOW compliance_failure": 1}},
		{"scan with a critical finding", []line{{kind: "compliance_scan", details: d{"framework": "CIS", "pass_count": 371, "fail_count": 41, "total_checks": 412, "critical_count": 2}}},
			map[string]int{"LOW compliance_failure": 1}},
		{"scan that does not say", []line{{kind: "compliance_scan", details: d{"framework": "CIS", "pass_count": 371, "fail_count": 41, "total_checks": 412}}},
			map[string]int{"MEDIUM compliance_failure": 1}},

		{"worm named in an annotation", []line{{kind: "audit_log", details: d{"action": "repo.create", "resource": "a/x1", "annotations": d{"note": "Sha1-Hulud: The Second Coming"}, "user": "dev"}}},
			map[string]int{"CRITICAL package_worm": 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := reports(t, c.lines...); fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
