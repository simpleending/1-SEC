// Package awsfindings describes what the read-only AWS account check can
// report: why it matters and which AWS CLI command changes it. The collector,
// the cloud posture module and the settings check share this one list, so an
// event can never bring its own command into an alert.
package awsfindings

import (
	"regexp"
	"slices"
	"strings"
)

// Finding is one kind of fault. 1-SEC prints the commands and never runs them.
type Finding struct {
	ID        string
	AlertType string
	Title     string
	Why       string
	Highest   string // no alert of this kind is more serious than this
	Warning   string // what the commands can break
	commands  func(Place) []string
}

// Place names the one thing that a finding is about. An empty or unusual value
// becomes a placeholder that the reader has to fill in.
type Place struct {
	Account, Region string
	Name            string // bucket, user, group, ARN and so on
	Part            string // a statement, an inline policy, an alias or a detector
}

// The values come from the cloud account, and a person pastes the command into
// a shell, so only plain characters are written out.
var plain = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+=@-]{0,255}$`)

func orFill(value, fill string) string {
	if plain.MatchString(value) {
		return value
	}
	return fill
}

func (p Place) name(fill string) string { return orFill(p.Name, fill) }
func (p Place) part(fill string) string { return orFill(p.Part, fill) }
func (p Place) account() string         { return orFill(p.Account, "YOUR_ACCOUNT_ID") }
func (p Place) region() string          { return " --region " + orFill(p.Region, "YOUR_REGION") }

// Commands gives the AWS CLI commands for this finding in the order to run them.
func (f Finding) Commands(p Place) []string { return f.commands(p) }

func Lookup(id string) (Finding, bool) {
	i := slices.IndexFunc(list, func(f Finding) bool { return f.ID == id })
	if i < 0 {
		return Finding{}, false
	}
	return list[i], true
}

// IDs lists every finding in the order of the documentation.
func IDs() []string {
	ids := make([]string, len(list))
	for i, f := range list {
		ids[i] = f.ID
	}
	return ids
}

const blockAll = " --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

func blockBucket(p Place) []string {
	return []string{"aws s3api put-public-access-block --bucket " + p.name("YOUR_BUCKET") + blockAll}
}

func closeGroup(p Place) []string {
	group := p.name("YOUR_GROUP_ID")
	return []string{
		"aws ec2 describe-security-group-rules" + p.region() + " --filters Name=group-id,Values=" + group,
		"aws ec2 revoke-security-group-ingress" + p.region() + " --group-id " + group + " --security-group-rule-ids YOUR_RULE_ID",
	}
}

func switchKeyOff(p Place) []string {
	user := p.name("YOUR_USER")
	return []string{
		"aws iam list-access-keys --user-name " + user,
		"aws iam update-access-key --user-name " + user + " --access-key-id YOUR_KEY_ID --status Inactive",
	}
}

func narrowTrust(p Place) []string {
	role := p.name("YOUR_ROLE")
	return []string{
		"aws iam get-role --role-name " + role + " --query Role.AssumeRolePolicyDocument",
		"aws iam update-assume-role-policy --role-name " + role + " --policy-document file://YOUR_TRUST_POLICY.json",
	}
}

func narrowPolicy(p Place) []string {
	kind, name, _ := strings.Cut(p.Name, "/")
	switch kind {
	case "user", "group", "role":
		return []string{"aws iam put-" + kind + "-policy --" + kind + "-name " + orFill(name, "YOUR_"+strings.ToUpper(kind)) +
			" --policy-name " + p.part("YOUR_POLICY") + " --policy-document file://YOUR_NARROW_POLICY.json"}
	}
	return []string{"aws iam create-policy-version --policy-arn arn:aws:iam::" + p.account() + ":" + p.name("policy/YOUR_POLICY") +
		" --policy-document file://YOUR_NARROW_POLICY.json --set-as-default"}
}

func sharedSnapshot(kind string) func(Place) []string {
	return func(p Place) []string {
		return []string{"aws rds modify-" + kind + "-attribute" + p.region() + " --" + kind + "-identifier " + p.name("YOUR_SNAPSHOT") +
			" --attribute-name restore --values-to-remove all"}
	}
}

func narrowUnused(p Place) []string {
	kind, name, _ := strings.Cut(p.Name, "/")
	if kind != "user" {
		kind = "role"
	}
	who := " --" + kind + "-name " + orFill(name, "YOUR_"+strings.ToUpper(kind))
	return []string{
		"aws iam put-" + kind + "-policy" + who + " --policy-name YOUR_POLICY --policy-document file://YOUR_NARROW_POLICY.json",
		"aws iam detach-" + kind + "-policy" + who + " --policy-arn YOUR_BROAD_POLICY_ARN",
	}
}

const trustWarning = "Everybody outside the new trust policy loses the role at once. Keep a copy of the old policy."

var list = []Finding{
	{
		ID: "root_without_mfa", AlertType: "aws_root_without_mfa", Title: "AWS Root User Without MFA", Highest: "CRITICAL",
		Why:     "The root user can do everything in the account, and nobody can limit it. Without a second factor one stolen password is enough.",
		Warning: "AWS CLI cannot add a root device for you. Sign in to the console as the root user, open Security credentials and assign an MFA device. Then check the result with this command; 1 means on.",
		commands: func(Place) []string {
			return []string{"aws iam get-account-summary --query SummaryMap.AccountMFAEnabled"}
		},
	},
	{
		ID: "root_access_key", AlertType: "aws_root_access_key", Title: "AWS Root User Has an Access Key", Highest: "HIGH",
		Why:     "This key never expires and opens the whole account without a second factor.",
		Warning: "Run this as the root user. Programs that still use the key stop working, so switch it off first and delete it some days later.",
		commands: func(Place) []string {
			return []string{
				"aws iam list-access-keys",
				"aws iam update-access-key --access-key-id YOUR_ROOT_KEY_ID --status Inactive",
				"aws iam delete-access-key --access-key-id YOUR_ROOT_KEY_ID",
			}
		},
	},
	{
		ID: "account_public_access_block_incomplete", AlertType: "aws_account_public_access_block", Title: "Account-Wide Public Access Block Not Fully On", Highest: "LOW",
		Why:     "The account-wide block protects every bucket, also one that somebody makes public by mistake tomorrow.",
		Warning: "Websites and files that are public on purpose stop working in all buckets of the account.",
		commands: func(p Place) []string {
			return []string{"aws s3control put-public-access-block --account-id " + p.account() + blockAll}
		},
	},
	{
		ID: "public_access_block_incomplete", AlertType: "bucket_public_access_block", Title: "Bucket Public Access Block Not Fully On", Highest: "MEDIUM",
		Why:      "One wrong policy or file permission could make this bucket public. This finding alone does not show that it is public now.",
		Warning:  "If this bucket is public on purpose, such as a website, visitors lose access.",
		commands: blockBucket,
	},
	{
		ID: "bucket_policy_public", AlertType: "aws_bucket_policy_public", Title: "Bucket Policy Lets Everybody In", Highest: "MEDIUM",
		Why:      "AWS itself rates the policy of this bucket as public, and no public access block holds it back.",
		Warning:  "Visitors and other accounts that use the bucket through this policy lose access. Keep it only if everything in the bucket may be public.",
		commands: blockBucket,
	},
	{
		ID: "bucket_acl_public", AlertType: "aws_bucket_acl_public", Title: "Bucket Permission List Lets Everybody In", Highest: "HIGH",
		Why:     "The access control list (ACL) of this bucket gives rights to everybody, or to anybody with an AWS account.",
		Warning: "This removes every other permission in the ACL too. Look at it first with aws s3api get-bucket-acl.",
		commands: func(p Place) []string {
			return []string{"aws s3api put-bucket-acl --bucket " + p.name("YOUR_BUCKET") + " --acl private"}
		},
	},
	{
		ID: "public_database", AlertType: "aws_public_database", Title: "Database Has a Public Address", Highest: "MEDIUM",
		Why:     "A database with a public address can be attacked from the internet as soon as its firewall lets one address too many in.",
		Warning: "Programs and people outside the private network lose the connection.",
		commands: func(p Place) []string {
			return []string{"aws rds modify-db-instance" + p.region() + " --db-instance-identifier " + p.name("YOUR_DATABASE") + " --no-publicly-accessible --apply-immediately"}
		},
	},
	{
		ID: "database_unencrypted", AlertType: "aws_database_unencrypted", Title: "Database Storage Is Not Encrypted", Highest: "MEDIUM",
		Why:     "Copies and backups of this database can be read by anybody who gets them. Encryption cannot be switched on later, only through an encrypted copy.",
		Warning: "The last command makes a new database beside the old one. Move the programs over, then delete the old one yourself. A new Aurora cluster also needs its first instance.",
		commands: func(p Place) []string {
			db := p.name("YOUR_DATABASE")
			if p.Part == "cluster" {
				return []string{
					"aws rds create-db-cluster-snapshot" + p.region() + " --db-cluster-identifier " + db + " --db-cluster-snapshot-identifier YOUR_PLAIN_SNAPSHOT",
					"aws rds restore-db-cluster-from-snapshot" + p.region() + " --snapshot-identifier YOUR_PLAIN_SNAPSHOT --db-cluster-identifier YOUR_NEW_CLUSTER --engine YOUR_ENGINE --kms-key-id alias/aws/rds",
				}
			}
			return []string{
				"aws rds create-db-snapshot" + p.region() + " --db-instance-identifier " + db + " --db-snapshot-identifier YOUR_PLAIN_SNAPSHOT",
				"aws rds copy-db-snapshot" + p.region() + " --source-db-snapshot-identifier YOUR_PLAIN_SNAPSHOT --target-db-snapshot-identifier YOUR_ENCRYPTED_SNAPSHOT --kms-key-id alias/aws/rds",
				"aws rds restore-db-instance-from-db-snapshot" + p.region() + " --db-snapshot-identifier YOUR_ENCRYPTED_SNAPSHOT --db-instance-identifier YOUR_NEW_DATABASE --no-publicly-accessible",
			}
		},
	},
	{
		ID: "public_db_snapshot", AlertType: "aws_public_db_snapshot", Title: "Database Snapshot Shared With Everybody", Highest: "HIGH",
		Why:      "Anybody with an AWS account can restore this snapshot and read the whole database.",
		Warning:  "Other accounts can no longer copy it. Copies that they already made stay with them, so treat the data as read.",
		commands: sharedSnapshot("db-snapshot"),
	},
	{
		ID: "public_db_cluster_snapshot", AlertType: "aws_public_db_cluster_snapshot", Title: "Database Cluster Snapshot Shared With Everybody", Highest: "HIGH",
		Why:      "Anybody with an AWS account can restore this snapshot and read the whole database cluster.",
		Warning:  "Other accounts can no longer copy it. Copies that they already made stay with them, so treat the data as read.",
		commands: sharedSnapshot("db-cluster-snapshot"),
	},
	{
		ID: "public_disk_snapshot", AlertType: "aws_public_disk_snapshot", Title: "Disk Snapshot Shared With Everybody", Highest: "HIGH",
		Why:     "Anybody with an AWS account can make a disk from this snapshot and read its files, also deleted ones.",
		Warning: "Other accounts can no longer copy it. Copies that they already made stay with them, so replace passwords and keys that were on the disk.",
		commands: func(p Place) []string {
			return []string{"aws ec2 modify-snapshot-attribute" + p.region() + " --snapshot-id " + p.name("YOUR_SNAPSHOT_ID") +
				" --attribute createVolumePermission --operation-type remove --group-names all"}
		},
	},
	{
		ID: "public_image", AlertType: "aws_public_image", Title: "Machine Image Shared With Everybody", Highest: "MEDIUM",
		Why:     "Anybody with an AWS account can start this image and look for passwords, keys and code in it.",
		Warning: "Other accounts can no longer start it. Keep it only if you publish this image on purpose.",
		commands: func(p Place) []string {
			return []string{"aws ec2 modify-image-attribute" + p.region() + " --image-id " + p.name("YOUR_IMAGE_ID") + ` --launch-permission "Remove=[{Group=all}]"`}
		},
	},
	{
		ID: "user_without_mfa", AlertType: "aws_user_without_mfa", Title: "Console User Without MFA", Highest: "HIGH",
		Why:     "A stolen or guessed password is enough to sign in as this user.",
		Warning: "Do this together with the person, who reads the two codes from the device. Delete the picture file afterwards. If nobody needs this sign-in, aws iam delete-login-profile removes it.",
		commands: func(p Place) []string {
			user := p.name("YOUR_USER")
			return []string{
				"aws iam create-virtual-mfa-device --virtual-mfa-device-name " + user + " --outfile YOUR_QR_CODE.png --bootstrap-method QRCodePNG",
				"aws iam enable-mfa-device --user-name " + user + " --serial-number arn:aws:iam::" + p.account() + ":mfa/" + user + " --authentication-code1 FIRST_CODE --authentication-code2 NEXT_CODE",
			}
		},
	},
	{
		ID: "unused_access_key", AlertType: "aws_unused_access_key", Title: "Access Key That Nobody Uses", Highest: "MEDIUM",
		Why:      "Nobody would notice if this forgotten key were stolen, and it never expires.",
		Warning:  "A program that runs rarely, such as a yearly report, stops working. A key that is switched off can be switched on again.",
		commands: switchKeyOff,
	},
	{
		ID: "old_access_key", AlertType: "aws_old_access_key", Title: "Old Access Key", Highest: "LOW",
		Why:     "The longer a key exists, the more places hold a copy of it.",
		Warning: "Give the new key to every program before you switch the old one off. The first command prints a secret, so do not run it where output is recorded.",
		commands: func(p Place) []string {
			return append([]string{"aws iam create-access-key --user-name " + p.name("YOUR_USER")}, switchKeyOff(p)...)
		},
	},
	{
		ID: "unused_console_password", AlertType: "aws_unused_console_password", Title: "Console Sign-In That Nobody Uses", Highest: "LOW",
		Why:     "Nobody would notice if somebody else signed in with this forgotten password.",
		Warning: "This person can no longer sign in to the console with a password. Ask first if it is an emergency user.",
		commands: func(p Place) []string {
			return []string{"aws iam delete-login-profile --user-name " + p.name("YOUR_USER")}
		},
	},
	{
		ID: "admin_access_key", AlertType: "aws_admin_access_key", Title: "Long-Lived Key With Full Rights", Highest: "MEDIUM",
		Why:      "This user may do everything in the account, and its access key never expires. Keys in files and code are often stolen.",
		Warning:  "Programs that use the key stop working. Give them a role or a user with few rights first.",
		commands: switchKeyOff,
	},
	{
		ID: "admin_policy_custom", AlertType: "aws_admin_policy_custom", Title: "Own Policy That Allows Everything", Highest: "MEDIUM",
		Why:      "Everybody with this policy can do everything in the account, or can give themselves that right.",
		Warning:  "Programs and people lose every right that the new policy leaves out. Keep a copy of the old one.",
		commands: narrowPolicy,
	},
	{
		ID: "admin_compute_role", AlertType: "aws_admin_compute_role", Title: "Servers or Functions With Full Rights", Highest: "MEDIUM",
		Why:     "Whoever breaks into one machine, container or function with this role owns the whole account.",
		Warning: "Programs with this role lose every right that the narrow policy leaves out.",
		commands: func(p Place) []string {
			role := p.name("YOUR_ROLE")
			return []string{
				"aws iam attach-role-policy --role-name " + role + " --policy-arn YOUR_NARROW_POLICY_ARN",
				"aws iam detach-role-policy --role-name " + role + " --policy-arn arn:aws:iam::aws:policy/" + p.part("YOUR_POLICY"),
			}
		},
	},
	{
		ID: "rights_lead_to_admin", AlertType: "aws_rights_lead_to_admin", Title: "Rights That Lead to Full Rights", Highest: "MEDIUM",
		Why:      "Whoever steals this user or role can take over the whole account in a few steps, although its rights look small.",
		Warning:  "Programs and people lose every right that the narrow policy leaves out. Rights that come from a group are removed from the group.",
		commands: narrowUnused,
	},
	{
		ID: "open_ingress", AlertType: "open_security_group", Title: "Security Group Open to Internet", Highest: "CRITICAL",
		Why:      "Everybody on the internet can try passwords and known faults on this service.",
		Warning:  "Connections through this rule stop, also yours. Add a rule for your own address first.",
		commands: closeGroup,
	},
	{
		ID: "all_ports_open", AlertType: "aws_all_ports_open", Title: "Security Group Opens All Ports to Internet", Highest: "CRITICAL",
		Why:      "Every service on the machines behind this group can be reached from the internet, also one that is installed later.",
		Warning:  "Connections through this rule stop, also yours. Add rules for the ports and addresses that you need first.",
		commands: closeGroup,
	},
	{
		ID: "no_trail", AlertType: "aws_no_trail", Title: "No CloudTrail Trail Covers a Region", Highest: "HIGH",
		Why:     "Actions there may leave no lasting record, so an attack could not be traced later.",
		Warning: "The bucket needs a policy that lets CloudTrail write. AWS bills the storage, and a second trail for the same events.",
		commands: func(p Place) []string {
			return []string{
				"aws cloudtrail create-trail" + p.region() + " --name YOUR_TRAIL --s3-bucket-name YOUR_LOG_BUCKET --is-multi-region-trail --enable-log-file-validation",
				"aws cloudtrail start-logging" + p.region() + " --name YOUR_TRAIL",
			}
		},
	},
	{
		ID: "trail_not_logging", AlertType: "aws_trail_not_logging", Title: "CloudTrail Trail Is Switched Off", Highest: "HIGH",
		Why:     "The trail exists but records nothing, and no other trail covers the same region. Attackers switch recording off to hide.",
		Warning: "First find out who stopped it and when: the trail status shows the time.",
		commands: func(p Place) []string {
			return []string{"aws cloudtrail start-logging" + p.region() + " --name " + p.name("YOUR_TRAIL_ARN")}
		},
	},
	{
		ID: "trail_delivery_failing", AlertType: "aws_trail_delivery_failing", Title: "CloudTrail Cannot Write Its Records", Highest: "MEDIUM",
		Why:     "The trail is on, but its last delivery to the bucket failed, so records may be missing.",
		Warning: "The second command replaces the whole policy of the bucket. Start from the present one.",
		commands: func(p Place) []string {
			return []string{
				"aws cloudtrail get-trail-status" + p.region() + " --name " + p.name("YOUR_TRAIL_ARN") + " --query LatestDeliveryError",
				"aws s3api put-bucket-policy --bucket " + p.part("YOUR_LOG_BUCKET") + " --policy file://YOUR_CLOUDTRAIL_BUCKET_POLICY.json",
			}
		},
	},
	{
		ID: "trail_misses_management_events", AlertType: "aws_trail_misses_management_events", Title: "CloudTrail Leaves Out Account Changes", Highest: "MEDIUM",
		Why:     "Management events show who changed users, rights and machines. No running trail for this region records these changes.",
		Warning: "This replaces all event selectors of the trail, also those for data events. Look at them first with aws cloudtrail get-event-selectors.",
		commands: func(p Place) []string {
			return []string{"aws cloudtrail put-event-selectors" + p.region() + " --trail-name " + p.name("YOUR_TRAIL_ARN") + " --event-selectors ReadWriteType=All,IncludeManagementEvents=true"}
		},
	},
	{
		ID: "trail_without_validation", AlertType: "aws_trail_without_validation", Title: "CloudTrail Records Without a Tamper Check", Highest: "LOW",
		Why:     "Without digest files nobody can show that a record file was not changed or deleted later.",
		Warning: "Nothing stops working. Only records from now on are covered.",
		commands: func(p Place) []string {
			return []string{"aws cloudtrail update-trail" + p.region() + " --name " + p.name("YOUR_TRAIL_ARN") + " --enable-log-file-validation"}
		},
	},
	{
		ID: "guardduty_off", AlertType: "aws_guardduty_off", Title: "GuardDuty Is Off", Highest: "MEDIUM",
		Why:     "GuardDuty is the AWS service that looks for stolen keys and attacked machines in this region. Nothing else in AWS does that by default.",
		Warning: "GuardDuty costs money after the free trial. Look at the price before you switch it on.",
		commands: func(p Place) []string {
			if p.Part != "" {
				return []string{"aws guardduty update-detector" + p.region() + " --detector-id " + p.part("YOUR_DETECTOR_ID") + " --enable"}
			}
			return []string{"aws guardduty create-detector" + p.region() + " --enable"}
		},
	},
	{
		ID: "imdsv1_allowed", AlertType: "aws_imdsv1_allowed", Title: "Machine Answers Old Metadata Requests", Highest: "MEDIUM",
		Why:     "A fault in a web program on this machine can be enough to read the keys of its role, because the old metadata service (IMDSv1) asks for no token.",
		Warning: "Old programs that do not know IMDSv2 lose their keys. The CloudWatch metric MetadataNoToken shows whether any still ask the old way.",
		commands: func(p Place) []string {
			return []string{"aws ec2 modify-instance-metadata-options" + p.region() + " --instance-id " + p.name("YOUR_INSTANCE_ID") + " --http-tokens required --http-endpoint enabled"}
		},
	},
	{
		ID: "disk_encryption_default_off", AlertType: "aws_disk_encryption_default_off", Title: "New Disks Are Not Encrypted by Default", Highest: "LOW",
		Why:     "Every new disk and snapshot in this region is readable for whoever gets a copy, unless somebody remembers to encrypt it.",
		Warning: "Only new disks change. Sharing snapshots with other accounts then needs a key of your own.",
		commands: func(p Place) []string {
			return []string{"aws ec2 enable-ebs-encryption-by-default" + p.region()}
		},
	},
	{
		ID: "role_trusts_anyone", AlertType: "aws_role_trusts_anyone", Title: "Anybody May Take Over a Role", Highest: "CRITICAL",
		Why:      "The trust policy of this role names everybody, so a stranger with any AWS account can use its rights. An external ID alone is not a secret.",
		Warning:  trustWarning,
		commands: narrowTrust,
	},
	{
		ID: "role_trusts_outside_account", AlertType: "aws_role_trusts_outside_account", Title: "Another Account May Use a Role", Highest: "MEDIUM",
		Why:      "Whoever controls that account can use every right of this role. Check that you know the account. In a member account of an organization, AWS itself sets this up for the management account.",
		Warning:  trustWarning,
		commands: narrowTrust,
	},
	{
		ID: "role_trusts_any_github_repo", AlertType: "aws_role_trusts_any_github_repo", Title: "Any GitHub Repository May Use a Role", Highest: "HIGH",
		Why:      "The trust policy accepts GitHub Actions but does not say which repository, so a stranger's workflow can use this role. Add a condition on token.actions.githubusercontent.com:sub.",
		Warning:  trustWarning,
		commands: narrowTrust,
	},
	{
		ID: "public_function_url", AlertType: "aws_public_function_url", Title: "Function Address Without Sign-In", Highest: "MEDIUM",
		Why:     "Everybody who knows or guesses this address can run the function. That is right for a public web page or webhook only.",
		Warning: "Callers that do not sign their requests, such as browsers and webhooks, are refused.",
		commands: func(p Place) []string {
			command := "aws lambda update-function-url-config" + p.region() + " --function-name " + p.name("YOUR_FUNCTION") + " --auth-type AWS_IAM"
			if p.Part != "" {
				command += " --qualifier " + p.part("YOUR_ALIAS")
			}
			return []string{command}
		},
	},
	{
		ID: "public_function_policy", AlertType: "aws_public_function_policy", Title: "Any Account May Run a Function", Highest: "HIGH",
		Why:     "The policy of this function allows everybody to run it, and no condition limits that.",
		Warning: "Every caller that depends on this statement is refused. Add a statement for the callers that you know first.",
		commands: func(p Place) []string {
			name, qualifier, qualified := strings.Cut(p.Name, ":") // an alias or version has a policy of its own
			command := "aws lambda remove-permission" + p.region() + " --function-name " + orFill(name, "YOUR_FUNCTION") + " --statement-id " + p.part("YOUR_STATEMENT_ID")
			if qualified {
				command += " --qualifier " + orFill(qualifier, "YOUR_ALIAS_OR_VERSION")
			}
			return []string{command}
		},
	},
	{
		ID: "eks_public_endpoint", AlertType: "aws_eks_public_endpoint", Title: "Kubernetes Control Address Open to Internet", Highest: "MEDIUM",
		Why:     "Everybody can reach the sign-in of this cluster, so a stolen token or a new fault in Kubernetes can be used from anywhere. This is the AWS default.",
		Warning: "kubectl and build systems outside the addresses that you list lose the cluster. Put your own public address in place of the example.",
		commands: func(p Place) []string {
			return []string{"aws eks update-cluster-config" + p.region() + " --name " + p.name("YOUR_CLUSTER") + " --resources-vpc-config endpointPublicAccess=true,publicAccessCidrs=YOUR_ADDRESS/32,endpointPrivateAccess=true"}
		},
	},
	{
		ID: "weak_password_policy", AlertType: "aws_weak_password_policy", Title: "Short Passwords Are Allowed", Highest: "LOW",
		Why:     "People can choose passwords for the console that are quick to guess.",
		Warning: "A setting that you leave out goes back to its default. Look at the present policy first with aws iam get-account-password-policy. Old passwords stay valid until they are changed.",
		commands: func(Place) []string {
			return []string{"aws iam update-account-password-policy --minimum-password-length 14 --require-uppercase-characters --require-lowercase-characters --require-numbers --require-symbols --allow-users-to-change-password"}
		},
	},
	{
		ID: "unused_rights", AlertType: "aws_unused_rights", Title: "Broad Rights That Nobody Uses", Highest: "MEDIUM",
		Why:      "Whoever steals this user or role gets all its rights, also those that it never needs.",
		Warning:  "Jobs that run less often than every 90 days and emergency accounts look unused. Give the narrow policy first. Rights that come from a group are removed from the group.",
		commands: narrowUnused,
	},
}
