package filecheck

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// cloudChecks follow the security documentation of AWS, Microsoft and Google.
var cloudChecks = []check{
	{"cloud-network-open-all", High, "", "Every port is open to the internet",
		"Each program on the machine can be attacked from anywhere, also ones that nobody meant to publish.",
		"Open only the ports that are needed, and only to known addresses.", firewalls, openPorts(true)},
	{"cloud-network-open-admin", High, "", "Remote access or a database is open to the internet",
		"These ports are tried day and night with guessed passwords and known holes.",
		"Allow only known addresses, or use a VPN or the session service of the cloud.", firewalls, openPorts(false)},
	{"cloud-database-public", High, "", "Database has a public address",
		"One weak password or one hole in the database is enough to lose all data.",
		"Turn public access off and connect from inside the network.",
		[]string{"AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::Redshift::Cluster", "AWS::DMS::ReplicationInstance", "AWS::AmazonMQ::Broker",
			"aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster", "aws_dms_replication_instance", "aws_mq_broker"}, publicDatabase},

	{"aws-s3-public-block", Medium, "", "Protection against public buckets is turned off",
		"Without it, one wrong policy or access list makes the files public.",
		"Set all four settings of the public access block to true.", []string{"AWS::S3::Bucket", "aws_s3_bucket_public_access_block"}, publicBlock},
	{"aws-s3-public-acl", High, "", "Bucket is public through its access list",
		"Everybody on the internet can read the files, and with read-write also change them.",
		"Use the access list private. For a website put CloudFront in front.", []string{"AWS::S3::Bucket", "aws_s3_bucket_acl", "aws_s3_bucket"}, publicACL},
	{"aws-policy-public", High, "", "Policy lets everybody in",
		"With the principal * and no limiting condition, every AWS account and often everybody on the internet has the rights.",
		"Name the accounts or roles in Principal, or limit it with a condition such as aws:PrincipalOrgID or aws:SourceArn.",
		policyTypes, publicPolicy},
	{"aws-database-encryption", Medium, "", "Database is stored without encryption",
		"Copies, backups and snapshots can be read by whoever gets them.",
		"Set storage encryption to true. An existing database must be copied for this.",
		[]string{"AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "aws_db_instance", "aws_rds_cluster"}, databaseEncryption},
	{"aws-volume-encryption", Medium, "", "Disk is stored without encryption",
		"Snapshots and copies can be read by whoever gets them.",
		"Set Encrypted to true, or turn on encryption by default for the account.", []string{"AWS::EC2::Volume", "aws_ebs_volume"}, volumeEncryption},
	{"aws-efs-encryption", Medium, "", "Shared file system is stored without encryption",
		"It can only be turned on when the file system is made.",
		"Set Encrypted to true.", []string{"AWS::EFS::FileSystem", "aws_efs_file_system"}, mustBe("Encrypted", "encrypted")},
	{"aws-instance-metadata", Medium, "", "Old way to read the keys of a machine is open",
		"A web program that can be made to load an address gives out the keys of the machine. Version 2 of the metadata service stops most of these attacks.",
		"Set HttpTokens to required in the metadata options.", []string{"AWS::EC2::Instance", "AWS::EC2::LaunchTemplate", "aws_instance", "aws_launch_template"}, instanceMetadata},
	{"aws-iam-admin", High, "", "All rights in the account",
		"If a key or program with this policy is taken over, the whole account is lost.",
		"List the actions and resources that are really used.", rightsTypes, adminRights},
	{"aws-iam-escalation", High, "", "Rights that lead to all rights",
		"Who can change users, roles or policies, or hand any role to a service, can give itself everything.",
		"Limit the resource to named roles, and leave the changes to an administrator.", rightsTypes, escalationRights},
	{"aws-role-trust", High, "", "Role can be used by everybody",
		"Every AWS account can take this role and its rights.",
		"Name the accounts or services in Principal, or add a condition.", []string{"AWS::IAM::Role", "aws_iam_role"}, roleTrust},
	{"aws-role-oidc", High, "", "Role accepts every user of an outside sign-in service",
		"The services of GitHub, GitLab and others sign in all of their users. Without a condition on sub, each of them can take the role.",
		"Add a condition on the sub claim with your own repository or project.", []string{"AWS::IAM::Role", "aws_iam_role"}, roleSubject},
	{"aws-trail-off", High, "", "Audit log of the account is stopped",
		"Nobody can later find out who did what.",
		"Turn logging on.", []string{"AWS::CloudTrail::Trail", "aws_cloudtrail"}, trailLogging},
	{"aws-trail-regions", Medium, "", "Audit log covers one region only",
		"An attacker can work in another region without a trace.",
		"Set the trail to all regions.", []string{"AWS::CloudTrail::Trail", "aws_cloudtrail"}, mustBe("IsMultiRegionTrail", "is_multi_region_trail")},
	{"aws-trail-validation", Low, "", "Changes to the audit log cannot be noticed",
		"An attacker can change or remove parts of the log files.",
		"Turn log file validation on.", []string{"AWS::CloudTrail::Trail", "aws_cloudtrail"}, mustBe("EnableLogFileValidation", "enable_log_file_validation")},
	{"aws-balancer-no-tls", Medium, "", "Load balancer takes unencrypted connections",
		"Passwords and data cross the network in readable form.",
		"Redirect HTTP to HTTPS, and use HTTPS or TLS for the real listener.", listeners, listenerPlain},
	{"aws-balancer-old-tls", Medium, "", "Load balancer accepts old versions of TLS",
		"TLS 1.0 and 1.1 have known weaknesses and are no longer allowed by common standards.",
		"Use a security policy for TLS 1.2 and 1.3, such as ELBSecurityPolicy-TLS13-1-2-2021-06.", listeners, listenerOld},
	{"aws-cdn-no-tls", Medium, "", "CloudFront serves pages without TLS",
		"Passwords and data cross the network in readable form.",
		"Set the viewer protocol policy to redirect-to-https or https-only.", []string{"AWS::CloudFront::Distribution", "aws_cloudfront_distribution"}, cdnPlain},
	{"aws-eks-public", Medium, "", "Kubernetes API is open to the internet",
		"Everybody can try stolen keys and new holes against the cluster.",
		"Turn on private access and limit the public addresses, or turn public access off.", []string{"AWS::EKS::Cluster", "aws_eks_cluster"}, eksPublic},
	{"aws-function-url-public", Medium, "", "Function can be called by everybody",
		"The address needs no sign-in. Everybody can run the function and make costs.",
		"Use the type AWS_IAM, or check the caller in the function and skip this check.", []string{"AWS::Lambda::Url", "aws_lambda_function_url"}, functionURL},
	{"aws-search-no-tls", Medium, "", "Search cluster takes unencrypted connections",
		"Data and passwords cross the network in readable form.",
		"Set EnforceHTTPS to true.", []string{"AWS::OpenSearchService::Domain", "AWS::Elasticsearch::Domain", "aws_opensearch_domain", "aws_elasticsearch_domain"},
		mustBe("DomainEndpointOptions.EnforceHTTPS", "domain_endpoint_options.enforce_https")},
	{"aws-cache-encryption", Medium, "", "Cache works without encryption",
		"Session keys and other data in the cache can be read in the network.",
		"Turn on transit encryption.", []string{"AWS::ElastiCache::ReplicationGroup", "aws_elasticache_replication_group"}, cacheEncryption},
	{"aws-key-rotation", Low, "", "Encryption key is never changed",
		"The longer one key is used, the more is lost when it leaks.",
		"Turn key rotation on.", []string{"AWS::KMS::Key", "aws_kms_key"}, keyRotation},
	{"aws-ecs-privileged", High, "", "Container runs privileged",
		"A privileged container has almost the same rights as root on the machine.",
		"Remove Privileged: true.", []string{"AWS::ECS::TaskDefinition", "aws_ecs_task_definition"}, ecsPrivileged},
	{"aws-secret-in-template", High, "", "Password or key written in the template",
		"Everybody who can read the file, its history or the stack can read the value.",
		"Use a dynamic reference to Secrets Manager: {{resolve:secretsmanager:...}}. Replace the value, because it is known now.", []string{"AWS::*"}, templateSecret},
	{"aws-secret-parameter", Medium, "", "Secret parameter is shown in readable form",
		"The console and the API show the value to everybody who may look at the stack.",
		"Set NoEcho to true and remove the default value.", []string{"parameter"}, secretParameter},

	{"azure-storage-public", High, "", "Storage account allows public files",
		"A container in it can be made readable for everybody with one setting.",
		"Set allow_nested_items_to_be_public to false.", []string{"azurerm_storage_account"}, mustNotBe("allow_nested_items_to_be_public", "allow_blob_public_access")},
	{"azure-storage-no-tls", Medium, "", "Storage account takes unencrypted connections",
		"Data and keys cross the network in readable form.",
		"Set https_traffic_only_enabled to true.", []string{"azurerm_storage_account"}, azureHTTPS},
	{"azure-storage-old-tls", Medium, "", "Storage account accepts old versions of TLS",
		"TLS 1.0 and 1.1 have known weaknesses.",
		"Set min_tls_version to TLS1_2.", []string{"azurerm_storage_account"}, azureTLS},
	{"azure-database-firewall", High, "", "Database firewall is open",
		"The range lets in everybody, or every customer of Azure when start and end are 0.0.0.0.",
		"Allow only known addresses, or use a private endpoint.", []string{"azurerm_*_firewall_rule"}, azureFirewall},
	{"gcp-public-member", High, "", "Rights for everybody on the internet",
		"allUsers needs no sign-in, and allAuthenticatedUsers is anybody with a Google account.",
		"Name the accounts or groups.", []string{"google_*_iam_member", "google_*_iam_binding", "google_storage_*access_control", "google_storage_default_object_acl"}, googlePublic(false)},
	{"gcp-public-service", Medium, "", "Service can be called by everybody",
		"The address needs no sign-in. Everybody can run the service and make costs.",
		"Remove allUsers, or check the caller in the service and skip this check.", []string{"google_*_iam_member", "google_*_iam_binding"}, googlePublic(true)},
	{"gcp-basic-role", Medium, "", "Owner or editor rights on a whole project",
		"These roles allow almost everything in the project. A stolen key means the project is lost.",
		"Use roles for the services that are really used.", []string{"google_project_iam_member", "google_project_iam_binding", "google_folder_iam_*", "google_organization_iam_*"}, basicRole},
	{"gcp-database-open", High, "", "Database accepts every address",
		"One weak password or one hole in the database is enough to lose all data.",
		"Remove 0.0.0.0/0 from the authorized networks and use a private address.", []string{"google_sql_database_instance"}, googleDatabase},
}

// mustBe fails when a switch is off or missing.
func mustBe(cloudFormation, terraform string) func(*target) outcome {
	return func(t *target) outcome {
		v, name := t.prop(cloudFormation, terraform), t.label(cloudFormation, terraform)
		switch v.truth() {
		case yes:
			return pass()
		case unclear:
			return unknown(v, "%s is filled in later", name)
		case absent:
			return fail(v, "%s is not set, which means off", name)
		}
		return fail(v, "%s is false", name)
	}
}

// mustNotBe fails when one of these Terraform switches is on. The plan shows the
// default of the provider, so a missing one is not certain.
func mustNotBe(names ...string) func(*target) outcome {
	return func(t *target) outcome {
		for _, name := range names {
			switch v := t.v.at(name); v.truth() {
			case yes:
				return fail(v, "%s is true", name)
			case no:
				return pass()
			case unclear:
				return unknown(v, "%s is filled in later", name)
			}
		}
		return unknown(t.v, "%s is not in the plan", names[0])
	}
}

var (
	firewalls = []string{"AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress", "aws_security_group", "aws_default_security_group",
		"aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "azurerm_network_security_group", "azurerm_network_security_rule", "google_compute_firewall"}
	// Remote access, management and databases.
	adminPorts = []int{21, 22, 23, 135, 139, 445, 873, 1433, 1521, 2049, 2375, 2376, 2379, 3306, 3389, 5432, 5601, 5900, 5984, 5985, 5986, 6379,
		6443, 7001, 8086, 9042, 9092, 9200, 9300, 10250, 11211, 27017}
)

// opening is one allowed way in.
type opening struct {
	from      answer // yes: from everywhere
	low, high int
	ports     answer // unclear when they are filled in later
	line      int
}

func portNumber(v *value, fallback int) (int, answer) {
	n, a := v.number()
	if a == absent {
		return fallback, yes
	}
	return int(max(-1, min(n, 65535))), a
}

// anywhere joins several address lists.
func anywhere(lists ...*value) answer {
	out := no
	for _, l := range lists {
		items, known := l.each()
		if !known {
			out = unclear
		}
		for _, item := range items {
			a := openRange(item)
			if item.is("*", "Internet", "Any", "0.0.0.0", "::") == yes {
				a = yes
			}
			switch {
			case a == yes:
				return yes
			case a == unclear:
				out = unclear
			}
		}
	}
	return out
}

// span reads "22", "3000-4000" and "*".
func span(v *value) (low, high int, known answer) {
	if v.is("*", "Any") == yes {
		return 0, 65535, yes
	}
	if v == nil || v.kind != scalar {
		return 0, 0, unclear
	}
	a, b, two := strings.Cut(v.text, "-")
	if !two {
		b = a
	}
	low, err1 := strconv.Atoi(strings.TrimSpace(a))
	high, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil {
		return 0, 0, unclear
	}
	return low, high, yes
}

// openings reads the incoming rules of one firewall resource of any cloud.
func openings(t *target) (out []opening, known bool) {
	known = true
	numbered := func(r, protocol, from, to *value, sources ...*value) {
		o := opening{from: anywhere(sources...), ports: yes, line: r.line}
		switch protocol.is("-1", "all") {
		case yes:
			o.high = 65535
		case unclear:
			o.ports = unclear
		case absent:
			o.ports = unclear
		default:
			if protocol.is("tcp", "udp", "6", "17") != yes {
				return // ping and the like have no ports
			}
			var a, b answer
			o.low, a = portNumber(from, 0)
			o.high, b = portNumber(to, 65535)
			if o.low < 0 || o.high < 0 {
				o.low, o.high = 0, 65535
			}
			if a == unclear || b == unclear {
				o.ports = unclear
			}
		}
		out = append(out, o)
	}
	listed := func(r *value, from answer, lists ...*value) {
		any := false
		for _, l := range lists {
			items, all := l.each()
			if !all {
				out = append(out, opening{from: from, ports: unclear, line: r.line})
			}
			for _, p := range items {
				low, high, ok := span(p)
				out = append(out, opening{from, low, high, ok, r.line})
			}
			any = any || len(items) > 0 || !all
		}
		if !any {
			out = append(out, opening{from, 0, 65535, yes, r.line})
		}
	}
	each := func(v *value, f func(*value)) {
		items, all := v.each()
		known = known && all
		for _, item := range items {
			if item.kind == later {
				known = false
				continue
			}
			f(item)
		}
	}
	switch t.kind {
	case "AWS::EC2::SecurityGroup":
		each(t.v.get("SecurityGroupIngress"), func(r *value) {
			numbered(r, r.get("IpProtocol"), r.get("FromPort"), r.get("ToPort"), r.get("CidrIp"), r.get("CidrIpv6"))
		})
	case "AWS::EC2::SecurityGroupIngress":
		numbered(t.v, t.v.get("IpProtocol"), t.v.get("FromPort"), t.v.get("ToPort"), t.v.get("CidrIp"), t.v.get("CidrIpv6"))
	case "aws_security_group", "aws_default_security_group":
		each(t.v.get("ingress"), func(r *value) {
			numbered(r, r.get("protocol"), r.get("from_port"), r.get("to_port"), r.get("cidr_blocks"), r.get("ipv6_cidr_blocks"))
		})
	case "aws_security_group_rule":
		if t.v.get("type").is("egress") != yes {
			numbered(t.v, t.v.get("protocol"), t.v.get("from_port"), t.v.get("to_port"), t.v.get("cidr_blocks"), t.v.get("ipv6_cidr_blocks"))
		}
	case "aws_vpc_security_group_ingress_rule":
		numbered(t.v, t.v.get("ip_protocol"), t.v.get("from_port"), t.v.get("to_port"), t.v.get("cidr_ipv4"), t.v.get("cidr_ipv6"))
	case "azurerm_network_security_group", "azurerm_network_security_rule":
		rules := t.v
		if t.kind == "azurerm_network_security_group" {
			rules = t.v.get("security_rule")
		}
		each(rules, func(r *value) {
			if r.get("direction").is("Outbound") == yes || r.get("access").is("Deny") == yes || r.get("protocol").is("Icmp", "Esp", "Ah") == yes {
				return
			}
			listed(r, anywhere(r.get("source_address_prefix"), r.get("source_address_prefixes")), r.get("destination_port_range"), r.get("destination_port_ranges"))
		})
	case "google_compute_firewall":
		if t.v.get("direction").is("EGRESS") == yes || t.v.get("disabled").truth() == yes {
			return nil, true
		}
		from := anywhere(t.v.get("source_ranges"))
		narrowed := false // by a label of the sender
		for _, key := range []string{"source_tags", "source_service_accounts"} {
			items, _ := t.v.get(key).each()
			narrowed = narrowed || len(items) > 0
		}
		if ranges, all := t.v.get("source_ranges").each(); all && len(ranges) == 0 && !narrowed {
			from = yes
		}
		each(t.v.get("allow"), func(r *value) {
			if r.get("protocol").is("tcp", "udp", "6", "17", "all") != no {
				listed(r, from, r.get("ports"))
			}
		})
	}
	return out, known
}

func openPorts(all bool) func(*target) outcome {
	return func(t *target) outcome {
		var r tally
		rules, known := openings(t)
		for _, o := range rules {
			at := &value{line: o.line}
			wide := o.ports == yes && o.high-o.low >= 60000
			switch {
			case o.from == no:
			case all && wide && o.from == yes:
				r.fail(at, "ports %d to %d are open to every address", o.low, o.high)
			case all && (wide || o.ports == unclear) || !all && o.ports == unclear:
				r.unknown(at, "the addresses or ports of an incoming rule are filled in later")
			case !all && !wide:
				var hit []string
				for _, p := range adminPorts {
					if p >= o.low && p <= o.high {
						hit = append(hit, strconv.Itoa(p))
					}
				}
				switch {
				case len(hit) > 0 && o.from == yes:
					r.fail(at, "open to every address: port %s", strings.Join(hit, ", "))
				case len(hit) > 0:
					r.unknown(at, "who can reach port %s is filled in later", strings.Join(hit, ", "))
				}
			}
		}
		if !known {
			r.unknown(t.v, "an incoming rule is filled in later")
		}
		return r.result()
	}
}

func publicDatabase(t *target) outcome {
	v, name := t.prop("PubliclyAccessible", "publicly_accessible"), t.label("PubliclyAccessible", "publicly_accessible")
	switch v.truth() {
	case yes:
		return fail(v, "%s is true", name)
	case no:
		return pass()
	case unclear:
		return unknown(v, "%s is filled in later", name)
	}
	switch t.kind {
	case "AWS::RDS::DBInstance":
		if t.v.get("DBClusterIdentifier") == nil && t.v.get("DBSubnetGroupName") != nil {
			return unknown(t.v, "PubliclyAccessible is not set, so the network decides")
		}
		return unknown(t.v, "PubliclyAccessible is not set. In the default network the database can then be public")
	case "AWS::DMS::ReplicationInstance":
		return fail(t.v, "PubliclyAccessible is not set, which means true")
	case "AWS::RDS::DBCluster":
		return outcome{} // its instances decide
	}
	return pass()
}

func publicBlock(t *target) outcome {
	block := t.v
	if !t.terraform {
		if block = t.v.get("PublicAccessBlockConfiguration"); block == nil {
			return pass() // AWS turns it on for every new bucket
		}
	}
	var r tally
	for _, name := range [][2]string{{"BlockPublicAcls", "block_public_acls"}, {"BlockPublicPolicy", "block_public_policy"},
		{"IgnorePublicAcls", "ignore_public_acls"}, {"RestrictPublicBuckets", "restrict_public_buckets"}} {
		key := name[0]
		if t.terraform {
			key = name[1]
		}
		switch v := block.get(key); v.truth() {
		case no, absent:
			if v == nil {
				v = block
			}
			r.fail(v, "%s is not true", key)
		case unclear:
			r.unknown(v, "%s is filled in later", key)
		}
	}
	return r.result()
}

func publicACL(t *target) outcome {
	v := t.prop("AccessControl", "acl")
	switch v.is("private", "log-delivery-write", "aws-exec-read", "bucket-owner-read", "bucket-owner-full-control",
		"LogDeliveryWrite", "AwsExecRead", "BucketOwnerRead", "BucketOwnerFullControl") {
	case no:
		return fail(v, "the access list is %s", shown(v))
	case unclear:
		return unknown(v, "the access list is filled in later")
	}
	var r tally
	grants, _ := t.v.at("access_control_policy.grant").each()
	for _, g := range grants {
		uri := g.at("grantee.uri")
		if uri.endsWith("/global/AllUsers") == yes || uri.endsWith("/global/AuthenticatedUsers") == yes {
			r.fail(g, "a grant is for everybody")
		}
	}
	return r.result()
}

// Where each kind of resource keeps its policy.
var policyPlaces = map[string]string{
	"AWS::S3::BucketPolicy": "PolicyDocument", "AWS::SQS::QueuePolicy": "PolicyDocument", "AWS::SNS::TopicPolicy": "PolicyDocument",
	"AWS::KMS::Key": "KeyPolicy", "AWS::SecretsManager::ResourcePolicy": "ResourcePolicy", "AWS::ECR::Repository": "RepositoryPolicyText",
	"AWS::OpenSearchService::Domain": "AccessPolicies", "AWS::Elasticsearch::Domain": "AccessPolicies", "AWS::Lambda::Permission": "",
	"aws_s3_bucket_policy": "policy", "aws_sqs_queue_policy": "policy", "aws_sqs_queue": "policy", "aws_sns_topic_policy": "policy", "aws_sns_topic": "policy",
	"aws_kms_key": "policy", "aws_kms_key_policy": "policy", "aws_secretsmanager_secret_policy": "policy", "aws_ecr_repository_policy": "policy",
	"aws_opensearch_domain": "access_policies", "aws_opensearch_domain_policy": "access_policies", "aws_elasticsearch_domain": "access_policies",
	"aws_lambda_permission": "",
}

var policyTypes = func() (out []string) {
	for kind := range policyPlaces {
		out = append(out, kind)
	}
	slices.Sort(out)
	return out
}()

// policy reads an IAM policy, which Terraform keeps as a JSON text.
func policy(v *value) *value {
	if v == nil || v.kind != scalar {
		return v
	}
	docs, err := (&reader{}).readJSON([]byte(v.text))
	if err != nil || len(docs) != 1 {
		return unsure(v.line)
	}
	return docs[0].change(func(d *value) *value { d.line = v.line; return d })
}

// statements calls f for each part that allows something.
func statements(p *value, r *tally, f func(*value)) {
	if p == nil {
		return
	}
	list := p.get("Statement")
	items, known := list.each()
	for _, s := range items {
		switch a := s.get("Effect").is("Allow"); {
		case s.kind == later || a == unclear:
			known = false
		case a == yes:
			f(s)
		}
	}
	if !known {
		r.unknown(p, "a part of the policy is filled in later")
	}
}

// contains says if one of the entries is this text.
func contains(v *value, texts ...string) answer {
	items, known := v.each()
	out := no
	if !known {
		out = v.is(texts...)
		if out == absent {
			out = unclear
		}
	}
	for _, item := range items {
		switch item.is(texts...) {
		case yes:
			return yes
		case unclear:
			out = unclear
		}
	}
	return out
}

func everybody(s *value) answer {
	p := s.get("Principal")
	switch {
	case s.get("NotPrincipal") != nil:
		return yes
	case p == nil:
		return no
	case p.kind == dict:
		return contains(p.get("AWS"), "*")
	}
	return contains(p, "*")
}

// Conditions that let in only a known account, network or service.
var limits = []string{"aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:sourceorgid", "aws:sourceorgpaths", "aws:principalarn", "aws:principalaccount",
	"aws:principalorgid", "aws:principalorgpaths", "aws:userid", "aws:sourcevpc", "aws:sourcevpce", "aws:vpcsourceip", "aws:sourceip", "aws:ec2instancesourcevpc",
	"kms:calleraccount", "kms:viaservice", "sns:endpoint", "s3:dataaccesspointaccount", "s3:dataaccesspointarn", "ec2:sourceinstancearn"}

// limited says if the conditions of a statement keep strangers out.
func limited(s *value) answer {
	c := s.get("Condition")
	if c == nil {
		return no
	}
	if c.kind != dict {
		return unclear
	}
	out := no
	for _, operator := range c.keys {
		test := c.fields[operator]
		if test.kind != dict {
			out = unclear
			continue
		}
		op := strings.ToLower(operator)
		for _, key := range test.keys {
			name, _, _ := strings.Cut(strings.ToLower(key), "/")
			v := test.fields[key]
			switch {
			case slices.Contains([]string{"aws:securetransport", "s3:tlsversion", "s3:x-amz-acl", "s3:x-amz-server-side-encryption"}, name):
			case strings.Contains(op, "not") || strings.HasSuffix(op, "ifexists") || op == "null":
				out = unclear
			case !slices.Contains(limits, name) && !strings.HasPrefix(name, "aws:principaltag"):
				out = unclear
			case contains(v, "*") == yes || name == "aws:sourceip" && anywhere(v) == yes:
			default:
				return yes
			}
		}
	}
	return out
}

func publicPolicy(t *target) outcome {
	place := policyPlaces[t.kind]
	if place == "" {
		return lambdaPermission(t)
	}
	var r tally
	statements(policy(t.v.get(place)), &r, func(s *value) {
		who, limit := everybody(s), limited(s)
		switch {
		case who == no || limit == yes:
		case who == yes && limit == no:
			r.fail(s, "a statement allows everybody, without a condition that limits it")
		default:
			r.unknown(s, "who a statement allows depends on a later value or on a condition that is not judged here")
		}
	})
	return r.result()
}

func lambdaPermission(t *target) outcome {
	v := t.prop("Principal", "principal")
	for _, limit := range [][2]string{{"SourceArn", "source_arn"}, {"SourceAccount", "source_account"}, {"PrincipalOrgID", "principal_org_id"}, {"FunctionUrlAuthType", "function_url_auth_type"}} {
		if t.prop(limit[0], limit[1]) != nil {
			return pass() // a public function address has its own check
		}
	}
	switch v.is("*") {
	case yes:
		return fail(v, "everybody may call the function")
	case unclear:
		return unknown(v, "the principal is filled in later")
	}
	return pass()
}

func databaseEncryption(t *target) outcome {
	if t.prop("DBClusterIdentifier", "") != nil || t.prop("SourceDBInstanceIdentifier", "replicate_source_db") != nil {
		return outcome{} // the cluster or the first database decides
	}
	engine := t.prop("Engine", "engine")
	if strings.HasPrefix(engine.str(), "aurora") || t.prop("SnapshotIdentifier", "snapshot_identifier") != nil && t.prop("StorageEncrypted", "storage_encrypted") == nil {
		return outcome{} // AWS encrypts new Aurora clusters by itself; a copy is as its snapshot
	}
	return mustBe("StorageEncrypted", "storage_encrypted")(t)
}

func volumeEncryption(t *target) outcome {
	if t.prop("Encrypted", "encrypted") == nil {
		return unknown(t.v, "encryption is not set, so the setting of the account decides")
	}
	return mustBe("Encrypted", "encrypted")(t)
}

func instanceMetadata(t *target) outcome {
	where := "MetadataOptions."
	if t.kind == "AWS::EC2::LaunchTemplate" {
		where = "LaunchTemplateData.MetadataOptions."
	}
	if t.prop(where+"HttpEndpoint", "metadata_options.http_endpoint").is("disabled") == yes {
		return pass()
	}
	v := t.prop(where+"HttpTokens", "metadata_options.http_tokens")
	switch v.is("required") {
	case yes:
		return pass()
	case no:
		return fail(v, "version 1 is allowed, because the tokens are %s", shown(v))
	case absent:
		return unknown(t.v, "not set, so the image and the account decide")
	}
	return unknown(v, "the metadata options are filled in later")
}

var rightsTypes = []string{"AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::RolePolicy", "AWS::IAM::UserPolicy", "AWS::IAM::GroupPolicy",
	"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy", "aws_iam_role", "aws_iam_*_policy_attachment", "aws_iam_policy_attachment"}

// rights calls f for each statement of each policy in the resource.
func rights(t *target, r *tally, f func(*value)) {
	statements(policy(t.prop("PolicyDocument", "policy")), r, f)
	list := t.prop("Policies", "inline_policy")
	items, known := list.each()
	for _, p := range items {
		if t.terraform {
			statements(policy(p.get("policy")), r, f)
		} else {
			statements(policy(p.get("PolicyDocument")), r, f)
		}
	}
	if !known {
		r.unknown(list, "a policy is filled in later")
	}
}

func adminRights(t *target) outcome {
	var r tally
	rights(t, &r, func(s *value) {
		action, resource := contains(s.get("Action"), "*", "*:*"), contains(s.get("Resource"), "*")
		if s.get("Action") == nil && s.get("NotAction") != nil && resource == yes && s.get("Condition") == nil {
			r.unknown(s, "a statement allows everything except some actions")
			return
		}
		switch {
		case action == no || resource == no:
		case action == yes && resource == yes && s.get("Condition") == nil:
			r.fail(s, "a statement allows every action on every resource")
		default:
			r.unknown(s, "a statement can allow every action; a later value or a condition decides")
		}
	})
	attached := t.prop("ManagedPolicyArns", "managed_policy_arns")
	if t.terraform && attached == nil {
		attached = t.v.get("policy_arn")
	}
	items, known := attached.each()
	for _, a := range items {
		switch a.endsWith(":policy/AdministratorAccess") {
		case yes:
			r.fail(a, "the policy AdministratorAccess is attached")
		case unclear:
			if !a.ref {
				known = false
			}
		}
	}
	if !known {
		r.unknown(attached, "an attached policy is filled in later")
	}
	return r.result()
}

// Each of these leads to all rights when it is allowed on every resource.
var strongActions = []string{"iam:*", "iam:PassRole", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
	"iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:UpdateAssumeRolePolicy", "iam:AddUserToGroup"}

func escalationRights(t *target) outcome {
	var r tally
	rights(t, &r, func(s *value) {
		if contains(s.get("Resource"), "*") != yes || s.get("Condition") != nil {
			return
		}
		actions, known := s.get("Action").each()
		for _, a := range actions {
			switch {
			case a.is(strongActions...) == yes, a.is("iam:Put*", "iam:Attach*", "iam:Create*", "iam:Update*", "iam:Pass*") == yes:
				r.fail(a, "%s is allowed on every resource", a.str())
			case a.kind != scalar:
				known = false
			}
		}
		if !known {
			r.unknown(s, "an action is filled in later")
		}
	})
	return r.result()
}

func roleTrust(t *target) outcome {
	var r tally
	statements(policy(t.prop("AssumeRolePolicyDocument", "assume_role_policy")), &r, func(s *value) {
		who, limit := everybody(s), limited(s)
		if s.at("Condition.StringEquals.sts:ExternalId") != nil && who == yes {
			r.fail(s, "every account that knows the external ID can use the role")
			return
		}
		switch {
		case who == no || limit == yes:
		case who == yes && limit == no:
			r.fail(s, "every AWS account can use the role")
		default:
			r.unknown(s, "who can use the role depends on a later value or on a condition that is not judged here")
		}
	})
	return r.result()
}

// Sign-in services that are open to the public.
var publicSignIn = []string{"token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io", "oidc.circleci.com", "accounts.google.com", "cognito-identity.amazonaws.com", "agent.buildkite.com"}

func roleSubject(t *target) outcome {
	var r tally
	found := false
	statements(policy(t.prop("AssumeRolePolicyDocument", "assume_role_policy")), &r, func(s *value) {
		federated := s.at("Principal.Federated")
		names, known := federated.each()
		if !known {
			names = []*value{federated}
		}
		for _, n := range names {
			text := n.text + n.suffix
			i := slices.IndexFunc(publicSignIn, func(host string) bool { return strings.HasSuffix(text, host) || strings.Contains(text, host+"/") })
			if i < 0 {
				if n.kind != scalar && !n.ref {
					r.unknown(s, "the sign-in service is filled in later")
				}
				continue
			}
			found = true
			switch c := s.get("Condition"); {
			case c == nil:
				r.fail(s, "no condition limits who of %s can use the role", publicSignIn[i])
			case c.kind != dict:
				r.unknown(s, "the condition is filled in later")
			default:
				r.add(subject(c, publicSignIn[i]), s, publicSignIn[i])
			}
		}
	})
	if !found && len(r.open) == 0 {
		return outcome{}
	}
	return r.result()
}

func (t *tally) add(a answer, s *value, host string) {
	switch a {
	case no:
		t.fail(s, "no condition on sub limits who of %s can use the role", host)
	case unclear:
		t.unknown(s, "a part of the condition is filled in later")
	}
}

// subject says if a condition names the allowed callers of the sign-in service.
func subject(c *value, host string) answer {
	// Some services name the caller in another claim.
	claims := []string{":sub", ":repository", ":repository_owner", ":repository_id", ":repository_owner_id", ":job_workflow_ref", ":aud", ":amr", ":namespace_path", ":project_path"}
	if host != "accounts.google.com" && host != "cognito-identity.amazonaws.com" {
		claims = slices.DeleteFunc(claims, func(s string) bool { return s == ":aud" || s == ":amr" })
	}
	out := no
	for _, operator := range c.keys {
		test := c.fields[operator]
		if test.kind != dict || test.open {
			out = unclear
			continue
		}
		for _, key := range test.keys {
			if !slices.ContainsFunc(claims, func(claim string) bool { return strings.HasSuffix(strings.ToLower(key), claim) }) {
				continue
			}
			switch contains(test.fields[key], "*", "repo:*", "repo:*/*", "repo:*:*", "repo:*/*:*", "project_path:*") {
			case no:
				return yes
			case unclear:
				out = unclear
			}
		}
	}
	return out
}

func trailLogging(t *target) outcome {
	v := t.prop("IsLogging", "enable_logging")
	switch v.truth() {
	case no:
		return fail(v, "%s is false", t.label("IsLogging", "enable_logging"))
	case unclear:
		return unknown(v, "%s is filled in later", t.label("IsLogging", "enable_logging"))
	}
	return pass()
}

var listeners = []string{"AWS::ElasticLoadBalancingV2::Listener", "aws_lb_listener", "aws_alb_listener"}

func listenerPlain(t *target) outcome {
	v := t.prop("Protocol", "protocol")
	switch v.is("HTTP") {
	case no, absent:
		return pass()
	case unclear:
		return unknown(v, "the protocol is filled in later")
	}
	actions, known := t.prop("DefaultActions", "default_action").each()
	for _, a := range actions {
		kind, to := a.get("Type"), a.at("RedirectConfig.Protocol")
		if t.terraform {
			kind, to = a.get("type"), a.at("redirect.protocol")
		}
		switch {
		case kind.is("redirect") == yes && to.is("HTTPS") == yes, kind.is("fixed-response") == yes:
			return pass()
		case kind.is("redirect") == unclear, kind.is("redirect") == yes && to.is("HTTPS") == unclear:
			known = false
		}
	}
	if !known {
		return unknown(v, "what happens with HTTP requests is filled in later")
	}
	return fail(v, "HTTP requests are answered, not sent to HTTPS")
}

var oldPolicies = []string{"ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-2015-05", "ELBSecurityPolicy-TLS-1-0-2015-04", "ELBSecurityPolicy-TLS-1-1-2017-01",
	"ELBSecurityPolicy-FS-2018-06", "ELBSecurityPolicy-FS-1-1-2019-08", "ELBSecurityPolicy-TLS13-1-0-2021-06", "ELBSecurityPolicy-TLS13-1-1-2021-06",
	"ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09"}

func listenerOld(t *target) outcome {
	switch p := t.prop("Protocol", "protocol"); p.is("HTTPS", "TLS") {
	case no, absent:
		return outcome{}
	case unclear:
		return unknown(p, "the protocol is filled in later")
	}
	v := t.prop("SslPolicy", "ssl_policy")
	switch v.is(oldPolicies...) {
	case yes:
		return fail(v, "%s allows TLS 1.0 or 1.1", shown(v))
	case absent:
		return unknown(t.v, "no security policy is named, so the default of AWS decides")
	case unclear:
		return unknown(v, "the security policy is filled in later")
	}
	return pass()
}

func cdnPlain(t *target) outcome {
	var r tally
	top := t.v
	names := []string{"DefaultCacheBehavior", "CacheBehaviors", "ViewerProtocolPolicy"}
	if t.terraform {
		names = []string{"default_cache_behavior", "ordered_cache_behavior", "viewer_protocol_policy"}
	} else {
		top = t.v.get("DistributionConfig")
	}
	first, _ := top.get(names[0]).each()
	more, known := top.get(names[1]).each()
	for _, b := range append(slices.Clone(first), more...) {
		switch v := b.get(names[2]); v.is("allow-all") {
		case yes:
			r.fail(v, "%s is allow-all", names[2])
		case unclear:
			r.unknown(v, "%s is filled in later", names[2])
		}
	}
	if !known || top != nil && top.kind != dict {
		r.unknown(top, "a part is filled in later")
	}
	return r.result()
}

func eksPublic(t *target) outcome {
	public := t.prop("ResourcesVpcConfig.EndpointPublicAccess", "vpc_config.endpoint_public_access")
	cidrs := t.prop("ResourcesVpcConfig.PublicAccessCidrs", "vpc_config.public_access_cidrs")
	switch public.truth() {
	case no:
		return pass()
	case unclear:
		return unknown(public, "the public access is filled in later")
	}
	items, known := cidrs.each()
	a := anywhere(cidrs)
	switch {
	case a == yes, known && len(items) == 0:
		return fail(public, "public access is on for every address")
	case a == unclear:
		return unknown(cidrs, "the allowed addresses are filled in later")
	}
	return pass()
}

func functionURL(t *target) outcome {
	v := t.prop("AuthType", "authorization_type")
	switch v.is("NONE") {
	case yes:
		return fail(v, "the address of the function needs no sign-in")
	case unclear:
		return unknown(v, "the sign-in type is filled in later")
	}
	return pass()
}

func cacheEncryption(t *target) outcome {
	if t.prop("TransitEncryptionEnabled", "transit_encryption_enabled") == nil && t.prop("Engine", "engine").is("redis") != yes {
		return unknown(t.v, "transit encryption is not set, so the engine and its version decide")
	}
	return mustBe("TransitEncryptionEnabled", "transit_encryption_enabled")(t)
}

func keyRotation(t *target) outcome {
	// Only symmetric keys made by AWS can rotate.
	if t.prop("KeySpec", "customer_master_key_spec").is("SYMMETRIC_DEFAULT") == no || t.prop("Origin", "origin").is("AWS_KMS") == no {
		return outcome{}
	}
	return mustBe("EnableKeyRotation", "enable_key_rotation")(t)
}

func ecsPrivileged(t *target) outcome {
	var r tally
	list, key := t.v.get("ContainerDefinitions"), "Privileged"
	if t.terraform {
		list, key = policy(t.v.get("container_definitions")), "privileged"
	}
	items, known := list.each()
	for _, c := range items {
		switch v := c.get(key); v.truth() {
		case yes:
			r.fail(v, "a container has %s: true", key)
		case unclear:
			r.unknown(v, "%s is filled in later", key)
		}
	}
	if !known {
		r.unknown(list, "the containers are filled in later")
	}
	return r.result()
}

// templateSecret looks at every setting with the name of a secret, and at the
// environment of functions and containers.
func templateSecret(t *target) outcome {
	if t.terraform {
		return outcome{} // a plan also shows values that came from outside
	}
	var r tally
	var look func(v *value)
	look = func(v *value) {
		if v == nil {
			return
		}
		for _, item := range v.items {
			look(item)
		}
		for i, key := range v.keys {
			item := v.fields[key]
			if item.kind == scalar && (writtenSecret(key, item.text) || key == "SecretString" && strings.TrimSpace(item.text) != "") {
				r.fail(&value{line: v.lines[i]}, "the value of %s is written here", key)
			}
			look(item)
		}
		if name := v.get("Name"); v.kind == dict && name.str() != "" {
			if item := v.get("Value"); item.str() != "" && writtenSecret(name.text, item.text) {
				r.fail(item, "the value of %s is written here", name.text)
			}
		}
	}
	look(t.v)
	return r.result()
}

func secretParameter(t *target) outcome {
	if kind := t.v.get("Type").str(); !secretNameRX.MatchString(t.namespace) || kind != "String" {
		return outcome{}
	}
	if d := t.v.get("Default"); writtenSecret(t.namespace, d.str()) {
		return fail(d, "the default value is written here")
	}
	switch v := t.v.get("NoEcho"); v.truth() {
	case yes:
		return pass()
	case unclear:
		return unknown(v, "NoEcho could not be read")
	}
	return fail(t.v, "NoEcho is not true")
}

func azureHTTPS(t *target) outcome {
	for _, name := range []string{"https_traffic_only_enabled", "enable_https_traffic_only"} {
		if v := t.v.at(name); v != nil {
			return mustBe("", name)(t)
		}
	}
	return unknown(t.v, "https_traffic_only_enabled is not in the plan")
}

func azureTLS(t *target) outcome {
	v := t.v.get("min_tls_version")
	switch v.is("TLS1_0", "TLS1_1") {
	case yes:
		return fail(v, "min_tls_version is %s", shown(v))
	case no:
		return pass()
	}
	return unknown(v, "min_tls_version is not known")
}

func azureFirewall(t *target) outcome {
	start, end := t.v.get("start_ip_address"), t.v.get("end_ip_address")
	if start == nil {
		return outcome{} // another kind of firewall rule
	}
	a, err1 := netip.ParseAddr(start.str())
	b, err2 := netip.ParseAddr(end.str())
	switch {
	case err1 != nil || err2 != nil:
		return unknown(start, "the addresses are filled in later")
	case a == b && a.IsUnspecified():
		return fail(start, "0.0.0.0 to 0.0.0.0 lets in every customer of Azure")
	case a.Is4() && b.Is4() && int(b.As4()[0])-int(a.As4()[0]) >= 64:
		return fail(start, "%s", fmt.Sprintf("%s to %s is open", a, b))
	}
	return pass()
}

func googlePublic(service bool) func(*target) outcome {
	return func(t *target) outcome {
		role := t.v.get("role")
		if strings.HasSuffix(strings.ToLower(role.str()), "invoker") != service {
			return outcome{}
		}
		var r tally
		for _, where := range []string{"member", "members", "entity", "role_entity"} {
			items, known := t.v.get(where).each()
			for _, m := range items {
				who := m.text[strings.LastIndex(m.text, ":")+1:]
				switch {
				case m.kind != scalar:
					known = false
				case who == "allUsers" || who == "allAuthenticatedUsers":
					r.fail(m, "%s has the role %s", who, shown(role))
				}
			}
			if !known {
				r.unknown(t.v.get(where), "who gets the role is filled in later")
			}
		}
		return r.result()
	}
}

func basicRole(t *target) outcome {
	v := t.v.get("role")
	switch v.is("roles/owner", "roles/editor") {
	case yes:
		return fail(v, "gives %s", shown(v))
	case unclear:
		return unknown(v, "the role is filled in later")
	}
	return pass()
}

func googleDatabase(t *target) outcome {
	var r tally
	list := t.v.at("settings.ip_configuration.authorized_networks")
	items, known := list.each()
	for _, n := range items {
		switch anywhere(n.get("value")) {
		case yes:
			r.fail(n, "the authorized networks have every address")
		case unclear:
			known = false
		}
	}
	if !known {
		r.unknown(list, "an authorized network is filled in later")
	}
	return r.result()
}
