package secretscan

import (
	"hash/crc32"
	"math"
	"regexp"
	"strings"
)

// A rule names one kind of secret. The forms come from the pages of the
// services that give them out. Where a rule has a group, the group is the
// secret, otherwise the whole match is.
type rule struct {
	id, title string
	severity  string
	// words: one of them must be in the text before the pattern is tried. A
	// rule without words is always tried.
	words   []string
	pattern string
	// also must stand near one of the words.
	also  string
	check func(secret string) string // gives another severity, or "" for no secret
	// weak secrets, such as passwords, can be guessed from a hash. Their
	// fingerprint is made from the place and never from the value.
	weak bool
	// files limits a rule to files with such a name.
	files *regexp.Regexp
	// setting: the pattern starts at one of the words of nextWord, and before
	// must fit the text in front of it.
	setting bool
	before  *regexp.Regexp

	re *regexp.Regexp
}

const keyEnd = `(?:[^A-Za-z0-9_-]|$)`

var rules = []*rule{
	{id: "aws_access_key", title: "AWS access key with its secret", severity: "critical", words: []string{"AKIA", "ASIA"},
		pattern: `(?s)\b(?:AKIA|ASIA)[A-Z2-7]{16}\b.{1,200}?[^A-Za-z0-9/+=]([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`, check: mixed(4)},
	{id: "aws_access_key_id", title: "AWS access key ID", severity: "medium", words: []string{"AKIA"}, pattern: `\b(AKIA[A-Z2-7]{16})\b`, check: mixed(3)},
	{id: "github_token", title: "GitHub token", severity: "critical", words: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, pattern: `\b(gh[pousr]_[A-Za-z0-9]{36,255})\b`, check: checksum(4)},
	{id: "github_fine_grained_token", title: "GitHub token", severity: "critical", words: []string{"github_pat_"}, pattern: `\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`, check: mixed(4)},
	{id: "gitlab_token", title: "GitLab token", severity: "critical", words: []string{"glpat-", "gldt-", "glrt-", "glcbt-", "glptt-"}, pattern: `\b(gl(?:pat|dt|rt|cbt|ptt)-[A-Za-z0-9_.-]{20,300})` + keyEnd, check: mixed(3)},
	{id: "npm_token", title: "npm token", severity: "critical", words: []string{"npm_"}, pattern: `\b(npm_[A-Za-z0-9]{36})\b`, check: checksum(4)},
	{id: "pypi_token", title: "PyPI token", severity: "critical", words: []string{"pypi-AgE"}, pattern: `\b(pypi-AgE[A-Za-z0-9_-]{50,500})`, check: mixed(4)},
	{id: "slack_token", title: "Slack token", severity: "high", words: []string{"xox", "xapp-"}, pattern: `\b(xox[abeoprs]-(?:\d+-)?[A-Za-z0-9-]{20,250}|xapp-\d-[A-Za-z0-9-]{40,250})`, check: mixed(3)},
	{id: "slack_webhook", title: "Slack webhook address", severity: "medium", words: []string{"hooks.slack.com"}, pattern: `hooks\.slack\.com/(services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})`, check: mixed(3.5)},
	{id: "stripe_live_key", title: "Stripe live key", severity: "critical", words: []string{"k_live_"}, pattern: `\b([sr]k_live_[A-Za-z0-9]{16,247})\b`, check: mixed(3)},
	{id: "stripe_test_key", title: "Stripe test key", severity: "low", words: []string{"k_test_"}, pattern: `\b([sr]k_test_[A-Za-z0-9]{16,247})\b`, check: mixed(3)},
	{id: "openai_key", title: "OpenAI key", severity: "critical", words: []string{"T3BlbkFJ"}, pattern: `\b(sk-[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{20,200})`, check: mixed(4)},
	{id: "anthropic_key", title: "Anthropic key", severity: "critical", words: []string{"sk-ant-"}, pattern: `\b(sk-ant-(?:api|admin|oat|ort)\d{2}-[A-Za-z0-9_-]{80,200})`, check: mixed(4)},
	{id: "google_api_key", title: "Google API key", severity: "medium", words: []string{"AIza"}, pattern: `\b(AIza[A-Za-z0-9_-]{35})` + keyEnd, check: mixed(3.5)},
	{id: "google_oauth_secret", title: "Google sign-in client secret", severity: "high", words: []string{"GOCSPX-"}, pattern: `\b(GOCSPX-[A-Za-z0-9_-]{28})` + keyEnd, check: mixed(3.5)},
	{id: "azure_storage_key", title: "Azure storage account key", severity: "critical", words: []string{"AccountKey="}, pattern: `AccountKey=([A-Za-z0-9+/]{86}==)`, check: mixed(4)},
	{id: "sendgrid_key", title: "SendGrid key", severity: "high", words: []string{"SG."}, pattern: `\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})` + keyEnd, check: mixed(4)},
	{id: "digitalocean_token", title: "DigitalOcean token", severity: "critical", words: []string{"_v1_"}, pattern: `\b(do[opr]_v1_[a-f0-9]{64})\b`, check: mixed(3)},
	{id: "huggingface_token", title: "Hugging Face token", severity: "high", words: []string{"hf_"}, pattern: `\b(hf_[A-Za-z0-9]{34})\b`, check: mixed(4)},
	{id: "telegram_bot_token", title: "Telegram bot token", severity: "high", words: []string{":AA"}, pattern: `\b(\d{8,10}:AA[A-Za-z0-9_-]{33})` + keyEnd, check: mixed(4)},
	{id: "shopify_token", title: "Shopify token", severity: "critical", words: []string{"shpat_", "shpca_", "shppa_", "shpss_"}, pattern: `\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b`, check: mixed(3)},
	{id: "databricks_token", title: "Databricks token", severity: "critical", words: []string{"dapi"}, pattern: `\b(dapi[a-f0-9]{32}(?:-\d)?)\b`, check: mixed(3)},
	{id: "vault_token", title: "Vault token", severity: "critical", words: []string{"hvs.", "hvb."}, pattern: `\b(hv[sb]\.[A-Za-z0-9_-]{24,300})`, check: mixed(3.5)},
	{id: "terraform_token", title: "Terraform Cloud token", severity: "critical", words: []string{".atlasv1."}, pattern: `\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70})`, check: mixed(4)},
	{id: "docker_hub_token", title: "Docker Hub token", severity: "critical", words: []string{"dckr_pat_"}, pattern: `\b(dckr_pat_[A-Za-z0-9_-]{27})` + keyEnd, check: mixed(3.5)},
	{id: "atlassian_token", title: "Atlassian token", severity: "critical", words: []string{"ATATT3"}, pattern: `\b(ATATT3[A-Za-z0-9_=-]{100,300})`, check: mixed(4)},
	{id: "age_secret_key", title: "age secret key", severity: "critical", words: []string{"AGE-SECRET-KEY-1"}, pattern: `\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b`, check: mixed(3.5)},
	{id: "private_key", title: "Private key", severity: "critical", words: []string{"PRIVATE KEY"},
		pattern: `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----((?:\\r|\\n|\\?[\s"'+,]|[A-Za-z0-9/+=:. (),-]){0,300})`, check: keyBody},
	{id: "encrypted_private_key", title: "Private key with a password", severity: "medium", words: []string{"ENCRYPTED PRIVATE KEY"},
		pattern: `-----BEGIN ENCRYPTED PRIVATE KEY-----((?:\\r|\\n|[\s"'+,]|[A-Za-z0-9/+=]){0,300})`, check: keyBody},
	{id: "database_password", title: "Database or queue address with a password", severity: "high", weak: true, words: []string{"://"}, also: "@",
		pattern: `(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse)(?:\+\w+)?://[^\s:/@"'<>]*:([^\s/@"'<>]{3,200})@[^\s"'<>]+`, check: password},
	{id: "url_password", title: "Web address with a password", severity: "medium", weak: true, words: []string{"://"}, also: "@",
		pattern: `(?i)\b(?:https?|ftps?|git|ssh|smtps?|ldaps?)://[^\s:/@"'<>]{1,100}:([^\s/@"'<>]{6,200})@[A-Za-z0-9][^\s"'<>]*`, check: password},
	{id: "assigned_secret", title: "Password or key in a setting", severity: "medium", weak: true, setting: true,
		pattern: `(?i)^(?:` + settingWords + `)s?["']?\]?\s{0,3}(?::=|=>|[:=])\s{0,3}["'` + "`" + `]([^"'` + "`" + `\s]{12,200})["'` + "`" + `]`, check: assigned},
	{id: "setting_secret", title: "Password or key in a settings file", severity: "medium", weak: true, setting: true, files: regexp.MustCompile(`(?i)(?:^|[/.])env(?:\.[\w.-]+)?$|\.(?:ya?ml|properties|ini|conf|cfg|toml|tfvars)$`),
		pattern: `(?i)^(?:` + settingWords + `)s?[ \t]{0,8}[:=][ \t]{0,8}([^\s"'#,]{10,200})[ \t]{0,8}(?:\r|\n|$)`, before: regexp.MustCompile(`^(?:.*\n)?[ \t]*(?:export[ \t]+|-[ \t]+)?[\w.-]*$`), check: assigned},
}

const settingWords = `passw(?:or)?d|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|credential`

func init() {
	for _, r := range rules {
		r.re = regexp.MustCompile(r.pattern)
	}
}

var (
	sampleWords = regexp.MustCompile(`(?i)example|sample|dummy|placeholder|change_?-?me|replace|your|insert|redacted|removed|hidden|fake|not_?a?_?real|x{5,}|\*{3,}|\.{3,}|1234567|abcdefg|012345|todo|foobar|lorem|secret_?key_?here|goes_?here`)
	runOfOne    = regexp.MustCompile(`A{8}|B{8}|a{8}|b{8}|0{8}|1{8}|x{6}|X{6}|f{10}|F{10}`)
	// filledLater is a value that another program puts in, such as ${NAME}.
	filledLater = regexp.MustCompile(`\$\{|\$\(|\$[A-Za-z_]|\{\{|^\{|<[a-zA-Z]|%[A-Za-z(]|#\{|^\$|^@|^env[:.(]|process\.env|getenv|os\.environ|secrets\.|vault:|^arn:|^ssm:|^ref\+`)
)

// entropy is in bits for each character.
func entropy(s string) (bits float64) {
	var n [256]int
	for i := range len(s) {
		n[s[i]]++
	}
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			bits -= p * math.Log2(p)
		}
	}
	return bits
}

const sameSeverity = "same"

// mixed leaves out sample keys: a real one is random.
func mixed(least float64) func(string) string {
	return func(s string) string {
		if sampleWords.MatchString(s) || runOfOne.MatchString(s) || entropy(s) < least {
			return ""
		}
		return sameSeverity
	}
}

// checksum uses the six characters at the end of a token of GitHub and npm,
// which fit the rest. A token that does not fit never worked.
func checksum(prefix int) func(string) string {
	return func(s string) string {
		body := s[prefix:]
		if len(body) == 36 && base62(crc32.ChecksumIEEE([]byte(body[:30]))) == body[30:] {
			return sameSeverity
		}
		if mixed(4)(s) == "" {
			return ""
		}
		if len(body) != 36 { // a longer, newer form
			return sameSeverity
		}
		return "low"
	}
}

func base62(n uint32) string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := []byte("000000")
	for i := 5; n > 0; i-- {
		out[i] = digits[n%62]
		n /= 62
	}
	return string(out)
}

// keyBody asks for the key itself, not only for its first line.
func keyBody(s string) string {
	severity := sameSeverity
	if strings.Contains(s, "ENCRYPTED") {
		severity = "medium" // the old form that needs a password as well
	}
	s = strings.NewReplacer(`\n`, "", `\r`, "", " ", "", "\n", "", "\r", "", "\t", "", `"`, "", "'", "", "+", "", ",", "", `\`, "").Replace(s)
	if len(s) < 48 || entropy(s) < 3.5 || sampleWords.MatchString(s) || strings.Contains(s, "...") {
		return ""
	}
	return severity
}

var everyday = map[string]bool{"password": true, "passwd": true, "pass": true, "pwd": true, "secret": true, "root": true, "admin": true, "user": true, "test": true, "testing": true,
	"postgres": true, "mysql": true, "guest": true, "token": true, "changeit": true, "123": true, "1234": true, "12345": true, "123456": true}

func password(s string) string {
	low := strings.ToLower(s)
	if everyday[low] || filledLater.MatchString(s) || sampleWords.MatchString(s) || strings.Trim(low, low[:1]) == "" {
		return ""
	}
	return sameSeverity
}

var (
	dottedWords = regexp.MustCompile(`^[A-Za-z]+\d{0,2}(?:[._/:-][A-Za-z]+\d{0,2})+$`)
	hasDigit    = regexp.MustCompile(`[0-9]`)
	hasLetter   = regexp.MustCompile(`[A-Za-z]`)
)

// assigned is for values without a known form, so it asks for more.
func assigned(s string) string {
	if password(s) == "" || entropy(s) < 3.2 || dottedWords.MatchString(s) || strings.Contains(s, "://") || strings.ContainsAny(s, "()[]{}") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "-----") || strings.HasPrefix(s, "pk_") {
		return ""
	}
	if !hasLetter.MatchString(s) || !hasDigit.MatchString(s) {
		return ""
	}
	return sameSeverity
}
