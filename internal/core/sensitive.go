package core

import (
	"encoding/base64"
	"math/big"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A SensitiveKind is one form of key or personal number that a text can hold.
// The chat checks and the check of API answers share this list. The forms come
// from the documentation of the providers and from the published rules for
// check digits.
type SensitiveKind struct {
	Name     string
	Secret   bool     // opens something; otherwise it is about a person
	Mask     string   // what stands in its place, with a number
	Severity Severity // in the answer of an API
	Says     string   // for the alert about an API answer; empty means that such an answer is ordinary

	found  *regexp.Regexp
	part   int      // the group that holds the value
	hints  []string // one of them is in every match, so that most texts cost little
	digits int      // the fewest a number has
	words  *regexp.Regexp
	// real judges a value and the text around it. Without it every match is sure.
	real func(value, around string) sureness
}

type sureness int

const (
	no sureness = iota
	maybe
	sure
)

// SensitiveMatch is a value in a text.
type SensitiveMatch struct {
	Kind       *SensitiveKind
	Begin, End int
	Sure       bool // false: it has the form, but nothing else says so
}

func key(name string, severity Severity, says, pattern string, hints ...string) SensitiveKind {
	return SensitiveKind{Name: name, Secret: true, Mask: "KEY", Severity: severity, Says: says,
		found: regexp.MustCompile(pattern), hints: hints, real: realKey}
}

func number(name string, digits int, pattern, words string, real func(value, around string) sureness) SensitiveKind {
	k := SensitiveKind{Name: name, Mask: "ID", Severity: SeverityHigh, digits: digits, found: regexp.MustCompile(pattern), real: real}
	if words != "" {
		k.words = regexp.MustCompile(words)
	}
	return k
}

// SensitiveKinds is the shared list. Where two kinds fit, the first one counts.
var SensitiveKinds = buildSensitiveKinds()

func buildSensitiveKinds() []SensitiveKind {
	kinds := []SensitiveKind{
		{Name: "private_key", Secret: true, Mask: "KEY", Severity: SeverityCritical,
			Says: "a private key. Private keys must never appear in API responses.",
			found: regexp.MustCompile(`-----BEGIN\s+[A-Z0-9 ]{0,40}PRIVATE\s+KEY(?: BLOCK)?-----(?:(?:\s|\\[nr])*[A-Za-z0-9+/=]{16,})*` +
				`|PuTTY-User-Key-File-\d: [^\n]{1,80}` +
				`|\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b|\bLS0tLS1CRUdJTi[\w+/=-]{60,}`),
			hints: []string{"PRIVATE", "PuTTY-User-Key-File-", "AGE-SECRET-KEY-1", "LS0tLS1CRUdJTi"}, real: realPrivateKey},
		key("aws_key", SeverityCritical, "an AWS access key ID.", `\b(?:AKIA|ASIA|AIDA)[0-9A-Z]{16}\b`, "AKIA", "ASIA", "AIDA"),
		withPart(1, key("aws_secret_key", SeverityCritical, "an AWS secret access key.", `(?i)\b(?:aws_?)?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([a-z0-9/+]{40})(?:[^a-z0-9/+=]|$)`, "ecret", "SECRET")),
		key("stripe_key", SeverityCritical, "a Stripe API key (sk_live/sk_test/pk_live/pk_test).", `\b(?:[spr]k_(?:live|test)_[0-9a-zA-Z]{24,}|whsec_[A-Za-z0-9+/]{32,}={0,2})`, "k_live_", "k_test_", "whsec_"),
		key("github_token", SeverityCritical, "a GitHub access token (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_).", `\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`, "gh", "github_pat_"),
		key("gitlab_token", SeverityCritical, "a GitLab access token.", `\b(?:glpat|gldt|glrt|glptt|glcbt)-[A-Za-z0-9_.-]{20,}`, "gl"),
		key("slack_token", SeverityCritical, "a Slack token (xoxb-/xoxp-/xapp-).", `\b(?:xox[a-z]-(?:[0-9]{6,}-|1-)[A-Za-z0-9-]{20,}|xapp-\d-[A-Z0-9]{8,}-\d{8,}-[a-f0-9]{32,})\b`, "xox", "xapp-"),
		key("sendgrid_key", SeverityCritical, "a SendGrid API key.", `\bSG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}\b`, "SG."),
		key("google_key", SeverityCritical, "a Google Cloud API key (AIza...).", `\bAIza[0-9A-Za-z_-]{35}\b`, "AIza"),
		key("anthropic_key", SeverityCritical, "an Anthropic API key (sk-ant-...).", `\bsk-ant-[A-Za-z0-9]{2,12}-[A-Za-z0-9_-]{24,}`, "sk-ant-"),
		key("openrouter_key", SeverityCritical, "an OpenRouter API key (sk-or-...).", `\bsk-or-v1-[0-9a-f]{32,}\b`, "sk-or-"),
		key("openai_key", SeverityCritical, "an OpenAI API key (sk-...).", `\bsk-(?:(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{24,}|[A-Za-z0-9]{20,})`, "sk-"),
		key("huggingface_token", SeverityCritical, "a Hugging Face token (hf_...).", `\b(?:hf|api_org)_[A-Za-z]{34,}\b`, "hf_", "api_org_"),
		key("groq_key", SeverityCritical, "a Groq API key (gsk_...).", `\bgsk_[A-Za-z0-9]{48,}\b`, "gsk_"),
		key("xai_key", SeverityCritical, "an xAI API key (xai-...).", `\bxai-[A-Za-z0-9]{70,}\b`, "xai-"),
		key("perplexity_key", SeverityCritical, "a Perplexity API key (pplx-...).", `\bpplx-[A-Za-z0-9]{40,}\b`, "pplx-"),
		key("replicate_token", SeverityCritical, "a Replicate API token (r8_...).", `\br8_[A-Za-z0-9]{37}\b`, "r8_"),
		key("digitalocean_token", SeverityCritical, "a DigitalOcean token.", `\bdo[opr]_v1_[a-f0-9]{64}\b`, "_v1_"),
		key("vault_token", SeverityCritical, "a HashiCorp Vault token (hvs...).", `\bhv[sb]\.[A-Za-z0-9_-]{24,}`, "hvs.", "hvb."),
		key("terraform_token", SeverityCritical, "a Terraform Cloud token.", `\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}`, ".atlasv1."),
		key("atlassian_token", SeverityCritical, "an Atlassian API token.", `\bATATT3[A-Za-z0-9_=-]{100,}`, "ATATT3"),
		key("grafana_token", SeverityCritical, "a Grafana service account token.", `\bglsa_[A-Za-z0-9]{32}_[0-9a-f]{8}\b`, "glsa_"),
		key("newrelic_key", SeverityCritical, "a New Relic user key.", `\bNRAK-[A-Z0-9]{27}\b`, "NRAK-"),
		key("linear_key", SeverityCritical, "a Linear API key.", `\blin_api_[A-Za-z0-9]{40}\b`, "lin_api_"),
		key("notion_token", SeverityCritical, "a Notion token.", `\bntn_[A-Za-z0-9]{40,}\b`, "ntn_"),
		key("telegram_token", SeverityCritical, "a Telegram bot token.", `\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b`, ":AA"),
		key("discord_webhook", SeverityHigh, "a Discord webhook URL.", `https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{15,20}/[\w-]{60,}`, "/api/webhooks/"),
		key("azure_key", SeverityCritical, "an Azure storage key.", `AccountKey=[A-Za-z0-9+/]{86}==`, "AccountKey="),
		key("azure_client_secret", SeverityCritical, "an Azure client secret.", `\b[A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34}`, "Q~"),
		key("rubygems_key", SeverityCritical, "a RubyGems API key.", `\brubygems_[a-f0-9]{48}\b`, "rubygems_"),
		key("tailscale_key", SeverityCritical, "a Tailscale key.", `\btskey-[a-z]{2,10}-[A-Za-z0-9]{8,}-[A-Za-z0-9]{20,}`, "tskey-"),
		key("twilio_key", SeverityHigh, "a Twilio API key (SK...).", `\bSK[0-9a-fA-F]{32}\b`, "SK"),
		key("heroku_key", SeverityHigh, "a Heroku API key.", `(?i)\bheroku.{0,100}[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`, "eroku", "EROKU"),
		key("facebook_token", SeverityCritical, "a Facebook access token (EAACEdEose0cBA...).", `\bEAACEdEose0cBA[0-9A-Za-z]+\b`, "EAACEdEose0cBA"),
		key("amazon_mws_token", SeverityCritical, "an Amazon MWS auth token (amzn.mws.*).", `\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`, "amzn.mws."),
		key("mailgun_key", SeverityCritical, "a Mailgun API key (key-...).", `\bkey-[0-9a-zA-Z]{32}\b`, "key-"),
		key("mailchimp_key", SeverityCritical, "a MailChimp API key.", `\b[0-9a-f]{32}-us[0-9]{1,2}\b`, "-us"),
		key("braintree_token", SeverityCritical, "a PayPal/Braintree access token.", `access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`, "access_token$"),
		key("square_token", SeverityCritical, "a Square access token (sq0atp-...).", `\bsq0atp-[0-9A-Za-z_-]{22,}\b`, "sq0atp-"),
		key("square_secret", SeverityCritical, "a Square OAuth secret (sq0csp-...).", `\bsq0csp-[0-9A-Za-z_-]{43,}\b`, "sq0csp-"),
		key("shopify_token", SeverityCritical, "a Shopify access token (shpat_...).", `\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b`, "shp"),
		key("databricks_token", SeverityCritical, "a Databricks personal access token (dapi...).", `\bdapi[0-9a-f]{32}\b`, "dapi"),
		key("npm_token", SeverityCritical, "an npm token (npm_...).", `\bnpm_[A-Za-z0-9]{36}\b`, "npm_"),
		key("pypi_token", SeverityCritical, "a PyPI token (pypi-...).", `\bpypi-[A-Za-z0-9_-]{50,}\b`, "pypi-"),
		key("docker_token", SeverityCritical, "a Docker Hub token (dckr_pat_...).", `\bdckr_pat_[A-Za-z0-9_-]{27,}\b`, "dckr_pat_"),
		key("gcp_service_account", SeverityCritical, "a GCP service account JSON credential.", `(?i)"type"\s*:\s*"service_account"`, "service_account"),
		key("cloudinary_url", SeverityCritical, "a Cloudinary URL with embedded credentials.", `cloudinary://[0-9]{15}:[0-9A-Za-z_-]+@[a-zA-Z0-9_-]+`, "cloudinary://"),
		key("firebase_key", SeverityCritical, "a Firebase Cloud Messaging server key.", `\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}\b`, "AAAA"),
		key("slack_webhook", SeverityHigh, "a Slack incoming webhook URL.", `https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24,}`, "hooks.slack.com"),
		key("google_oauth_token", SeverityHigh, "a Google OAuth access token (ya29.*).", `\bya29\.[0-9A-Za-z_-]{30,}\b|\bGOCSPX-[A-Za-z0-9_-]{28}\b`, "ya29.", "GOCSPX-"),
		withPart(1, key("login_address", SeverityHigh, "a URL with embedded credentials (protocol://user:pass@host).", `\b[a-zA-Z][a-zA-Z0-9+.-]{2,20}://[^/\s:@"'<>]{0,100}:([^/\s:@"'<>]{1,100})@[a-zA-Z0-9.\[\]:_-]+`, "://")),
		key("azure_sas", SeverityHigh, "an Azure SAS token.", `(?i)sig=[0-9A-Za-z%+/=]{43,}(?:&|$)`, "sig=", "SIG=", "Sig="),
		key("supabase_key", SeverityHigh, "a Supabase API key (sbp_...).", `\bsb(?:p_[0-9a-f]{40}|_secret_[A-Za-z0-9_-]{20,})\b`, "sbp_", "sb_secret_"),
		key("datadog_key", SeverityHigh, "a Datadog API/app key.", `(?i)(?:datadog|dd)[_-]?(?:api[_-]?key|app[_-]?key)\s*[:=]\s*[0-9a-f]{32}`, "dog", "DOG", "dd", "DD"),
		key("nuget_key", SeverityHigh, "a NuGet API key.", `\boy2[a-zA-Z0-9]{43}\b`, "oy2"),
		key("vercel_token", SeverityHigh, "a Vercel token.", `\b[A-Za-z0-9]{24}OAI[A-Za-z0-9]{24,}\b`, "OAI"),
		key("jwt", SeverityHigh, "a JWT token. Tokens should not be echoed in API response bodies.", `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`, "eyJ"),
		withPart(1, key("password", SeverityHigh, "", `(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["']?([^\s"']{8,})`, "ass", "ASS", "wd", "WD")),
	}
	for i := range kinds {
		switch kinds[i].Name {
		case "login_address":
			kinds[i].real, kinds[i].Mask = realLogin, "PASSWORD"
		case "password":
			kinds[i].real, kinds[i].Mask = realPassword, "PASSWORD"
		}
	}
	// The dot, the no-break space and the dash are ordinary between groups of digits.
	const gap = `[ .\x{a0}-]`
	card := number("card", 13, `\b(?:\d{13,19}|\d{4}(?:`+gap+`\d{4}){3}(?:`+gap+`\d{1,3})?|\d{4}`+gap+`\d{6}`+gap+`\d{4,5})\b`, "", realCard)
	card.Mask, card.Says = "CARD", "a payment card number that passes the check digit. PCI-DSS requires masking."
	iban := number("iban", 10, `\b[A-Z]{2}\d{2}(?:[ \x{a0}]?[A-Z0-9]{4}){2,7}(?:[ \x{a0}]?[A-Z0-9]{1,4})?\b`, "", realIBAN)
	iban.Mask, iban.Says = "IBAN", "IBAN (International Bank Account Number). Financial account numbers must be masked."
	ssn := number("us_ssn", 9, `\b\d{3}-\d{2}-\d{4}\b`, `(?i)\bssn\b|social\s+security|date\s+of\s+birth|\bdob\b|tax\s?payer`, realSSN)
	ssn.Says = "a US Social Security Number. SSNs must never appear unmasked in API responses."
	kinds = append(kinds, card, iban, ssn,
		number("uk_nino", 6, `\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b`, `(?i)national\s+insurance|\bni\s*(no|number|nr)\b|\bnino\b`, realNINO),
		number("uk_nhs", 10, `\b\d{3}[ -]?\d{3}[ -]?\d{4}\b`, `(?i)\bnhs\b`, onlyWithWords(func(v string) bool { return eleven(v, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1) })),
		number("es_dni", 7, `\b(?:\d{8}|[XYZ]-?\d{7})-?[A-Z]\b`, `(?i)\b(dni|nie|nif|documento|identidad)\b`, surerWithWords(realDNI)),
		number("it_codice_fiscale", 7, `\b[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]\b`, "", always(realCodiceFiscale)),
		number("nl_bsn", 9, `\b\d{9}\b|\b\d{4}[. ]\d{2}[. ]\d{3}\b`, `(?i)\bbsn\b|burgerservice|sofi-?nummer`, onlyWithWords(func(v string) bool { return eleven(v, 9, 8, 7, 6, 5, 4, 3, 2, -1) })),
		number("de_tax_id", 11, `\b\d{2} ?\d{3} ?\d{3} ?\d{3}\b`, `(?i)steuer|\bidnr\b|\btin\b`, onlyWithWords(realGermanTaxID)),
		number("fr_nir", 13, `\b[12378] ?\d{2} ?(?:0[1-9]|1[0-2]|[2-9]\d) ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}\b`, "", always(realNIR)),
		number("pl_pesel", 11, `\b\d{11}\b`, `(?i)\bpesel\b`, onlyWithWords(func(v string) bool { return ends(weighed(v[:10], 1, 3, 7, 9, 1, 3, 7, 9, 1, 3), v) })),
		number("br_cpf", 11, `\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b`, `(?i)\bcpf\b`, realCPF),
		number("th_id", 13, `\b\d[ -]\d{4}[ -]\d{5}[ -]\d{2}[ -]\d\b|\b[1-8]\d{12}\b`, `(?i)บัตรประชาชน|ประจำตัวประชาชน|\bthai\s+id|national\s+id|citizen\s+id`, realThaiID),
		number("in_aadhaar", 12, `\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`, `(?i)\baadh?aar\b|\buidai\b|आधार`, onlyWithWords(verhoeff)),
		number("se_personnummer", 10, `\b(?:19|20)?\d{6}[-+]\d{4}\b`, `(?i)person-?(nummer|nr)`, surerWithWords(realPersonnummer)),
		number("cn_id", 17, `\b[1-9]\d{16}[\dX]\b`, "", always(realChineseID)),
		number("ca_sin", 9, `\b\d{3}[ -]?\d{3}[ -]?\d{3}\b`, `(?i)social\s+insurance|\bsin\s*(no|number|nr|#|:)|assurance\s+sociale`, onlyWithWords(luhn)),
		number("au_tfn", 9, `\b\d{3} ?\d{3} ?\d{3}\b`, `(?i)\btfn\b|tax\s+file`, onlyWithWords(func(v string) bool { return eleven(v, 1, 4, 3, 7, 5, 8, 6, 9, 10) })),
		number("jp_my_number", 12, `\b\d{4}[ -]?\d{4}[ -]?\d{4}\b`, `(?i)マイナンバー|個人番号|\bmy\s*number\b`, onlyWithWords(realMyNumber)),
		number("sg_nric", 7, `\b[STFG]\d{7}[A-Z]\b`, "", always(realNRIC)),
	)
	mail := number("email", 0, `(?i)\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}\b`, "", realMail)
	mail.Mask, mail.hints = "EMAIL", []string{"@"}
	phone := number("phone", 7, `\+\d{1,3}(?:[ ./()-]{0,2}\d){6,13}\b|\(?\b\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b|\b0\d{1,4}[ /-]?\d{3,4}[ -]?\d{3,5}\b`, "", nil)
	phone.Mask = "PHONE"
	return append(kinds, mail, phone)
}

func withPart(part int, k SensitiveKind) SensitiveKind { k.part = part; return k }

// FindSensitive returns the values of the wanted kinds in the order of the
// text. Matches never overlap.
func FindSensitive(text string, wanted func(*SensitiveKind) bool, most int) (found []SensitiveMatch) {
	numbers, whole := numberSpans(text), []span{{0, len(text), 0}}
	for i := range SensitiveKinds {
		kind := &SensitiveKinds[i]
		if !wanted(kind) {
			continue
		}
		spans := numbers
		if len(kind.hints) > 0 {
			spans = whole
		}
		for _, span := range spans {
			if len(kind.hints) == 0 && span.digits < kind.digits {
				continue
			}
			for _, m := range kind.find(text, span, most-len(found)) {
				if !slices.ContainsFunc(found, func(o SensitiveMatch) bool { return m.Begin < o.End && o.Begin < m.End }) {
					found = append(found, m)
				}
			}
		}
	}
	slices.SortFunc(found, func(a, b SensitiveMatch) int { return a.Begin - b.Begin })
	return found
}

// A span is a part of a text.
type span struct{ begin, end, digits int }

// numberSpans cuts out the places with at least six digits close together. The
// patterns for numbers are slow, and most of a text has no number.
func numberSpans(text string) (spans []span) {
	const together, near, margin = 6, 30, 12
	var at [together]int
	count := 0
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			continue
		}
		at[count%together] = i
		count++
		first := at[count%together]
		if count < together || i-first > near {
			continue
		}
		begin, end := max(0, first-margin), min(len(text), i+margin)
		for begin > 0 && isWord(text[begin-1]) && first-begin < 8*margin {
			begin--
		}
		for end < len(text) && isWord(text[end]) && end-i < 8*margin {
			end++
		}
		if n := len(spans); n > 0 && begin <= spans[n-1].end {
			spans[n-1].end = max(end, spans[n-1].end)
			spans[n-1].digits++
		} else {
			spans = append(spans, span{begin, end, together})
		}
	}
	return spans
}

func isWord(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// Pattern is the form without the check of the value.
func (k *SensitiveKind) Pattern() *regexp.Regexp { return k.found }

// Possible is false if the text surely holds no such key. It is much faster
// than the pattern.
func (k *SensitiveKind) Possible(text string) bool {
	return len(k.hints) == 0 || slices.ContainsFunc(k.hints, func(hint string) bool { return strings.Contains(text, hint) })
}

// Find returns at most so many values of this kind.
func (k *SensitiveKind) Find(text string, most int) []SensitiveMatch {
	return k.find(text, span{0, len(text), 0}, most)
}

func (k *SensitiveKind) find(text string, in span, most int) (found []SensitiveMatch) {
	if !k.Possible(text) {
		return nil
	}
	for from := in.begin; from < in.end && len(found) < most; {
		m := k.found.FindStringSubmatchIndex(text[from:in.end])
		if m == nil {
			break
		}
		begin, end := from+m[2*k.part], from+m[2*k.part+1]
		how := sure
		if k.Name == "private_key" {
			end = keyEnd(text, begin, end)
		}
		if k.real != nil {
			around := ""
			if k.words != nil && k.words.MatchString(text[max(0, begin-120):min(len(text), end+60)]) {
				around = "named"
			}
			if how = k.real(text[begin:end], around); k.Name == "login_address" {
				how = k.real(text[from+m[0]:from+m[1]], around)
			}
		}
		if how == no {
			// A longer run of digits can begin with a group that is not part of it.
			from += m[0] + wordLength(text[from+m[0]:])
			continue
		}
		found = append(found, SensitiveMatch{k, begin, end, how == sure})
		from = max(end, from+m[0]+1)
	}
	return found
}

// keyEnd finds the last line of a private key. Without one the key ends with
// its last long line.
func keyEnd(text string, begin, end int) int {
	const longest = 32 << 10
	rest := text[begin:min(len(text), begin+longest)]
	last, after := "-----END ", "-----"
	if strings.HasPrefix(rest, "PuTTY") {
		last, after = "Private-MAC: ", "\n"
	} else if !strings.HasPrefix(rest, "-----BEGIN") {
		return end
	}
	at := strings.Index(rest, last)
	if next := strings.Index(rest[1:], rest[:min(len(rest), 10)]); at < 0 || next >= 0 && next < at {
		return end
	}
	at += len(last)
	if more := strings.Index(rest[at:], after); more >= 0 {
		return begin + at + more + len(after)
	}
	return begin + len(rest)
}

func wordLength(text string) int {
	n := 1
	for n < len(text) && isWord(text[n-1]) && isWord(text[n]) {
		n++
	}
	return n
}

var (
	madeUp        = regexp.MustCompile(`(?i)x{4}|\*{3}|\.{3}|example|your[-_]?|placeholder|redacted|dummy|changeme|0{8}`)
	madeUpSecret  = regexp.MustCompile(`(?i)^(your|my|the|some|a)?[-_]?(example|change[-_]?(me|it|this)?|placeholder|password|passwd|pass|pwd|secret|postgres|root|admin|user|test|dummy|sample|123456\d*)([-_]?(here|value|password|pass|word|\d{0,4}))*[!.,;]*$|xxx|\*\*\*|\.\.\.|[<>${}()]|^your|\b(process|os|config|settings|env)\.`)
	loginParts    = regexp.MustCompile(`://([^:@/]*):([^@]*)@(.*)$`)
	pemBody       = regexp.MustCompile(`[A-Za-z0-9+/]{16}`)
	notDigits     = regexp.MustCompile(`\D`)
	sampleNumbers = map[string]bool{ // published for tests and manuals
		"4242424242424242": true, "4000056655665556": true, "5555555555554444": true, "2223003122003222": true,
		"378282246310005": true, "371449635398431": true, "6011111111111117": true, "4012888888881881": true,
		"5105105105105100": true, "4000000000000002": true, "4000002500003155": true, "30569309025904": true,
		"GB82WEST12345698765432": true, "GB29NWBK60161331926819": true, "GB33BUKB20201555555555": true, "DE89370400440532013000": true,
		"FR1420041010050500013M02606": true, "NL91ABNA0417164300": true, "ES9121000418450200051332": true, "CH9300762011623852957": true,
		"AT611904300234573201": true, "BE68539007547034": true,
	}
)

// realKey leaves out the keys of manuals. Nobody can choose the letters of a
// real key, so this is no way to hide one.
func realKey(value, _ string) sureness {
	letters := map[rune]bool{}
	for _, r := range value {
		letters[r] = true
	}
	if len(letters) < 9 || madeUp.MatchString(value) {
		return no
	}
	return sure
}

func realPrivateKey(value, _ string) sureness {
	switch {
	case strings.HasPrefix(value, "LS0tLS1CRUdJTi"): // BEGIN in base64: a certificate looks the same
		if !strings.Contains(string(decodeStart(value)), "PRIVATE KEY") {
			return no
		}
	case strings.HasPrefix(value, "-----BEGIN"):
		if _, body, _ := strings.Cut(value[10:], "-----"); !pemBody.MatchString(strings.Split(body, "-----END")[0]) {
			return maybe // only the first line, as in a manual
		}
	}
	return sure
}

// decodeStart reads the beginning of a base64 text.
func decodeStart(value string) []byte {
	out, _ := base64.StdEncoding.DecodeString(value[:min(len(value), 120)/4*4])
	return out
}

func realPassword(value, _ string) sureness {
	if madeUpSecret.MatchString(value) {
		return no
	}
	return sure
}

// realLogin judges a whole address. Guides use "user:password@localhost".
func realLogin(address, _ string) sureness {
	m := loginParts.FindStringSubmatch(address)
	if m == nil || m[1] == m[2] || madeUpSecret.MatchString(m[2]) {
		return no
	}
	host := strings.ToLower(m[3])
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); host == "localhost" || ip != nil && ip.IsLoopback() || strings.HasSuffix(host, "example.com") {
		return no
	}
	return sure
}

func realMail(value, _ string) sureness {
	_, home, _ := strings.Cut(strings.ToLower(value), "@")
	if home == "example.com" || home == "example.org" || home == "example.net" || strings.HasSuffix(home, ".example") ||
		strings.HasSuffix(home, ".png") || strings.HasSuffix(home, ".jpg") { // icon@2x.png
		return no
	}
	return sure
}

// onlyWithWords is for short numbers: the check digit alone fits too often.
func onlyWithWords(check func(string) bool) func(value, around string) sureness {
	return func(value, around string) sureness {
		if around == "" || !check(plainNumber(value)) {
			return no
		}
		return sure
	}
}

func surerWithWords(check func(string) bool) func(value, around string) sureness {
	return func(value, around string) sureness {
		switch {
		case !check(plainNumber(value)):
			return no
		case around == "":
			return maybe
		}
		return sure
	}
}

func always(check func(string) bool) func(value, around string) sureness {
	return func(value, _ string) sureness {
		if !check(plainNumber(value)) {
			return no
		}
		return sure
	}
}

func plainNumber(value string) string {
	return strings.NewReplacer(" ", "", "-", "", "+", "", ".", "", "\u00a0", "", "\u2011", "").Replace(value)
}

func luhn(digits string) bool {
	sum := 0
	for i := range digits {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// realCard wants the first digits and the length of a card company, equal gaps
// and a right check digit.
func realCard(value, _ string) sureness {
	digits := notDigits.ReplaceAllString(value, "")
	gaps := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return -1
		}
		return r
	}, value)
	if gaps != "" && strings.Trim(gaps, string([]rune(gaps)[0])) != "" || sampleNumbers[digits] || !luhn(digits) {
		return no
	}
	n, two, four := len(digits), digits[:2], digits[:4]
	var fits bool
	switch {
	case digits[0] == '4':
		fits = n == 13 || n == 16 || n == 19
	case two >= "51" && two <= "55", four >= "2221" && four <= "2720":
		fits = n == 16
	case two == "34" || two == "37":
		fits = n == 15
	case two == "36" || two == "38" || two == "39" || four >= "3000" && four <= "3059":
		fits = n == 14
	case four == "6011" || two == "65" || two == "62" || four >= "6440" && four <= "6499" || four >= "3528" && four <= "3589":
		fits = n >= 16
	}
	if !fits {
		return no
	}
	return sure
}

// ibanLength holds the countries with their length from the SWIFT registry.
var ibanLength = map[string]int{"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29, "BY": 28,
	"CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22,
	"GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30,
	"KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30,
	"NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SE": 24, "SI": 19, "SK": 24,
	"SM": 27, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20}

func realIBAN(value, _ string) sureness {
	value = plainNumber(value)
	if ibanLength[value[:2]] != len(value) || sampleNumbers[value] {
		return no
	}
	var digits strings.Builder
	for _, r := range value[4:] + value[:4] {
		if r >= 'A' {
			digits.WriteString(strconv.Itoa(int(r-'A') + 10))
			continue
		}
		digits.WriteRune(r)
	}
	n, ok := new(big.Int).SetString(digits.String(), 10)
	if !ok || n.Mod(n, big.NewInt(97)).Int64() != 1 {
		return no
	}
	return sure
}

func realSSN(value, around string) sureness {
	taxpayer := value[0] == '9' && (value[4] >= '7' || value[4] == '5' || value[4:6] <= "65" && value[4] == '6') // an ITIN has the same form
	if value[:3] == "000" || value[:3] == "666" || value[0] == '9' && !taxpayer || value[4:6] == "00" || value[7:] == "0000" {
		return no
	}
	if around == "" {
		return maybe
	}
	return sure
}

func realNINO(value, around string) sureness {
	if slices.Contains([]string{"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}, value[:2]) {
		return no
	}
	if around == "" {
		return maybe
	}
	return sure
}

// weighed adds the digits, each times its weight.
func weighed(digits string, weights ...int) (sum int) {
	for i, weight := range weights {
		sum += int(digits[i]-'0') * weight
	}
	return sum
}

func eleven(digits string, weights ...int) bool {
	sum := weighed(digits, weights...)
	return sum != 0 && sum%11 == 0
}

// ends compares the last digit with the one that brings the sum to a ten.
func ends(sum int, digits string) bool {
	return int(digits[len(digits)-1]-'0') == (10-sum%10)%10 && strings.Trim(digits, digits[:1]) != ""
}

func realDNI(value string) bool {
	number := strings.NewReplacer("X", "0", "Y", "1", "Z", "2").Replace(value[:1]) + value[1:len(value)-1]
	n := 0
	for _, r := range number {
		n = n*10 + int(r-'0')
	}
	return "TRWAGMYFPDXBNJZSQVHLCKE"[n%23] == value[len(value)-1]
}

func realCodiceFiscale(value string) bool {
	odd := map[byte]int{'0': 1, '1': 0, '2': 5, '3': 7, '4': 9, '5': 13, '6': 15, '7': 17, '8': 19, '9': 21,
		'A': 1, 'B': 0, 'C': 5, 'D': 7, 'E': 9, 'F': 13, 'G': 15, 'H': 17, 'I': 19, 'J': 21, 'K': 2, 'L': 4, 'M': 18, 'N': 20, 'O': 11,
		'P': 3, 'Q': 6, 'R': 8, 'S': 12, 'T': 14, 'U': 16, 'V': 10, 'W': 22, 'X': 25, 'Y': 24, 'Z': 23}
	sum := 0
	for i := range 15 {
		c := value[i]
		switch {
		case i%2 == 0:
			sum += odd[c]
		case c <= '9':
			sum += int(c - '0')
		default:
			sum += int(c - 'A')
		}
	}
	return value[15] == byte('A'+sum%26)
}

// realGermanTaxID follows ISO 7064 (11, 10). One digit of the first ten is there
// twice or three times.
func realGermanTaxID(value string) bool {
	count := map[byte]int{}
	product := 10
	for i := range 10 {
		count[value[i]]++
		sum := (int(value[i]-'0') + product) % 10
		if sum == 0 {
			sum = 10
		}
		product = sum * 2 % 11
	}
	return value[0] != '0' && (len(count) == 9 || len(count) == 8) && int(value[10]-'0') == (11-product)%10
}

func realNIR(value string) bool {
	// Corsica writes 2A and 2B; they count as 19 and 18.
	value = strings.NewReplacer("2A", "19", "2B", "18").Replace(value)
	n, ok := new(big.Int).SetString(value[:13], 10)
	check, okCheck := new(big.Int).SetString(value[13:], 10)
	return ok && okCheck && 97-n.Mod(n, big.NewInt(97)).Int64() == check.Int64()
}

func realCPF(value, around string) sureness {
	digits := plainNumber(value)
	if around == "" && len(digits) == len(value) || strings.Trim(digits, digits[:1]) == "" {
		return no
	}
	first := weighed(digits, 10, 9, 8, 7, 6, 5, 4, 3, 2) * 10 % 11 % 10
	second := weighed(digits, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2) * 10 % 11 % 10
	if first != int(digits[9]-'0') || second != int(digits[10]-'0') {
		return no
	}
	return sure
}

func realThaiID(value, around string) sureness {
	digits := plainNumber(value)
	if around == "" && len(digits) == len(value) ||
		(11-weighed(digits, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2)%11)%10 != int(digits[12]-'0') {
		return no
	}
	return sure
}

func realPersonnummer(value string) bool {
	value = value[len(value)-10:]
	_, err := time.Parse("060102", value[:6])
	return err == nil && luhn(value)
}

func realChineseID(value string) bool {
	if _, err := time.Parse("20060102", value[6:14]); err != nil {
		return false
	}
	return "10X98765432"[weighed(value, 7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)%11] == value[17]
}

func realMyNumber(value string) bool {
	rest := weighed(value, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2) % 11
	check := 11 - rest
	if rest <= 1 {
		check = 0
	}
	return check == int(value[11]-'0') && strings.Trim(value, value[:1]) != ""
}

func realNRIC(value string) bool {
	sum := weighed(value[1:], 2, 7, 6, 5, 4, 3, 2)
	letters := "JZIHGFEDCBA"
	if value[0] == 'F' || value[0] == 'G' {
		letters = "XWUTRQPNMLK"
	}
	if value[0] == 'T' || value[0] == 'G' {
		sum += 4
	}
	return letters[sum%11] == value[8]
}

var verhoeffTurn, verhoeffTimes = verhoeffTables()

// verhoeffTables builds the tables of the dihedral group D5.
func verhoeffTables() (turn [8][10]int, times [10][10]int) {
	for a := range 10 {
		for b := range 10 {
			switch {
			case a < 5 && b < 5:
				times[a][b] = (a + b) % 5
			case a < 5:
				times[a][b] = 5 + (a+b-5)%5
			case b < 5:
				times[a][b] = 5 + (a-5-b+5)%5
			default:
				times[a][b] = (a - b + 5) % 5
			}
		}
	}
	turn[0] = [10]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	turn[1] = [10]int{1, 5, 7, 6, 2, 8, 3, 0, 9, 4}
	for i := 2; i < 8; i++ {
		for d := range 10 {
			turn[i][d] = turn[i-1][turn[1][d]]
		}
	}
	return turn, times
}

func verhoeff(digits string) bool {
	c := 0
	for i := range digits {
		c = verhoeffTimes[c][verhoeffTurn[i%8][digits[len(digits)-1-i]-'0']]
	}
	return c == 0
}
