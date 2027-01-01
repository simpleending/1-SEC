package core

import "regexp"

// TextMask hides one kind of private thing inside free text.
type TextMask struct {
	Found *regexp.Regexp
	Mask  string
}

// SecretMasks find keys, tokens and passwords in text that a person or a
// program wrote. They are a precaution and cannot find every secret.
var SecretMasks = []TextMask{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), "[key]"},
	{regexp.MustCompile(`\bLS0tLS1CRUdJTi[\w+/=-]+`), "[key]"},                                                                                   // a key or certificate that Kubernetes keeps on one line
	{regexp.MustCompile(`(?m)(?:^[ \t>]*[A-Za-z0-9+/]{60,}={0,2}[ \t]*(?:\r?\n|$)){2,}(?:^[ \t>]*[A-Za-z0-9+/]{4,}={0,2}[ \t]*$)?`), "[data]\n"}, // the inside of a key
	{regexp.MustCompile(`(?i)\b(authorization\s*:\s*(?:basic|digest|bearer|negotiate|ntlm)\s+)\S+`), "${1}[secret]"},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,20}://)[^\s/@:]+:[^\s/@]+@`), "${1}[login]@"},
	{regexp.MustCompile(`\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*`), "[token]"},
	{regexp.MustCompile(`\b(?:sk|pk|rk)[-_][\w-]{16,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_\w{20,}|\bglpat-[\w-]{16,}|\bxox[a-z]-[\w-]{10,}|\bAIza[\w-]{30,}`), "[token]"},
	{regexp.MustCompile(`(?i)\b(passwor[dt]|passwd|pwd|passphrase|secret|api[ _-]?key|access[ _-]?token|bearer)(\s*[:=]\s*|\s+is\s+|\s+)["']?[^\s"',;]*[0-9!@#$%^&*+/=_][^\s"',;]*`), "${1}${2}[secret]"},
	{regexp.MustCompile(`(?i)\b(passwor[dt]|passwd|pwd|passphrase|kennwort|mot de passe|contrase[ñn]a|senha|api[ _-]?key|access[ _-]?token)(\s*[:=]\s*)["']?[^\s"',;\[\]]{4,}`), "${1}${2}[secret]"},
}

// RedactText hides secrets in free text that leaves this computer: the values
// from the configuration, known key formats, and what looks like a credential
// in a command.
func RedactText(text string, configured []string) string {
	return RedactCommandLine(MaskSecrets(RedactString(text, configured)))
}

// MaskSecrets hides known key formats and named passwords. It leaves long
// values without a name, such as an ID or a checksum.
func MaskSecrets(text string) string {
	for i := range SensitiveKinds {
		if k := &SensitiveKinds[i]; k.Secret && k.Name != "private_key" && k.Name != "login_address" && k.Name != "password" && k.Possible(text) {
			text = k.Pattern().ReplaceAllString(text, "[token]")
		}
	}
	for _, m := range SecretMasks {
		text = m.Found.ReplaceAllString(text, m.Mask)
	}
	return text
}
