package core

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const maxDecoyAccounts = 1000

// DecoyAccounts are accounts that nobody uses. Any use of one is an attack.
type DecoyAccounts map[string]string // how a name can be written, to the entry in the settings

// ReadDecoyAccounts reads auth_fortress.settings.decoy_accounts.
func ReadDecoyAccounts(cfg *Config) (DecoyAccounts, error) {
	raw, set := cfg.GetModuleSettings("auth_fortress")["decoy_accounts"]
	if !set {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > maxDecoyAccounts {
		return nil, fmt.Errorf("auth_fortress.settings.decoy_accounts must be a list of at most %d names", maxDecoyAccounts)
	}
	decoys := DecoyAccounts{}
	for i, item := range list {
		name, ok := item.(string)
		name = strings.TrimSpace(name)
		if !ok || name == "" || len(name) > 256 || strings.ContainsFunc(name, unicode.IsControl) {
			return nil, fmt.Errorf("auth_fortress.settings.decoy_accounts entry %d must be a name in quotes", i+1)
		}
		if strings.Trim(name, "*@\\/ ") == "" {
			return nil, errors.New("auth_fortress.settings.decoy_accounts holds a name without letters")
		}
		decoys[name] = name
		if lower := strings.ToLower(name); decoys[lower] == "" {
			decoys[lower] = name // Windows and sign-in services ignore upper and lower case
		}
	}
	return decoys, nil
}

// Match returns the entry for a user name as a log writes it: ana, CORP\ana or
// ana@corp.example, or ana with the domain in another field. An entry without a
// domain stands for that name in every domain. exact is for accounts of Linux,
// where Ana and ana can be two people.
func (d DecoyAccounts) Match(user, domain string, exact bool) string {
	user, domain = strings.TrimSpace(user), strings.TrimSpace(domain)
	if len(d) == 0 || user == "" || len(user) > 512 {
		return ""
	}
	if !exact {
		user, domain = strings.ToLower(user), strings.ToLower(domain)
	}
	if entry := d[user]; entry != "" {
		return entry
	}
	name := user
	if before, after, ok := strings.Cut(user, `\`); ok {
		name, domain = after, before
	} else if at := strings.LastIndexByte(user, '@'); at > 0 {
		name, domain = user[:at], user[at+1:]
	}
	if entry := d[name]; entry != "" || domain == "" {
		return entry
	}
	if entry := d[name+"@"+domain]; entry != "" {
		return entry
	}
	return d[domain+`\`+name]
}
