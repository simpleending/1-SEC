package core

import (
	"strings"
	"unicode/utf8"
)

// entity names one thing an alert is about besides its source address. Values
// are reported by the source and are not verified identities.
type entity struct {
	kind  string // user, account, session, host_user or host
	value string
	name  string // of a user or an account, to show and not to join
}

func (e entity) key() string { return e.kind + "\x00" + e.value }

// label is safe to show: a session value can act as a credential.
func (e entity) label() string {
	switch e.kind {
	case "principal":
		return "one reported principal"
	case "session":
		return "one session"
	case "host_user":
		host, user, _ := strings.Cut(e.value, "\x00")
		return "user " + user + " on host " + host
	}
	return e.kind + " " + e.value
}

func eventEntities(event *SecurityEvent) []entity {
	get := func(keys ...string) string {
		for _, key := range keys {
			value, _ := event.Details[key].(string)
			value = strings.TrimSpace(value)
			if value != "" && len(value) <= 256 && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n") {
				return value
			}
		}
		return ""
	}
	var out []entity
	add := func(kind, value string) {
		if value != "" {
			out = append(out, entity{kind: kind, value: value})
		}
	}
	if tenant := eventTenant(event); tenant != "" && tenant != invalidTenant {
		add("principal", get("principal_id"))
	}
	for _, kind := range []string{"user", "account"} {
		if id := get(kind + "_id"); id != "" {
			out = append(out, entity{kind, id, get("username", "user", "email")})
		}
	}
	add("session", get("session_id"))
	host := get("host_id")
	// The same login name on two hosts can be two people.
	if user := get("username", "user"); user != "" && host != "" {
		if get("windows_event_id", "user_sid") != "" {
			user = strings.ToLower(user) // Windows takes any spelling
		}
		add("host_user", host+"\x00"+user)
	}
	add("host", host)
	return out
}
