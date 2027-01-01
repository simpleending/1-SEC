package auth

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"sync"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// personBook gives every person one key, however the name was typed. A sign-in
// page takes ana, ANA and ana@corp.example for one account, so with the name as
// the key an attacker would start a new history with every spelling.
//
// The ID of the service decides. The same ID at two services is not the same
// person, and one service never gives two IDs to one person. A name without an
// ID belongs to the person who was last seen with it.
type personBook struct {
	mu      sync.Mutex
	known   *lru.Cache[string, *personRef] // by the keys of an ID and of a name
	history *signInHistory                 // may be nil
}

type personRef struct {
	key string
	ids map[string]string // service to ID, both hashed
}

const maxPersonServices = 20

func newPersonBook(history *signInHistory) *personBook {
	known, _ := lru.New[string, *personRef](100000)
	return &personBook{known: known, history: history}
}

// personKey marks a hash, which is also how the history file names a person.
func personKey(label string) string { return "\x01" + historyKey(label) }

// personNames is how one event names its person.
type personNames struct {
	byID, byName string // keys, or ""
	byTyped      string // the name before upper and lower case were ignored
	service, id  string // hashes
	address      bool   // the name is a mail address, which no two people share
}

func namesOf(event *core.SecurityEvent) (n personNames) {
	typed := getStringDetail(event, "username")
	name := core.AccountName(event, typed)
	id := cmp.Or(getStringDetail(event, "user_id"), getStringDetail(event, "account_id"))
	if core.AccountName(event, id) == name || strings.Trim(id, "0-") == "" {
		id = "" // some sources repeat the name there, or write zeros for nobody
	}
	if id = cmp.Or(id, getStringDetail(event, "user_sid")); name == "" && strings.Contains(id, "@") {
		typed, name, id = id, core.AccountName(event, id), "" // this source has no other ID
	}
	if name != "" {
		n.byName, n.byTyped, n.address = personKey(core.HistoryKey(event, name, "")), personKey(core.HistoryKey(event, typed, "")), strings.Contains(name, "@")
	}
	if id != "" {
		service := "id at " + cmp.Or(getStringDetail(event, "provider"), event.Source)
		n.byID, n.service, n.id = personKey(core.HistoryKey(event, id, service)), historyKey(service), historyKey(id)
	}
	return n
}

// person is the key of whoever an event is about. Every memory about a person
// uses it, and never the name.
func (f *Fortress) person(event *core.SecurityEvent) string {
	n := namesOf(event)
	if n.byID == "" && n.byName == "" {
		return core.HistoryKey(event, "", "")
	}
	return f.people.person(n)
}

// named is the key of a person whom an event names in another field.
func (f *Fortress) named(event *core.SecurityEvent, name string) string {
	return f.people.person(personNames{byName: personKey(core.HistoryKey(event, core.AccountName(event, name), ""))})
}

func (b *personBook) find(key string) *personRef {
	if key == "" {
		return nil
	}
	if ref, ok := b.known.Get(key); ok {
		return ref
	}
	ref := b.history.find(key) // from before a restart
	if ref == nil {
		return nil
	}
	if first, ok := b.known.Get(ref.key); ok && first.key == ref.key {
		ref = first
	}
	b.known.Add(ref.key, ref)
	b.known.Add(key, ref)
	return ref
}

func (b *personBook) person(n personNames) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	byName := b.find(n.byName)
	if byName == nil {
		byName = b.find(n.byTyped)
	}
	if n.byID == "" {
		if byName != nil {
			return byName.key
		}
		return n.byName // not kept: anybody can send any number of names
	}
	ref := b.find(n.byID)
	if ref == nil {
		switch {
		case byName != nil && byName.maybe(n):
			ref = byName
		case byName == nil && n.byName != "":
			ref = &personRef{key: n.byName} // what came before without the ID counts too
		default:
			ref = &personRef{key: n.byID} // the name has gone to another person
		}
	}
	if ref.ids == nil {
		ref.ids = map[string]string{}
	}
	if _, has := ref.ids[n.service]; has || len(ref.ids) < maxPersonServices {
		ref.ids[n.service] = n.id
	}
	b.known.Add(n.byID, ref)
	if n.byName != "" {
		b.known.Add(n.byName, ref)
	}
	return ref.key
}

// maybe reports whether the person who has the name can also have this ID.
func (r *personRef) maybe(n personNames) bool {
	if id, has := r.ids[n.service]; has {
		return id == n.id
	}
	// Two systems can each have their own "admin".
	return len(r.ids) == 0 || n.address || slices.Contains(slices.Collect(maps.Values(r.ids)), n.id)
}

// personID is the ID of a person at one service, both hashed.
type personID struct {
	Service string `json:"s"`
	ID      string `json:"i"`
}

// find returns the person whom the history knows under this key.
func (h *signInHistory) find(key string) *personRef {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	hash := historyKey(key)
	if owner, ok := h.names[hash]; ok {
		hash = owner
	}
	p, ok := h.people.Peek(hash)
	if !ok {
		return nil
	}
	ref := &personRef{key: "\x01" + hash, ids: map[string]string{}}
	for _, id := range p.IDs {
		ref.ids[id.Service] = id.ID
	}
	return ref
}

// called remembers how a person is named, for the time after a restart.
func (h *signInHistory) called(hash string, p *personHistory, n personNames) {
	for _, key := range []string{n.byID, n.byName} {
		name := historyKey(key)
		if key == "" || name == hash || h.names[name] == hash || h.people.Contains(name) {
			continue
		}
		if before, ok := h.people.Peek(h.names[name]); ok { // the name has gone to another person
			before.Names = slices.DeleteFunc(before.Names, func(s string) bool { return s == name })
		}
		if len(p.Names) >= maxHistoryItems {
			delete(h.names, p.Names[0])
			p.Names = p.Names[1:]
		}
		p.Names, h.names[name] = append(p.Names, name), hash
	}
	if n.byID != "" && len(p.IDs) < maxPersonServices && !slices.ContainsFunc(p.IDs, func(i personID) bool { return i.Service == n.service }) {
		p.IDs = append(p.IDs, personID{n.service, n.id})
	}
}

// forgotten runs when a person makes room for another one.
func (h *signInHistory) forgotten(hash string, p *personHistory) {
	h.status.Forgotten++
	for _, name := range p.Names {
		if h.names[name] == hash {
			delete(h.names, name)
		}
	}
}
