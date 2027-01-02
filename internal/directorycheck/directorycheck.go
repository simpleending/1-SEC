// Package directorycheck reads an Active Directory and says which settings help
// an attacker. It changes nothing. What cannot be read is unknown, never a pass.
package directorycheck

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxAccounts = 500000
	maxGroups   = 100000
	maxParents  = 2000 // groups that one account is a member of
)

// Flags of userAccountControl (MS-ADTS 2.2.16).
const (
	flagDisabled      = 0x2
	flagTrust         = 0x800
	flagDomainServer  = 0x2000
	flagWorkstation   = 0x1000
	flagNeverExpires  = 0x10000
	flagUnconstrained = 0x80000
	flagNoPreAuth     = 0x400000
)

type account struct {
	name, sid         string
	flags             uint64
	flagsKnown        bool
	computer, managed bool // managed: the directory itself changes the password
	hasService        bool
	passwordSet       stamp
	lastUsed          stamp
	created           time.Time
	primaryGroup      uint64
	groups            []string
	partly            bool // not all of its groups are known
}

func (a *account) enabled() bool { return a.flagsKnown && a.flags&flagDisabled == 0 }

// stamp is a time of Windows. known is false when the directory did not say it.
type stamp struct {
	at    time.Time // zero: never
	known bool
}

type group struct {
	sid     string
	parents []string
}

// Directory is what the checks need from one domain.
type Directory struct {
	Name   string // the domain, as DC=corp,DC=example
	Source string
	Notes  []string
	// Ordinary adds the checks of accounts that are no administrators.
	Ordinary bool

	active    bool // it is an Active Directory or a Samba domain
	child     bool // another domain is the root of the forest
	accounts  []*account
	groups    map[string]*group // by DN in small letters
	names     map[string]string // SID to name
	domainSID string
	quota     *int64
	lateBy    time.Duration // how late the last sign-in can be written; 0: it is not written at all
	expiry    domainExpiry
	access    []byte // security descriptor of the domain
	accessWhy string // why it is missing
	anonymous *bool  // somebody without an account can read accounts
	cut       bool   // a limit was reached
}

func plain(text string) string { return core.PlainText(text, 300) }

var (
	accountAttributes = []string{"objectClass", "sAMAccountName", "userAccountControl", "objectSid", "pwdLastSet", "lastLogonTimestamp", "whenCreated", "primaryGroupID", "memberOf", "servicePrincipalName"}
	groupAttributes   = []string{"objectClass", "sAMAccountName", "objectSid", "memberOf", "groupType"}
	domainAttributes  = []string{"objectClass", "objectSid", "ms-DS-MachineAccountQuota", "msDS-LogonTimeSyncInterval", "maxPwdAge", "nTSecurityDescriptor"}
)

// Read asks a server. It only searches.
func Read(ctx context.Context, s Server) (*Directory, error) {
	c, err := dial(ctx, s)
	if err != nil {
		return nil, err
	}
	defer c.close()
	d := newDirectory(plain(s.Address))
	// Every server tells this much about itself before a sign-in.
	var root Entry
	_, err = c.search(query{scope: scopeBase, filter: present("objectClass"), limit: 1,
		attrs: []string{"defaultNamingContext", "rootDomainNamingContext", "namingContexts", "supportedCapabilities"}}, func(e *Entry) bool { root = *e; return true })
	if err != nil {
		return nil, fmt.Errorf("the server says nothing about itself: %w", err)
	}
	if d.Name = s.Base; d.Name == "" {
		if d.Name = root.text("defaultnamingcontext"); d.Name == "" {
			d.Name = root.text("namingcontexts")
		}
	}
	if d.Name == "" {
		return nil, errors.New("the server names no directory; say which one with --base")
	}
	for _, v := range root.Attrs["supportedcapabilities"] {
		d.active = d.active || string(v) == "1.2.840.113556.1.4.800"
	}
	if forest := root.text("rootdomainnamingcontext"); forest != "" && !strings.EqualFold(forest, d.Name) {
		d.child = true
	}
	d.anonymous = c.anonymous(d.Name)
	if err := c.bind(s.User, s.Password); err != nil {
		return nil, fmt.Errorf("sign-in as %s: %w", plain(s.User), err)
	}
	if !d.active {
		return d, nil
	}
	note := func(what, stopped string, err error) {
		if err != nil {
			stopped = err.Error()
		}
		if stopped != "" {
			d.cut = true
			d.Notes = append(d.Notes, what+" were not read completely: "+stopped)
		}
	}
	take := func(e *Entry) bool { return d.add(e) }
	_, err = c.search(query{base: d.Name, scope: scopeBase, filter: present("objectClass"), limit: 1, dacl: true, attrs: domainAttributes}, take)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", plain(d.Name), err)
	}
	stopped, err := c.search(query{base: d.Name, scope: scopeSubtree, filter: equals("objectClass", "group"), attrs: groupAttributes}, take)
	note("groups", stopped, err)
	if err == nil {
		stopped, err = c.search(query{base: d.Name, scope: scopeSubtree, filter: equals("objectClass", "user"), attrs: accountAttributes}, take)
		note("accounts", stopped, err)
	}
	return d, ctx.Err()
}

// anonymous tries to read one person before the sign-in.
func (c *client) anonymous(base string) *bool {
	found := false
	_, err := c.search(query{base: base, scope: scopeSubtree, filter: equals("objectClass", "person"), limit: 1, attrs: []string{"1.1"}},
		func(*Entry) bool { found = true; return true })
	var refused codeError
	if found || err == nil || errors.As(err, &refused) {
		return &found
	}
	return nil
}

func newDirectory(source string) *Directory {
	return &Directory{Source: source, groups: map[string]*group{}, names: map[string]string{}, accessWhy: "the server did not give it", lateBy: usualDelay}
}

// add sorts one entry. It returns false when no more fit.
func (d *Directory) add(e *Entry) bool {
	class := map[string]bool{}
	for _, c := range e.Attrs["objectclass"] {
		class[strings.ToLower(string(c))] = true
	}
	sid := sidText(e.Attrs["objectsid"])
	name := e.text("samaccountname")
	if name == "" {
		name = e.DN
	}
	if sid != "" && len(d.names) < maxAccounts+maxGroups {
		d.names[sid] = name
	}
	flags, err := strconv.ParseInt(e.text("useraccountcontrol"), 10, 64)
	flagsKnown := err == nil
	switch {
	case class["domaindns"] || e.Attrs["ms-ds-machineaccountquota"] != nil:
		// An export can hold other parts of the forest, which have no such SID.
		if d.domainSID != "" || sid == "" {
			return true
		}
		d.domainSID, d.active = sid, true
		if d.Name == "" {
			d.Name = e.DN
		}
		if n, err := strconv.ParseInt(e.text("ms-ds-machineaccountquota"), 10, 64); err == nil {
			d.quota = &n
		}
		if n, err := strconv.ParseInt(e.text("msds-logontimesyncinterval"), 10, 32); err == nil && n >= 0 && n <= 100000 {
			d.lateBy = time.Duration(n) * day
		}
		d.expiry = readExpiry(e.text("maxpwdage"))
		if v := e.Attrs["ntsecuritydescriptor"]; len(v) > 0 {
			d.access = v[0]
		}
	case class["group"] || e.Attrs["grouptype"] != nil:
		if len(d.groups) >= maxGroups {
			d.full("groups", maxGroups)
			return false
		}
		d.groups[strings.ToLower(e.DN)] = &group{sid, parents(e)}
	case class["user"] || flagsKnown && name != e.DN:
		if len(d.accounts) >= maxAccounts {
			d.full("accounts", maxAccounts)
			return false
		}
		// First, because it can set e.Partial.
		groups := parents(e)
		a := &account{name: name, sid: sid, flags: uint64(flags), flagsKnown: flagsKnown, // #nosec G115 -- a set of bits
			computer:   class["computer"] || flags&(flagWorkstation|flagDomainServer|flagTrust) != 0,
			managed:    class["msds-groupmanagedserviceaccount"] || class["msds-managedserviceaccount"] || class["msds-delegatedmanagedserviceaccount"],
			hasService: len(e.Attrs["serviceprincipalname"]) > 0, passwordSet: fileTime(e, "pwdlastset"), lastUsed: fileTime(e, "lastlogontimestamp"),
			groups: groups, partly: e.Partial}
		a.created, _ = time.Parse("20060102150405Z0700", strings.Replace(e.text("whencreated"), ".0Z", "Z", 1))
		a.primaryGroup, _ = strconv.ParseUint(e.text("primarygroupid"), 10, 32)
		d.accounts = append(d.accounts, a)
	}
	return true
}

// domainExpiry says whether the policy of the domain lets passwords end.
type domainExpiry int

const (
	expiryUnknown domainExpiry = iota
	expires
	neverExpires
)

// readExpiry reads maxPwdAge, a negative count of 100 nanoseconds. Zero and the
// smallest number mean never.
func readExpiry(text string) domainExpiry {
	switch n, err := strconv.ParseInt(text, 10, 64); {
	case err != nil || n > 0:
		return expiryUnknown
	case n == 0 || n == math.MinInt64:
		return neverExpires
	}
	return expires
}

func (d *Directory) full(what string, limit int) {
	if !d.cut {
		d.Notes = append(d.Notes, fmt.Sprintf("only the first %d %s were read", limit, what))
	}
	d.cut = true
}

func parents(e *Entry) []string {
	values := e.Attrs["memberof"]
	out := make([]string, 0, min(len(values), maxParents))
	for _, v := range values[:min(len(values), maxParents)] {
		out = append(out, strings.ToLower(string(v)))
	}
	if len(values) > maxParents {
		e.Partial = true
	}
	return out
}

// fileTime reads a count of 100 nanoseconds since 1601.
func fileTime(e *Entry, name string) stamp {
	n, err := strconv.ParseInt(e.text(name), 10, 64)
	if err != nil || n < 0 {
		return stamp{}
	}
	const until1970 = 116444736000000000
	if n == 0 || n > until1970*3 { // never, or the largest number
		return stamp{known: true}
	}
	return stamp{time.Unix((n-until1970)/1e7, 0), true}
}

func sidText(values [][]byte) string {
	if len(values) == 0 {
		return ""
	}
	sid, _ := readSID(values[0])
	return sid
}

// readSID turns a SID into its usual form and returns its length.
func readSID(b []byte) (string, int) {
	if len(b) < 8 || b[0] != 1 || b[1] > 15 || len(b) < 8+4*int(b[1]) {
		return "", 0
	}
	authority := uint64(0)
	for _, x := range b[2:8] {
		authority = authority<<8 | uint64(x)
	}
	text := "S-1-" + strconv.FormatUint(authority, 10)
	size := 8 + 4*int(b[1])
	for at := 8; at < size; at += 4 {
		text += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[at:])), 10)
	}
	return text, size
}
