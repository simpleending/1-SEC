package core

import (
	"regexp"
	"strings"
	"unicode"
)

// Ordinary texts that look like a password, a phone number or a national
// number. A password in use must not hide behind them: whoever can write
// "form.password" can also have the password "Form.Password9". So only known
// words and forms count as ordinary, and everything else is at least unsure.

var (
	madeUpPassword = regexp.MustCompile(`(?i)^(your|my|the|some|a)?[-_]?(example|change[-_]?(me|it|this)?|placeholder|password|passwd|pass|pwd|secret|postgres|root|admin|user|test|dummy|sample|123456\d*)([-_]?(here|value|password|pass|word|\d{0,4}))*[!.,;]*$|xxx|\*\*\*|\.\.\.|^your[-_]`)
	// A variable or a pattern that stands for the password.
	stencil         = regexp.MustCompile(`^\$[{(]|^\{\{|^<[A-Za-z_ .-]+>?[,;]*$|^%[A-Za-z_]+%|^\[[A-Za-z_ -]+(?:_\d{1,4})?\]?[,;]*$|^\^|\(\?`)
	ordinaryAddress = regexp.MustCompile(`(?i)^https?://(?:[\w-]+(?:\.[\w-]+)+|localhost)(?:[:/?#]|$)`)
	filePath        = regexp.MustCompile(`(?i)^(?:(?:~|\.{1,2}|[a-z]:)[\\/]|/(?:home|users|root|srv|var|etc|opt|usr|tmp|app|mnt|media|data|run|dev|proc|bin|lib|workspaces?|builds?|code|src|www|private|volumes)(?:/|$))[\w.@\\/-]*[,;]*$`)
	nextLabel       = regexp.MustCompile(`^[\pL_.-]+:$`)
	smallIndex      = regexp.MustCompile(`([:=(\[])\d{1,3}\b`) // credentials[1], min:8
	ownedName       = regexp.MustCompile(`^(?:process|os|config|settings|env|self|this|req|request|form|params|props|secrets|vars?|local|args|options|opts|conf|cfg|ctx|state|data|event|user)(?:\.|\[)`)
	comment         = regexp.MustCompile(`[,;](?://|/\*|#).*$`)
	onlyName        = regexp.MustCompile(`^[*&$]?[\pL_./\\()\[\]-]+$`)
	newWord         = regexp.MustCompile(`(\p{Ll})(\p{Lu})|(\p{Lu})(\p{Lu}\p{Ll})|\PL+`)
)

var codeWords = func() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields(`password passwd pwd pass passphrase secret secrets hash hashed plain plaintext raw encoded encrypted decrypted
		salt salted token key keys ref name value values field input output form param params arg args var env environ config conf cfg
		settings options opts props state data dict map list array item index row column record model schema type text string str
		char varchar boolean bool int integer number null nil none undefined true false void any object promise optional required
		nullable min max minimum maximum length size limit strong weak valid invalid validate validated validation validator verify
		verified verification check checked error errors message failed failure success correct incorrect wrong mismatch missing empty
		blank hidden masked redacted removed omitted protected disabled enabled expired reset change changed update updated confirm confirmed
		confirmation repeat old new current previous default temp temporary generate generated random create created get set read write load
		save parse format hint label placeholder prompt policy rule rules help file path dir directory folder workspace home user
		username login account admin client server database credential credentials auth authentication provider manager service factory
		builder handler helper util utils process request response body query post header session context self this return const let
		function async await import export public private static final crypto bcrypt argon scrypt encode decode encrypt decrypt trim lower upper
		mail email address unique exists unchanged unset not and or`) {
		words[word] = true
	}
	return words
}()

func realPassword(value, _ string) sureness {
	if madeUpPassword.MatchString(value) || stencil.MatchString(value) || ordinaryAddress.MatchString(value) || filePath.MatchString(value) || sameSigns(value) || nextLabel.MatchString(value) {
		return no
	}
	name := smallIndex.ReplaceAllString(value, "$1")
	if strings.ContainsFunc(name, unicode.IsDigit) {
		return sure
	}
	name = comment.ReplaceAllString(name, "")
	switch {
	case ownedName.MatchString(name) && onlyName.MatchString(strings.TrimRight(name, ",;")), strings.Contains(name, "()"), onlyCodeWords(name):
		return no
	case onlyName.MatchString(strings.TrimRight(name, ",;:")):
		return maybe // a name in code, or a weak password
	}
	return sure
}

// sameSigns is a row of dots or stars that hides the value.
func sameSigns(value string) bool {
	first := []rune(value)[0]
	return !unicode.IsLetter(first) && !unicode.IsDigit(first) && strings.Trim(value, string(first)) == ""
}

// onlyCodeWords takes "user_password", "hashedPassword" and "form.password" apart.
func onlyCodeWords(name string) bool {
	known := false
	for _, word := range strings.Fields(strings.ToLower(newWord.ReplaceAllString(name, "$1$3 $2$4"))) {
		if len(word) > 2 && !codeWords[word] {
			return false
		}
		known = known || codeWords[word]
	}
	return known
}

var (
	// The name of another number, directly before this one.
	otherNumber = regexp.MustCompile(`(?i)(?:\b|_)(?:orders?|invoices?|tickets?|parts?|sku|skus|items?|articles?|serials?|tracking|batch|lots?|models?|products?|parcels?|prices?|totals?|amounts?|sum|versions?|builds?|isbn|ean|uuid|guid|commit|timestamp|ts|bestell\w*|rechnung\w*|artikel\w*|commandes?|factures?|pedidos?|facturas?|คำสั่งซื้อ|ใบแจ้งหนี้)` +
		`["']?(?:[\s_-]*(?:no\.?|nr\.?|number|num|id|code))?["']?\s*[:#=]?\s*["']?$`)
	assigned   = regexp.MustCompile(`(?:\w\s*=\s*|(?i:\b|_)id["']?\s*[:=]\s*["']?)$`)
	insideLong = regexp.MustCompile(`\d[-./:]$|[0-9a-fA-F]{4}-$|_$`)
	goesOn     = regexp.MustCompile(`^(?:[-/:_]\w|\.\d)`)
	phoneWords = `(?i)phone|\b(?:tel|telefon\w*|mobile?|cell|call(?:s|ed|ing)?|fax|whatsapp|sms|handy|hotline|dial|ring|contact|m[oó]vil|tel[eé]fono|t[eé]l[eé]phone|portable)\b|โทร|เบอร์|电话|手机|電話|携帯|전화|телефон`
	threeThree = regexp.MustCompile(`^\d{3} \d{3} \d{4}$`)
	codeHost   = regexp.MustCompile(`(?i)^(?:git|hg|svn)@`)
)

// belongsElsewhere is true for a number that is a part of a longer one, or that
// the text calls something else, and for the address of a code host.
func (k *SensitiveKind) belongsElsewhere(text string, begin, end int, named, certain bool) bool {
	value, before, after := text[begin:end], text[max(0, begin-60):begin], text[end:]
	switch {
	case k.Name == "email":
		return codeHost.MatchString(value) && (strings.HasPrefix(after, ":") || strings.HasSuffix(before, "://"))
	case k.Name != "phone" && (k.Mask != "ID" || certain) || strings.HasPrefix(value, "+"):
		return false
	case insideLong.MatchString(before) || goesOn.MatchString(after):
		return true
	case named:
		return false
	case otherNumber.MatchString(before):
		return true
	}
	return k.Name == "phone" && (assigned.MatchString(before) || strings.HasPrefix(value, "00") && len(plainNumber(value)) < 11 ||
		threeThree.MatchString(value) && (value[0] < '2' || value[4] < '2')) // no area code begins with 0 or 1
}

// UnsettledFrom returns the place from which more text could still turn a
// number into a national number: a word behind it can name it.
func UnsettledFrom(text string, wanted func(*SensitiveKind) bool) int {
	const behind, longest = 60, 40
	from := max(0, len(text)-behind-longest)
	first := len(text)
	for i := range SensitiveKinds {
		kind := &SensitiveKinds[i]
		if kind.words == nil || kind.real == nil || !wanted(kind) {
			continue
		}
		for _, at := range kind.found.FindAllStringIndex(text[from:], -1) {
			begin, end := from+at[0], from+at[1]
			if value := text[begin:end]; end+behind > len(text) && kind.real(value, "") == no && kind.real(value, "named") != no &&
				!kind.words.MatchString(text[max(0, begin-120):]) {
				first = min(first, begin)
			}
		}
	}
	return first
}
