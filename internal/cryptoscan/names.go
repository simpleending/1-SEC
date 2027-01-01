// Package cryptoscan reads which cryptography a server, an SSH service or this
// computer uses. It changes nothing and tries no attack. What cannot be tested
// is unknown, never a pass.
package cryptoscan

import (
	"regexp"
	"strconv"
	"strings"
)

// Class says what is known about an algorithm and a quantum computer.
type Class string

const (
	PostQuantum Class = "post-quantum"       // ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS
	Hybrid      Class = "hybrid"             // one of these together with a classical one
	OtherPQ     Class = "other post-quantum" // safe according to its makers, not a NIST standard
	Draft       Class = "draft"              // candidates and names from before the standard
	Classical   Class = "classical"          // a large quantum computer breaks it
	Symmetric   Class = "symmetric"          // AES with 128 bits or more, ChaCha20
	Hash        Class = "hash"
	Unknown     Class = "unknown"
)

// Algorithm is what a name says. It does not prove that the algorithm is used.
type Algorithm struct {
	Class    Class
	Family   string // RSA, EC, DH, ML-KEM, AES and so on
	Bits     int    // size of the public key or cipher key in the name, 0 when it names none
	Exchange bool   // the name can stand for a key exchange
	Signs    bool   // the name can stand for a signature
	Old      string // the part that is broken or retired today, such as MD5
	Broken   bool   // Old is broken outright and not only retired
	suite    bool   // names a cipher too, so a small key size belongs to the cipher
}

var (
	pqPart = regexp.MustCompile(`ml[-_ ]?kem[-_ ]?(512|768|1024)?|ml[-_ ]?dsa[-_ ]?(44|65|87)?|slh[-_ ]?dsa([-_ ]?(sha2|shake)[-_ ]?(128|192|256)[sf])?|(hss[-_ /]?)?\blms\b|\bhss\b|\bxmss(mt)?\b`)
	// Names of candidates, and of the versions before the standards.
	draftPart = regexp.MustCompile(`falcon|fn[-_ ]?dsa|\bhqc|\bbike|kyber|dilithium|sphincs|frodo|ntru|mceliece`)
	// Words that say nothing about the strength of a post-quantum name.
	neutral   = regexp.MustCompile(`^(id|alg|with|hash|hashsig|ssh|sha2?|sha?(256|384|512)|shake(128|256)|pss|pkcs1?|v1?5?|[sm]?)$`)
	delimiter = regexp.MustCompile(`[-_+/.:()\s]+`)
	sizedRSA  = regexp.MustCompile(`^rsa(\d{3,5})$`)
	curveName = regexp.MustCompile(`^(?:sec[pt]|prime|nistp|brainpoolp|p|b|k)(\d{3})(?:[rktv]\d)?(?:tls13)?$`)
	dhGroup   = regexp.MustCompile(`^(?:ffdhe|modp|dhe?|group)(\d{1,5})$`)
	aesSize   = regexp.MustCompile(`^(aes|aria|camellia)(128|192|256)?$`)

	split = strings.NewReplacer("diffie-hellman", "dh", "diffiehellman", "dh", "encryption", " ", "with", " ",
		"ecpublickey", "ec", "public key", " ", "hmac", "hmac ", "des-ede3", "3des", "des_ede3", "3des", "des-ede", "3des", "triple-des", "3des", "triple des", "3des", "rsassa-pkcs1-v1_5", "rsa",
		"rsassa-pss", "rsa pss", "sha-", "sha", "sha_", "sha", "md-", "md", "sha3-", "sha3 ", "group-exchange", "gex", "group ", "group", "group-", "group")
)

// The first size of each numbered DH group (RFC 2409, RFC 3526).
var dhGroupBits = map[int]int{1: 1024, 2: 1024, 5: 1536, 14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}

var oldParts = map[string]struct {
	name   string
	broken bool
	hash   bool
}{
	"des": {"DES", true, false}, "rc2": {"RC2", true, false}, "rc4": {"RC4", true, false}, "arcfour": {"RC4", true, false},
	"arc4": {"RC4", true, false}, "arcfour128": {"RC4", true, false}, "arcfour256": {"RC4", true, false},
	"3des": {"3DES", false, false}, "desede": {"3DES", false, false}, "tripledes": {"3DES", false, false}, "tdea": {"3DES", false, false}, "tdes": {"3DES", false, false}, "des3": {"3DES", false, false},
	"blowfish": {"Blowfish", false, false}, "cast128": {"CAST5", false, false}, "cast5": {"CAST5", false, false}, "idea": {"IDEA", false, false},
	"md2": {"MD2", true, true}, "md4": {"MD4", true, true}, "md5": {"MD5", true, true}, "sha1": {"SHA-1", false, true}, "sha": {"SHA-1", false, true},
}

// Read makes a family and a class from the many ways to write one algorithm:
// those of OpenSSL, OpenSSH, Java, Go and the standards.
func Read(name string) Algorithm {
	low := strings.ToLower(strings.TrimSpace(name))
	if len(low) > 200 {
		return Algorithm{Class: Unknown}
	}
	if at := strings.IndexByte(low, '@'); at > 0 { // curve25519-sha256@libssh.org
		low = low[:at]
	}
	if strings.Contains(low, "sntrup761x25519") {
		return Algorithm{Class: OtherPQ, Family: "sntrup761", Exchange: true}
	}
	if draftPart.MatchString(low) {
		return Algorithm{Class: Draft, Family: draftPart.FindString(low)}
	}
	// Look for the quantum-safe names first: id-ml-dsa-65 also contains "dsa".
	if part := pqPart.FindString(low); part != "" {
		return readPostQuantum(part, pqPart.ReplaceAllString(low, " "))
	}
	return readClassical(low)
}

func readPostQuantum(part, rest string) Algorithm {
	a := Algorithm{Class: PostQuantum}
	squashed := delimiter.ReplaceAllString(part, "")
	switch {
	case strings.HasPrefix(squashed, "mlkem"):
		a.Family, a.Exchange = "ML-KEM", true
		a.Bits, _ = strconv.Atoi(squashed[len("mlkem"):])
	case strings.HasPrefix(squashed, "mldsa"):
		a.Family, a.Signs = "ML-DSA", true
		a.Bits, _ = strconv.Atoi(squashed[len("mldsa"):])
	case strings.HasPrefix(squashed, "slhdsa"):
		a.Family, a.Signs = "SLH-DSA", true
	default:
		a.Family, a.Signs = "LMS/XMSS", true
	}
	for _, word := range delimiter.Split(rest, -1) {
		if neutral.MatchString(word) {
			continue
		}
		if readClassical(word).Class != Classical {
			return Algorithm{Class: Unknown} // some other scheme that only contains the name
		}
		a.Class = Hybrid
	}
	return a
}

func readClassical(low string) Algorithm {
	a := Algorithm{Class: Unknown}
	if strings.HasPrefix(low, "pbe") { // PBEWithMD5AndDES
		low = strings.ReplaceAll(low, "and", " ")
	}
	words := strings.Fields(delimiter.ReplaceAllString(split.Replace(low), " "))
	tls, keyed, cipher, strange := false, false, false, false
	oldHash := ""
	classical := func(family string, bits int, exchange, signs bool) {
		if a.Class != Classical {
			a.Class, a.Family = Classical, family
		}
		a.Exchange, a.Signs = a.Exchange || exchange, a.Signs || signs
		if a.Bits == 0 {
			a.Bits = bits
		}
	}
	for i, word := range words {
		next := 0
		if i+1 < len(words) {
			next, _ = strconv.Atoi(words[i+1])
		}
		if old, ok := oldParts[word]; ok {
			if old.hash {
				if oldHash == "" {
					oldHash = word
				}
				continue
			}
			cipher = true
			if a.Old == "" || old.broken && !a.Broken {
				a.Old, a.Broken = old.name, old.broken
			}
			continue
		}
		switch word {
		case "tls", "ssl":
			tls = true
		case "hmac", "umac", "cmac", "gmac", "mac", "pbkdf2", "hkdf", "prf", "oaep", "mgf1", "totp", "hotp":
			keyed = true // these uses of SHA-1 and MD5 are not broken
		case "rsa", "rsassa", "rsaes", "rsapss", "rsaoaep":
			bits := 0
			if next >= 512 && next <= 16384 {
				bits = next
			}
			classical("RSA", bits, word != "rsassa" && word != "rsapss", word != "rsaes" && word != "rsaoaep")
			keyed = keyed || word == "rsaoaep"
		case "ec", "ecc", "ecdh", "ecdhe", "ecies", "ecmqv", "mqv":
			classical("EC", 0, true, word == "ec" || word == "ecc")
		case "ecdsa":
			classical("EC", 0, false, true)
		case "ed25519", "ed25519ph", "ed25519ctx", "ed448", "ed448ph", "eddsa":
			classical("EdDSA", 0, false, true)
		case "x25519", "x448", "curve25519", "curve448":
			classical("X25519/X448", 0, true, false)
		case "dsa", "dss":
			classical("DSA", 0, false, true)
		case "dh", "dhe", "edh", "ffdh", "ffdhe":
			classical("DH", 0, true, false)
			if next >= 512 {
				a.Bits = next
			}
		case "elgamal":
			classical("ElGamal", 0, true, true)
		case "sm2":
			classical("SM2", 256, true, true)
		case "chacha20":
			cipher = true
			if a.Class == Unknown {
				a.Class, a.Family = Symmetric, "ChaCha20"
			}
		case "p", "b", "k": // P-256
			if next >= 160 && next <= 571 {
				classical("EC", next, true, true)
			}
		default:
			if m := sizedRSA.FindStringSubmatch(word); m != nil {
				bits, _ := strconv.Atoi(m[1])
				classical("RSA", bits, true, true)
			} else if m := curveName.FindStringSubmatch(word); m != nil {
				bits, _ := strconv.Atoi(m[1])
				classical("EC", bits, true, true)
			} else if m := dhGroup.FindStringSubmatch(word); m != nil {
				n, _ := strconv.Atoi(m[1])
				switch {
				case n >= 512:
				case n >= 19 && n <= 21:
					classical("EC", map[int]int{19: 256, 20: 384, 21: 521}[n], true, false)
					continue
				case strings.HasPrefix(word, "group") && dhGroupBits[n] > 0:
					n = dhGroupBits[n]
				default:
					strange = true
					continue
				}
				classical("DH", n, true, false)
				a.Bits = n
			} else if m := aesSize.FindStringSubmatch(word); m != nil {
				cipher = true
				size, _ := strconv.Atoi(m[2])
				if size == 0 && (next == 128 || next == 192 || next == 256) {
					size = next
				}
				if a.Class == Unknown && m[1] == "aes" {
					a.Class, a.Family, a.Bits = Symmetric, "AES", size
				}
			} else if !plainWord.MatchString(word) {
				strange = true
			}
		}
	}
	a.suite = cipher
	// Behind a cipher, SHA is the check value of each record, which still holds.
	if oldHash != "" && !keyed && !cipher && a.Old == "" {
		a.Old, a.Broken = oldParts[oldHash].name, oldParts[oldHash].broken
	}
	if a.Class == Symmetric && (tls || strange) {
		a = Algorithm{Class: Unknown, Old: a.Old, Broken: a.Broken, suite: true} // a TLS 1.3 suite says nothing about its key exchange
	}
	if a.Class == Symmetric && a.Family == "AES" && a.Bits == 0 {
		a.Class = Unknown
	}
	if a.Class == Unknown && !cipher && !strange && !keyed && len(words) > 0 && (strings.HasPrefix(words[0], "sha") || strings.HasPrefix(words[0], "md")) {
		a.Class, a.Family = Hash, strings.ToUpper(words[0])
	}
	return a
}

// plainWord is a known word that changes nothing, such as a mode or a number.
var plainWord = regexp.MustCompile(`^(\d+|id|alg|gcm|ccm8?|cbc|ctr|cfb|ofb|xts|siv|wrap|kw|poly1305|sha\d+|shake\d+|md|pss|pkcs\d?|v\d+|nopadding|pkcs\d?padding|gex|cert|v01|v00|sk|ssh|webauthn|old|n|encrypt|null|etm|\d+bit|bit|ietf)$`)

// WeakSize says that the key is too small today, without a quantum computer.
// size is 0 when only the name is known.
func (a Algorithm) WeakSize(size int) bool {
	if size > 0 && size <= 256 && a.suite && a.Class == Classical {
		return false // the 128 in ECDHE-RSA-AES128 is the size of the cipher key
	}
	if size <= 0 {
		size = a.Bits
	}
	if size <= 0 {
		return false
	}
	switch a.Family {
	case "RSA", "DH", "DSA", "ElGamal":
		return size < 2048
	case "EC":
		return size < 256
	case "AES":
		return size < 128
	}
	return false // Ed25519 and X25519 have one size, which tools print as 253, 255 or 256
}
