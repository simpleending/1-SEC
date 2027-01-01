package cryptoscan

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

// keyStore is what the outside of a key store shows. No password is tried, not
// even an empty one, and no private key is opened.
type keyStore struct {
	format string
	certs  [][]byte // DER
	locked int      // private and secret keys behind a password
	open   []Key    // private keys that no password protects
	missed string   // what was not read, and why
}

const (
	jksMagic   = 0xFEEDFEED
	jceksMagic = 0xCECECECE
)

// isKeyStore goes by the name, and for the stores of Java also by the content.
func isKeyStore(name string, data []byte) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".p12", ".pfx", ".jks", ".keystore", ".truststore", ".bcfks", ".jceks":
		return true
	}
	if len(data) < 4 {
		return false
	}
	magic := binary.BigEndian.Uint32(data)
	return magic == jksMagic || magic == jceksMagic || strings.EqualFold(filepath.Base(name), "cacerts")
}

// readKeyStore gives false for a form that is not known, such as BCFKS.
func readKeyStore(data []byte) (keyStore, bool) {
	if len(data) >= 12 {
		switch binary.BigEndian.Uint32(data) {
		case jksMagic:
			return javaStore("JKS", data[4:]), true
		case jceksMagic:
			return javaStore("JCEKS", data[4:]), true
		}
	}
	return pkcs12Store(data)
}

// storeReader takes the fields of a Java store one after the other. After the
// first one that is cut off it gives only empty ones.
type storeReader struct {
	b   []byte
	bad bool
}

func (r *storeReader) take(n uint32) []byte {
	if r.bad || uint64(n) > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *storeReader) number() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *storeReader) text() {
	if b := r.take(2); b != nil {
		r.take(uint32(binary.BigEndian.Uint16(b)))
	}
}

// javaStore reads what "keytool -list" shows. The certificates stand open in
// the file; the password only protects the keys and a checksum at the end.
func javaStore(format string, b []byte) keyStore {
	st, r := keyStore{format: format}, &storeReader{b: b}
	version, count := r.number(), r.number()
	if version != 1 && version != 2 {
		st.missed = "its version is not known"
		return st
	}
	certificate := func() {
		if version == 2 {
			r.text() // the kind, "X.509"
		}
		if der := r.take(r.number()); len(der) > 0 {
			st.certs = append(st.certs, der)
		}
	}
	for i := uint32(0); i < count && !r.bad; i++ {
		kind := r.number()
		r.text()  // the name of the entry
		r.take(8) // the date
		switch {
		case r.bad:
		case kind == 1:
			r.take(r.number()) // the locked key
			st.locked++
			for left := r.number(); left > 0 && !r.bad; left-- {
				certificate()
			}
		case kind == 2:
			certificate()
		case kind == 3: // a secret key, as an object of Java without a length
			st.locked++
			if i+1 < count {
				st.missed = fmt.Sprintf("%d entries stand behind a secret key, where they cannot be found", count-i-1)
			}
			return st
		default:
			r.bad = true
		}
	}
	if r.bad {
		st.missed = "it is damaged"
	}
	return st
}

// The object identifiers of PKCS#12 (RFC 7292), as they stand in the file.
var (
	pkcs7     = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07}             // and 1 data, 3 enveloped, 6 encrypted
	pkcs12Bag = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01} // and the kind of the bag
	x509Kind  = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01}
)

// derTyped reads SEQUENCE { identifier, [0] value, ... }.
func derTyped(b []byte) (id, value, rest []byte, ok bool) {
	tag, inside, rest, ok := derNext(b)
	if !ok || tag != 0x30 {
		return nil, nil, nil, false
	}
	if tag, id, inside, ok = derNext(inside); !ok || tag != 0x06 {
		return nil, nil, nil, false
	}
	if tag, value, _, ok = derNext(inside); !ok || tag != 0xa0 {
		return nil, nil, nil, false
	}
	return id, value, rest, true
}

// octets gives the content of an OCTET STRING.
func octets(b []byte) ([]byte, bool) {
	tag, inside, _, ok := derNext(b)
	return inside, ok && tag == 0x04
}

func kindOf(id, prefix []byte) byte {
	if rest, ok := bytes.CutPrefix(id, prefix); ok && len(rest) == 1 {
		return rest[0]
	}
	return 0
}

func pkcs12Store(data []byte) (st keyStore, ok bool) {
	st.format = "PKCS#12"
	tag, inside, _, ok := derNext(data)
	if !ok || tag != 0x30 {
		return st, false
	}
	tag, version, inside, ok := derNext(inside)
	if !ok || tag != 0x02 || len(version) != 1 || version[0] != 3 {
		return st, false
	}
	const odd = "a part of it is damaged or has an unusual form"
	id, value, _, ok := derTyped(inside)
	if !ok {
		return st, false
	}
	parts, ok := octets(value)
	if kindOf(id, pkcs7) != 1 || !ok {
		st.missed = odd
		return st, true
	}
	if tag, parts, _, ok = derNext(parts); !ok || tag != 0x30 {
		st.missed = odd
		return st, true
	}
	secured := false
	for len(parts) > 0 {
		if id, value, parts, ok = derTyped(parts); !ok {
			st.missed = odd
			return st, true
		}
		switch kindOf(id, pkcs7) {
		case 1:
			if bags, ok := octets(value); !ok || !st.bags(bags, 0) {
				st.missed = odd
			}
		case 3, 6:
			secured = true // usually the certificates
		default:
			st.missed = odd
		}
	}
	if secured {
		st.missed = cmp.Or(st.missed, "a part with certificates needs a password")
	}
	return st, true
}

// bags reads one open part of the file.
func (st *keyStore) bags(b []byte, depth int) bool {
	tag, list, _, ok := derNext(b)
	if !ok || tag != 0x30 || depth > 4 {
		return false
	}
	for len(list) > 0 {
		var id, value []byte
		if id, value, list, ok = derTyped(list); !ok {
			return false
		}
		switch kindOf(id, pkcs12Bag) {
		case 1: // a key without a password
			k := Key{Kind: "private", Format: st.format, Algorithm: "unknown", Locked: "no"}
			if name, bits, ok := pkcs8(value); ok {
				k.Algorithm, k.Bits = name, bits
			}
			st.open = append(st.open, k)
		case 2, 5: // a key behind a password, a secret
			st.locked++
		case 3:
			kind, cert, _, ok := derTyped(value)
			if !ok {
				return false
			}
			if der, ok := octets(cert); ok && bytes.Equal(kind, x509Kind) {
				st.certs = append(st.certs, der)
			}
		case 6:
			if !st.bags(value, depth+1) {
				return false
			}
		}
	}
	return true
}

func (s *fileScan) store(name string, info fs.FileInfo, data []byte) {
	st, ok := readKeyStore(data)
	if !ok {
		s.missed = append(s.missed, name+" (its form is not known)")
		return
	}
	s.stores++
	var certs []Certificate
	for _, der := range st.certs {
		if c, err := x509.ParseCertificate(der); err == nil {
			certs = append(certs, describe(c, name))
		} else {
			st.missed = cmp.Or(st.missed, "a certificate in it cannot be read")
		}
	}
	s.certificates(certs, name)
	for _, k := range st.open {
		s.key(k, name, info)
	}
	if st.locked > 0 {
		s.key(Key{Kind: "private", Format: st.format, Algorithm: "unknown", Locked: "yes", Count: st.locked}, name, info)
	}
	s.storeKeys += st.locked + len(st.open)
	if st.missed != "" {
		s.missed = append(s.missed, name+" ("+st.missed+")")
	}
}
