package cryptoscan

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"strings"
)

// The functions here read the outside of a key: its kind, its size and whether
// a password locks it. Private numbers are stepped over and never copied.

// derNext returns the tag and the content of the first DER element, and the rest.
func derNext(b []byte) (tag byte, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	size, head := int(b[1]), 2
	if b[1]&0x80 != 0 {
		n := int(b[1] & 0x7f)
		if n == 0 || n > 3 || len(b) < 2+n {
			return 0, nil, nil, false
		}
		size, head = 0, 2+n
		for _, x := range b[2:head] {
			size = size<<8 | int(x)
		}
	}
	if len(b)-head < size {
		return 0, nil, nil, false
	}
	return b[0], b[head : head+size], b[head+size:], true
}

// intBits is the size of a positive DER INTEGER or SSH mpint.
func intBits(b []byte) int {
	b = bytes.TrimLeft(b, "\x00")
	if len(b) == 0 {
		return 0
	}
	bits := (len(b) - 1) * 8
	for x := b[0]; x > 0; x >>= 1 {
		bits++
	}
	return bits
}

// firstNumberBits is the size of the number after the version in the key forms
// of RSA (the modulus) and DSA (p). Both numbers are public.
func firstNumberBits(der []byte) int {
	tag, inside, _, ok := derNext(der)
	if !ok || tag != 0x30 {
		return 0
	}
	if tag, _, inside, ok = derNext(inside); !ok || tag != 0x02 {
		return 0
	}
	tag, number, _, ok := derNext(inside)
	if !ok || tag != 0x02 {
		return 0
	}
	return intBits(number)
}

func readAlgorithm(b []byte) (name string, bits int, rest []byte, ok bool) {
	var a pkix.AlgorithmIdentifier
	rest, err := asn1.Unmarshal(b, &a)
	if err != nil {
		return "", 0, nil, false
	}
	name, bits = keyAlgorithm(a)
	return name, bits, rest, true
}

// pkcs8 reads the outside of a PKCS#8 private key.
func pkcs8(der []byte) (name string, bits int, ok bool) {
	tag, inside, _, ok := derNext(der)
	if !ok || tag != 0x30 {
		return "", 0, false
	}
	if tag, _, inside, ok = derNext(inside); !ok || tag != 0x02 {
		return "", 0, false
	}
	name, bits, rest, ok := readAlgorithm(inside)
	if !ok {
		return "", 0, false
	}
	if tag, inside, _, ok = derNext(rest); !ok || tag != 0x04 {
		return "", 0, false
	}
	if name == "RSA" || name == "RSASSA-PSS" {
		bits = firstNumberBits(inside)
	}
	return name, bits, true
}

// sec1 reads the curve of an EC private key in its own form (RFC 5915).
func sec1(der []byte) (string, int) {
	_, inside, _, ok := derNext(der)
	for ok && len(inside) > 0 {
		var tag byte
		var content []byte
		if tag, content, inside, ok = derNext(inside); ok && tag == 0xa0 {
			var curve asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(content, &curve); err == nil {
				if c, known := curveBits[curve.String()]; known {
					return "EC " + c.name, c.bits
				}
			}
		}
	}
	return "EC", 0
}

func sshString(b []byte) (value, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	// #nosec G115 -- at least four bytes
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// sshPublic reads a public key in the form of SSH (RFC 4253, RFC 5656).
func sshPublic(blob []byte) (name string, bits int, ok bool) {
	kind, rest, ok := sshString(blob)
	if !ok || len(kind) > 100 || len(kind) == 0 {
		return "", 0, false
	}
	name = clipNames(string(kind))
	switch {
	case name == "ssh-rsa":
		if _, rest, ok = sshString(rest); !ok { // the exponent
			return "", 0, false
		}
		modulus, _, ok := sshString(rest)
		return "RSA", intBits(modulus), ok
	case name == "ssh-dss":
		p, _, ok := sshString(rest)
		return "DSA", intBits(p), ok
	case strings.Contains(name, "ed25519"):
		return "Ed25519", 256, true
	case strings.Contains(name, "nistp"):
		a := Read(name)
		return map[int]string{256: "EC P-256", 384: "EC P-384", 521: "EC P-521"}[a.Bits], a.Bits, a.Bits > 0
	}
	return name, 0, true
}

// opensshPrivate reads the open part of a private key in the form of OpenSSH.
func opensshPrivate(b []byte) (name string, bits int, locked string) {
	b, ok := bytes.CutPrefix(b, []byte("openssh-key-v1\x00"))
	if !ok {
		return "unknown", 0, NotKnown
	}
	cipher, b, ok := sshString(b)
	if !ok {
		return "unknown", 0, NotKnown
	}
	locked = "yes"
	if string(cipher) == "none" {
		locked = "no"
	}
	for range 2 { // the name and the options of the key derivation
		if _, b, ok = sshString(b); !ok {
			return "unknown", 0, locked
		}
	}
	if len(b) < 4 {
		return "unknown", 0, locked
	}
	public, _, ok := sshString(b[4:])
	if !ok {
		return "unknown", 0, locked
	}
	if name, bits, ok = sshPublic(public); !ok {
		return "unknown", 0, locked
	}
	return name, bits, locked
}

// keyBlock reads one PEM block that holds a key. ok is false for other blocks.
func keyBlock(block *pem.Block) (k Key, ok bool) {
	k = Key{Kind: "private", Format: "PEM", Algorithm: "unknown", Locked: "no"}
	if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
		k.Locked = "yes"
	}
	switch block.Type {
	case "PRIVATE KEY":
		if name, bits, ok := pkcs8(block.Bytes); ok {
			k.Algorithm, k.Bits = name, bits
		}
	case "ENCRYPTED PRIVATE KEY":
		k.Locked = "yes" // its kind is inside the locked part
	case "RSA PRIVATE KEY", "DSA PRIVATE KEY":
		k.Algorithm = block.Type[:3]
		if k.Locked == "no" {
			k.Bits = firstNumberBits(block.Bytes)
		}
	case "EC PRIVATE KEY":
		k.Algorithm = "EC"
		if k.Locked == "no" {
			k.Algorithm, k.Bits = sec1(block.Bytes)
		}
	case "OPENSSH PRIVATE KEY":
		k.Format = "OpenSSH"
		k.Algorithm, k.Bits, k.Locked = opensshPrivate(block.Bytes)
	case "PUBLIC KEY":
		k.Kind, k.Locked = "public", ""
		k.Algorithm, k.Bits = spkiKey(block.Bytes)
	case "RSA PUBLIC KEY":
		k.Kind, k.Locked, k.Algorithm = "public", "", "RSA"
		if _, inside, _, ok := derNext(block.Bytes); ok {
			_, modulus, _, _ := derNext(inside)
			k.Bits = intBits(modulus)
		}
	case "DH PARAMETERS", "X9.42 DH PARAMETERS":
		k.Kind, k.Locked, k.Algorithm = "parameters", "", "DH"
		if _, inside, _, ok := derNext(block.Bytes); ok {
			_, prime, _, _ := derNext(inside)
			k.Bits = intBits(prime)
		}
	default:
		return k, false
	}
	return k, true
}

func spkiKey(der []byte) (string, int) {
	tag, inside, _, ok := derNext(der)
	if !ok || tag != 0x30 {
		return "unknown", 0
	}
	name, bits, rest, ok := readAlgorithm(inside)
	if !ok {
		return "unknown", 0
	}
	if name == "RSA" || name == "RSASSA-PSS" {
		if tag, key, _, ok := derNext(rest); ok && tag == 0x03 && len(key) > 1 {
			if _, inside, _, ok := derNext(key[1:]); ok {
				_, modulus, _, _ := derNext(inside)
				bits = intBits(modulus)
			}
		}
	}
	return name, bits
}

// sshPublicLines reads .pub and authorized_keys files.
func sshPublicLines(data []byte) (keys []Key) {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(keys) >= 1000 {
			break
		}
		fields := bytes.Fields(line)
		for i, f := range fields {
			kind := string(f)
			if !strings.HasPrefix(kind, "ssh-") && !strings.HasPrefix(kind, "ecdsa-sha2-") && !strings.HasPrefix(kind, "sk-") || i+1 >= len(fields) {
				continue
			}
			blob, err := base64.StdEncoding.DecodeString(string(fields[i+1]))
			if err != nil {
				continue
			}
			if name, bits, ok := sshPublic(blob); ok {
				keys = append(keys, Key{Kind: "public", Format: "OpenSSH", Algorithm: name, Bits: bits})
			}
			break
		}
	}
	return keys
}
