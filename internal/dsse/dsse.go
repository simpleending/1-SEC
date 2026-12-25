// Package dsse verifies Dead Simple Signing Envelopes against public keys an
// operator keeps on disk. It never signs, fetches keys, or uses a network.
// Keyless Sigstore signatures (Fulcio certificates, Rekor entries) are not
// supported.
package dsse

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

const (
	MaxEnvelopeBytes = 4 << 20
	maxKeyFileBytes  = 1 << 20
	maxKeys          = 64
	maxSignatures    = 16
)

var (
	// ErrMalformed: the input is not a readable envelope.
	ErrMalformed = errors.New("not a valid DSSE envelope")
	// ErrUnsigned: the envelope is readable but carries no signature.
	ErrUnsigned = errors.New("the DSSE envelope carries no signature")
	// ErrSignature: no signature was made by a configured key.
	ErrSignature = errors.New("no signature matches a configured public key")
)

// Envelope is an unverified envelope. Payload must not be trusted until Verify
// returns nil.
type Envelope struct {
	PayloadType string
	Payload     []byte
	signatures  [][]byte
}

// ReadFile reads a regular file of at most limit bytes.
func ReadFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// LoadKeys reads every PEM public key in the named files. Any unusable block is
// an error, so a mistyped key file is never silently ignored.
func LoadKeys(paths []string) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	for _, path := range paths {
		rest, err := ReadFile(path, maxKeyFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read public key file: %w", err)
		}
		found := 0
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			key, err := parseKey(block)
			if err != nil {
				return nil, fmt.Errorf("public key file %s: %w", path, err)
			}
			found++
			if keys = append(keys, key); len(keys) > maxKeys {
				return nil, fmt.Errorf("more than %d public keys configured", maxKeys)
			}
		}
		if found == 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("public key file %s is not a clean list of PEM public keys", path)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("no public key configured")
	}
	return keys, nil
}

func parseKey(block *pem.Block) (crypto.PublicKey, error) {
	if block.Type != "PUBLIC KEY" {
		return nil, errors.New("only PUBLIC KEY blocks are accepted")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("unreadable public key")
	}
	switch k := key.(type) {
	case ed25519.PublicKey:
		return k, nil
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() {
			return k, nil
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 {
			return k, nil
		}
	}
	return nil, errors.New("supported keys are ECDSA P-256 or P-384, Ed25519, and RSA of at least 2048 bits")
}

// PAE is the DSSE v1 pre-authentication encoding, the exact bytes that are signed.
func PAE(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+len(payloadType)+40)
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	return append(out, payload...)
}

func decodeBase64(s string) ([]byte, error) {
	// The DSSE specification lets a producer use either alphabet.
	if data, err := base64.StdEncoding.DecodeString(s); err == nil {
		return data, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func Parse(data []byte) (*Envelope, error) {
	if len(data) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrMalformed, MaxEnvelopeBytes)
	}
	var raw struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	if json.Unmarshal(data, &raw) != nil || raw.PayloadType == "" || raw.Payload == "" {
		return nil, ErrMalformed
	}
	if len(raw.Signatures) > maxSignatures {
		return nil, fmt.Errorf("%w: more than %d signatures", ErrMalformed, maxSignatures)
	}
	e := &Envelope{PayloadType: raw.PayloadType}
	var err error
	if e.Payload, err = decodeBase64(raw.Payload); err != nil {
		return nil, ErrMalformed
	}
	for _, s := range raw.Signatures {
		sig, err := decodeBase64(s.Sig)
		if err != nil || len(sig) == 0 {
			return nil, ErrMalformed
		}
		e.signatures = append(e.signatures, sig)
	}
	return e, nil
}

// Verify succeeds when at least one signature was made by one of keys. The
// envelope's key IDs are unauthenticated hints, so they are not consulted.
func (e *Envelope) Verify(keys []crypto.PublicKey) error {
	if len(e.signatures) == 0 {
		return ErrUnsigned
	}
	signed := PAE(e.PayloadType, e.Payload)
	sum256, sum384 := sha256.Sum256(signed), sha512.Sum384(signed)
	for _, sig := range e.signatures {
		for _, key := range keys {
			ok := false
			switch k := key.(type) {
			case ed25519.PublicKey:
				ok = ed25519.Verify(k, signed, sig)
			case *ecdsa.PublicKey:
				if k.Curve == elliptic.P384() {
					ok = ecdsa.VerifyASN1(k, sum384[:], sig)
				} else {
					ok = ecdsa.VerifyASN1(k, sum256[:], sig)
				}
			case *rsa.PublicKey:
				ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum256[:], sig) == nil ||
					rsa.VerifyPSS(k, crypto.SHA256, sum256[:], sig, nil) == nil
			}
			if ok {
				return nil
			}
		}
	}
	return ErrSignature
}
