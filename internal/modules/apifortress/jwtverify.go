package apifortress

// Opt-in JWT signature and claim verification against a local JWKS file. No key
// is fetched over the network, and no token or claim value is reported.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxKeyFileBytes = 1 << 20
	maxTokenBytes   = 16 << 10
)

type jwtConfig struct {
	JWKSFile      string
	Issuer        string
	Audience      string
	RequireExpiry bool
	Leeway        time.Duration
}

type verifyKey struct {
	kid, alg string
	public   any // *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey or []byte
}

type tokenVerifier struct {
	cfg  jwtConfig
	keys []verifyKey
	now  func() time.Time
}

type tokenVerdict struct {
	verified  bool
	unchecked bool // not a JWT, so nothing was verified
	alertType string
	severity  core.Severity
	reason    string
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	K   string `json:"k"`
}

func newTokenVerifier(cfg jwtConfig) (*tokenVerifier, error) {
	f, err := os.Open(cfg.JWKSFile)
	if err != nil {
		return nil, fmt.Errorf("open JWKS file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read JWKS file: %w", err)
	}
	if len(data) > maxKeyFileBytes {
		return nil, fmt.Errorf("JWKS file is larger than %d bytes", maxKeyFileBytes)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		// The decoder error can quote key material, so it is not wrapped.
		return nil, errors.New("JWKS file is not valid JSON")
	}
	v := &tokenVerifier{cfg: cfg, now: time.Now}
	for i, key := range set.Keys {
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		public, err := key.publicKey()
		if err != nil {
			return nil, fmt.Errorf("JWKS key %d: %w", i, err)
		}
		v.keys = append(v.keys, verifyKey{kid: key.Kid, alg: key.Alg, public: public})
	}
	if len(v.keys) == 0 {
		return nil, errors.New("JWKS file contains no signing keys")
	}
	return v, nil
}

func b64(value string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
}

func (k jwk) publicKey() (any, error) {
	switch k.Kty {
	case "RSA":
		n, errN := b64(k.N)
		e, errE := b64(k.E)
		if errN != nil || errE != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("invalid RSA key")
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := int(new(big.Int).SetBytes(e).Int64())
		if modulus.BitLen() < 2048 || exponent < 3 {
			return nil, errors.New("RSA key is weaker than 2048 bits")
		}
		return &rsa.PublicKey{N: modulus, E: exponent}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, errors.New("unsupported EC curve")
		}
		x, errX := b64(k.X)
		y, errY := b64(k.Y)
		size := (curve.Params().BitSize + 7) / 8
		if errX != nil || errY != nil || len(x) != size || len(y) != size {
			return nil, errors.New("invalid EC key")
		}
		point := append(append([]byte{4}, x...), y...)
		public, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, errors.New("EC point is not on the curve")
		}
		return public, nil
	case "OKP":
		x, err := b64(k.X)
		if k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	case "oct":
		secret, err := b64(k.K)
		if err != nil || len(secret) < 32 {
			return nil, errors.New("shared secret is shorter than 32 bytes")
		}
		return secret, nil
	default:
		return nil, errors.New("unsupported key type")
	}
}

var hashes = map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}

// verifySignature ties each algorithm to one key type, so a public key can
// never be used as an HMAC secret.
func verifySignature(alg string, key any, signed, signature []byte) bool {
	if alg == "EdDSA" {
		public, ok := key.(ed25519.PublicKey)
		return ok && ed25519.Verify(public, signed, signature)
	}
	if len(alg) != 5 {
		return false
	}
	hash, known := hashes[alg[2:]]
	if !known {
		return false
	}
	switch public := key.(type) {
	case []byte:
		if alg[:2] != "HS" || len(public) < hash.Size() {
			return false
		}
		mac := hmac.New(hash.New, public)
		mac.Write(signed)
		return hmac.Equal(mac.Sum(nil), signature)
	case *rsa.PublicKey:
		h := hash.New()
		h.Write(signed)
		switch alg[:2] {
		case "RS":
			return rsa.VerifyPKCS1v15(public, hash, h.Sum(nil), signature) == nil
		case "PS":
			return rsa.VerifyPSS(public, hash, h.Sum(nil), signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *ecdsa.PublicKey:
		curveHash := map[int]string{256: "ES256", 384: "ES384", 521: "ES512"}
		size := (public.Curve.Params().BitSize + 7) / 8
		if alg != curveHash[public.Curve.Params().BitSize] || len(signature) != 2*size {
			return false
		}
		h := hash.New()
		h.Write(signed)
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		return ecdsa.Verify(public, h.Sum(nil), r, s)
	}
	return false
}

var jwtShape = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

func forged(severity core.Severity, reason string) tokenVerdict {
	return tokenVerdict{alertType: "jwt_signature_invalid", severity: severity, reason: reason}
}

func badClaim(reason string) tokenVerdict {
	return tokenVerdict{alertType: "jwt_claims_invalid", severity: core.SeverityMedium, reason: reason}
}

func (v *tokenVerifier) verify(token string) tokenVerdict {
	if len(token) > maxTokenBytes || !jwtShape.MatchString(token) {
		return tokenVerdict{unchecked: true}
	}
	parts := strings.Split(token, ".")
	headerBytes, err := b64(parts[0])
	if err != nil {
		return tokenVerdict{unchecked: true}
	}
	var header struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if json.Unmarshal(headerBytes, &header) != nil || header.Alg == "" {
		return tokenVerdict{unchecked: true}
	}
	if strings.EqualFold(header.Alg, "none") || parts[2] == "" {
		return forged(core.SeverityCritical, "token is unsigned")
	}
	if len(header.Crit) > 0 {
		return forged(core.SeverityHigh, "token requires an unsupported critical header")
	}
	signature, err := b64(parts[2])
	if err != nil {
		return forged(core.SeverityHigh, "signature is not valid base64url")
	}
	signed := []byte(parts[0] + "." + parts[1])
	candidates, matched := 0, false
	for _, key := range v.keys {
		if (header.Kid != "" && key.kid != "" && key.kid != header.Kid) || (key.alg != "" && key.alg != header.Alg) {
			continue
		}
		candidates++
		if verifySignature(header.Alg, key.public, signed, signature) {
			matched = true
			break
		}
	}
	if candidates == 0 {
		return forged(core.SeverityHigh, "no trusted key matches the token's key id and algorithm")
	}
	if !matched {
		return forged(core.SeverityHigh, "signature does not verify against any trusted key")
	}
	return v.claims(parts[1])
}

func (v *tokenVerifier) claims(encoded string) tokenVerdict {
	payload, err := b64(encoded)
	if err != nil {
		return badClaim("payload is not valid base64url")
	}
	value, duplicate, err := decodeStrictJSON(payload)
	claims, ok := value.(map[string]any)
	if err != nil || !ok {
		return badClaim("payload is not a JSON object")
	}
	if duplicate {
		return badClaim("payload repeats a claim")
	}
	now := float64(v.now().Unix())
	leeway := v.cfg.Leeway.Seconds()
	date := func(name string) (float64, bool, bool) {
		raw, present := claims[name]
		if !present {
			return 0, false, true
		}
		number, isNumber := raw.(json.Number)
		if !isNumber {
			return 0, true, false
		}
		f, err := number.Float64()
		return f, true, err == nil
	}
	exp, hasExp, ok := date("exp")
	switch {
	case !ok:
		return badClaim("exp is not a number")
	case !hasExp && v.cfg.RequireExpiry:
		return badClaim("token has no expiry")
	case hasExp && now-leeway >= exp:
		return badClaim("token has expired")
	}
	if nbf, has, ok := date("nbf"); !ok || (has && now+leeway < nbf) {
		return badClaim("token is not valid yet")
	}
	if v.cfg.Issuer != "" {
		if issuer, _ := claims["iss"].(string); issuer != v.cfg.Issuer {
			return badClaim("issuer is not the trusted issuer")
		}
	}
	if v.cfg.Audience != "" {
		found := false
		switch audience := claims["aud"].(type) {
		case string:
			found = audience == v.cfg.Audience
		case []any:
			for _, entry := range audience {
				name, _ := entry.(string)
				found = found || name == v.cfg.Audience
			}
		}
		if !found {
			return badClaim("token was not issued for this audience")
		}
	}
	return tokenVerdict{verified: true}
}
