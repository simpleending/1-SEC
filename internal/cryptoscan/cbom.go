package cryptoscan

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The parts of CycloneDX 1.6 that are written. The form is fixed by
// https://cyclonedx.org/schema/bom-1.6.schema.json.
type (
	bomProperty struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	bomPlace struct {
		Location string `json:"location"`
	}
	bomEvidence struct {
		Occurrences []bomPlace `json:"occurrences,omitempty"`
	}
	bomComponent struct {
		Type       string         `json:"type"`
		Ref        string         `json:"bom-ref,omitempty"`
		Name       string         `json:"name"`
		Version    string         `json:"version,omitempty"`
		Evidence   *bomEvidence   `json:"evidence,omitempty"`
		Crypto     *bomCrypto     `json:"cryptoProperties,omitempty"`
		Properties []*bomProperty `json:"properties,omitempty"`
	}
	bomCrypto struct {
		AssetType   string          `json:"assetType"`
		Algorithm   *bomAlgorithm   `json:"algorithmProperties,omitempty"`
		Certificate *bomCertificate `json:"certificateProperties,omitempty"`
		Material    *bomMaterial    `json:"relatedCryptoMaterialProperties,omitempty"`
		Protocol    *bomProtocol    `json:"protocolProperties,omitempty"`
	}
	bomAlgorithm struct {
		Primitive string   `json:"primitive"`
		Parameter string   `json:"parameterSetIdentifier,omitempty"`
		Curve     string   `json:"curve,omitempty"`
		Functions []string `json:"cryptoFunctions,omitempty"`
		Classical int      `json:"classicalSecurityLevel,omitempty"`
		Quantum   *int     `json:"nistQuantumSecurityLevel,omitempty"`
	}
	bomCertificate struct {
		Subject   string `json:"subjectName"`
		Issuer    string `json:"issuerName"`
		NotBefore string `json:"notValidBefore"`
		NotAfter  string `json:"notValidAfter"`
		Signature string `json:"signatureAlgorithmRef,omitempty"`
		Key       string `json:"subjectPublicKeyRef,omitempty"`
		Format    string `json:"certificateFormat"`
	}
	bomMaterial struct {
		Type      string `json:"type"`
		Algorithm string `json:"algorithmRef,omitempty"`
		Size      int    `json:"size,omitempty"`
		Format    string `json:"format,omitempty"`
	}
	bomSuite struct {
		Name       string   `json:"name"`
		Algorithms []string `json:"algorithms,omitempty"`
	}
	bomProtocol struct {
		Type    string     `json:"type"`
		Version string     `json:"version"`
		Suites  []bomSuite `json:"cipherSuites,omitempty"`
		Refs    []string   `json:"cryptoRefArray,omitempty"`
	}
)

const maxPlaces = 1000 // places kept for one algorithm

type bill struct {
	components []*bomComponent
	byRef      map[string]*bomComponent
	placesLost int
}

// Bill writes what the reports found as a CycloneDX 1.6 document. It holds what
// was seen, and names what was not looked at.
func Bill(reports []Report, version string, now time.Time) ([]byte, error) {
	b := &bill{byRef: map[string]*bomComponent{}}
	about := []*bomProperty{{"1sec:scope", "what this scan saw; other cryptography can be in use"}}
	for _, r := range reports {
		b.report(r)
		name := r.Kind + " " + r.Target
		about = append(about, &bomProperty{"1sec:looked_at", name})
		for _, gap := range r.Gaps {
			about = append(about, &bomProperty{"1sec:not_looked_at", name + ": " + gap})
		}
		for _, f := range r.Findings {
			if f.Status == NotKnown {
				about = append(about, &bomProperty{"1sec:unknown", name + ": " + f.Title + ": " + f.Detail})
			}
		}
	}
	if b.placesLost > 0 {
		about = append(about, &bomProperty{"1sec:places_left_out", strconv.Itoa(b.placesLost)})
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	components := b.components
	if components == nil {
		components = []*bomComponent{}
	}
	return json.MarshalIndent(map[string]any{
		"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		"metadata": map[string]any{
			"timestamp":  now.UTC().Format(time.RFC3339),
			"tools":      map[string]any{"components": []bomComponent{{Type: "application", Name: "1sec", Version: version}}},
			"properties": about,
		},
		"components": components,
	}, "", "  ")
}

func (b *bill) report(r Report) {
	var refs []string
	for _, a := range r.Algorithms {
		refs = append(refs, b.algorithm(a.Name, 0, a.Where))
	}
	for _, c := range r.Certificates {
		refs = append(refs, b.certificate(c))
	}
	for _, k := range r.Keys {
		b.key(k)
	}
	for _, p := range r.Protocols {
		out := &bomProtocol{Type: p.Type, Version: p.Version, Refs: unique(refs)}
		for _, name := range p.Ciphers {
			out.Suites = append(out.Suites, bomSuite{Name: name, Algorithms: []string{b.algorithm(name, 0, r.Target)}})
		}
		b.add(&bomComponent{Ref: "protocol/" + p.Type + "/" + p.Version + "/" + r.Target, Name: strings.ToUpper(p.Type) + " " + p.Version,
			Crypto: &bomCrypto{AssetType: "protocol", Protocol: out}}, r.Target)
	}
}

func unique(list []string) []string { return merge(nil, list) }

// add keeps one component for each reference, with every place it was seen.
func (b *bill) add(c *bomComponent, where string) string {
	old := b.byRef[c.Ref]
	if old == nil {
		c.Type = "cryptographic-asset"
		b.byRef[c.Ref], old = c, c
		b.components = append(b.components, c)
	}
	if where == "" {
		return c.Ref
	}
	if old.Evidence == nil {
		old.Evidence = &bomEvidence{}
	}
	for _, p := range old.Evidence.Occurrences {
		if p.Location == where {
			return c.Ref
		}
	}
	if len(old.Evidence.Occurrences) >= maxPlaces {
		b.placesLost++
		return c.Ref
	}
	old.Evidence.Occurrences = append(old.Evidence.Occurrences, bomPlace{where})
	return c.Ref
}

func (b *bill) algorithm(name string, bits int, where string) string {
	a := Read(name)
	a.suite = a.suite && (a.Class == Classical || strings.HasPrefix(name, "TLS_")) // not for one cipher alone
	if bits == 0 && a.Class == Classical && !a.suite {
		bits = a.Bits
	}
	out := &bomAlgorithm{Primitive: primitive(name, a)}
	shown := name
	switch {
	case a.Family == "RSA" && bits > 0 && !strings.Contains(name, strconv.Itoa(bits)):
		out.Parameter, shown = strconv.Itoa(bits), fmt.Sprintf("%s-%d", name, bits)
	case a.Class != Unknown && a.Class != Classical && a.Bits > 0:
		out.Parameter = strconv.Itoa(a.Bits)
	}
	if curve, ok := strings.CutPrefix(name, "EC "); ok {
		out.Curve = curve
	}
	if a.Exchange {
		out.Functions = append(out.Functions, "keyderive")
	}
	if a.Signs {
		out.Functions = append(out.Functions, "sign", "verify")
	}
	if out.Primitive == "ae" || out.Primitive == "block-cipher" || out.Primitive == "stream-cipher" {
		out.Functions = []string{"encrypt", "decrypt"}
	}
	out.Classical = classicalLevel(a, bits)
	if level, known := quantumLevel(a); known {
		out.Quantum = &level
	}
	return b.add(&bomComponent{Ref: "algorithm/" + shown, Name: shown, Crypto: &bomCrypto{AssetType: "algorithm", Algorithm: out}}, where)
}

func primitive(name string, a Algorithm) string {
	low := strings.ToLower(name)
	switch {
	case a.suite:
		return "other" // a suite is several algorithms
	case a.Class == Hybrid && a.Exchange || a.Class == OtherPQ:
		return "combiner"
	case a.Family == "ML-KEM":
		return "kem"
	case strings.Contains(low, "hmac") || strings.HasPrefix(low, "umac"):
		return "mac"
	case strings.Contains(low, "gcm") || strings.Contains(low, "poly1305") || strings.Contains(low, "ccm"):
		return "ae"
	case strings.Contains(low, "chacha20") || strings.Contains(low, "arcfour") || strings.Contains(low, "rc4"):
		return "stream-cipher"
	case a.Class == Symmetric || a.Old == "3DES" || a.Old == "DES" || a.Old == "Blowfish" || a.Old == "CAST5":
		return "block-cipher"
	case a.Signs && !a.Exchange:
		return "signature"
	case a.Exchange && !a.Signs:
		return "key-agree"
	case a.Family == "RSA" && !a.Exchange:
		return "signature"
	case a.Family == "RSA":
		return "pke"
	case a.Class == Hash:
		return "hash"
	case a.Class == Classical:
		return "other" // an EC key can sign and exchange
	}
	return "unknown"
}

// classicalLevel follows NIST SP 800-57 Part 1, table 2. 0 is left out.
func classicalLevel(a Algorithm, bits int) int {
	if a.Class != Classical || a.suite {
		return 0
	}
	switch a.Family {
	case "RSA", "DH", "DSA":
		for _, s := range [][2]int{{15360, 256}, {7680, 192}, {3072, 128}, {2048, 112}, {1024, 80}} {
			if bits >= s[0] {
				return s[1]
			}
		}
		return 0
	}
	if bits >= 512 {
		return 256
	}
	return bits / 2
}

// quantumLevel is the security category of NIST: 0 meets none. It is not known
// for suites, hashes inside other names, and schemes without a standard.
func quantumLevel(a Algorithm) (int, bool) {
	switch {
	case a.Class == Classical:
		return 0, true
	case a.Family == "ML-KEM":
		level, ok := map[int]int{512: 1, 768: 3, 1024: 5}[a.Bits]
		return level, ok
	case a.Family == "ML-DSA":
		level, ok := map[int]int{44: 2, 65: 3, 87: 5}[a.Bits]
		return level, ok
	case a.Family == "AES" && !a.suite:
		level, ok := map[int]int{128: 1, 192: 3, 256: 5}[a.Bits]
		return level, ok
	}
	return 0, false
}

func (b *bill) certificate(c Certificate) string {
	ref := "certificate/" + c.SHA256
	key := b.algorithm(c.KeyAlgorithm, c.KeyBits, c.Where)
	public := b.add(&bomComponent{Ref: "public-key/" + c.SHA256, Name: "public key of " + name(c.Subject),
		Crypto: &bomCrypto{AssetType: "related-crypto-material", Material: &bomMaterial{Type: "public-key", Algorithm: key, Size: c.KeyBits, Format: "X.509"}}}, c.Where)
	return b.add(&bomComponent{Ref: ref, Name: name(c.Subject),
		Crypto: &bomCrypto{AssetType: "certificate", Certificate: &bomCertificate{Subject: c.Subject, Issuer: c.Issuer,
			NotBefore: c.NotBefore.Format(time.RFC3339), NotAfter: c.NotAfter.Format(time.RFC3339),
			Signature: b.algorithm(c.Signature, 0, c.Where), Key: public, Format: "X.509"}},
		Properties: []*bomProperty{{"1sec:sha256", c.SHA256}, {"1sec:serial", c.Serial}, {"1sec:ca", strconv.FormatBool(c.CA)}}}, c.Where)
}

func name(s string) string {
	if s == "" {
		return "certificate without a name"
	}
	return s
}

func (b *bill) key(k Key) {
	kind, about := "other", []*bomProperty{}
	switch k.Kind {
	case "private":
		kind, about = "private-key", []*bomProperty{{"1sec:locked_with_password", k.Locked}}
		if k.Rights != "" {
			about = append(about, &bomProperty{"1sec:file_rights", k.Rights})
		}
		if k.Count > 1 {
			about = append(about, &bomProperty{"1sec:keys_in_store", strconv.Itoa(k.Count)})
		}
	case "public":
		kind = "public-key"
	}
	algorithm := ""
	if k.Algorithm != "unknown" {
		algorithm = b.algorithm(k.Algorithm, k.Bits, k.Where)
	}
	// The same file can hold several keys. Number them by what they are.
	sum := sha256.Sum256([]byte(k.Where + "\x00" + strconv.Itoa(len(b.components))))
	b.add(&bomComponent{Ref: kind + "/" + hex.EncodeToString(sum[:8]), Name: strings.ReplaceAll(kind, "-", " ") + " in " + k.Where, Properties: about,
		Crypto: &bomCrypto{AssetType: "related-crypto-material", Material: &bomMaterial{Type: kind, Algorithm: algorithm, Size: k.Bits, Format: k.Format}}}, k.Where)
}
