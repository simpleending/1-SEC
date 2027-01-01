package deepfake

// Opt-in verification of C2PA Content Credentials embedded in supplied images,
// recordings and videos. It checks the active manifest: the claim signature, the hash of
// every assertion, the hash of the image bytes, and the signer's certificate
// against operator trust anchors. It does not check certificate revocation,
// trusted time-stamps, or the manifests of earlier versions (ingredients).

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxTrustAnchorBytes  = 4 << 20
	maxCredentialCerts   = 10
	maxCredentialRSABits = 8192
	maxCredentialMedia   = 8 << 20
	maxCredentialFrames  = 8
	maxHashExclusions    = 64
)

type credentialOutcome int

const (
	credentialNone credentialOutcome = iota // absence is not evidence of anything
	credentialTrusted
	credentialUntrusted
	credentialTampered
	credentialMalformed
	credentialUnsupported
	credentialOutcomes
)

type credentialResult struct {
	outcome credentialOutcome
	detail  string
	signer  string
	says    declaration
}

type credentialChecker struct {
	anchors *x509.CertPool
	now     func() time.Time
	counts  [credentialOutcomes]atomic.Int64
}

// ContentCredentialStats counts supplied images by outcome.
type ContentCredentialStats struct {
	Enabled                                                    bool
	None, Trusted, Untrusted, Tampered, Malformed, Unsupported int64
}

func (s *Shield) ContentCredentialStats() ContentCredentialStats {
	if s.credentials == nil {
		return ContentCredentialStats{}
	}
	c := &s.credentials.counts
	return ContentCredentialStats{true, c[credentialNone].Load(), c[credentialTrusted].Load(), c[credentialUntrusted].Load(),
		c[credentialTampered].Load(), c[credentialMalformed].Load(), c[credentialUnsupported].Load()}
}

func newCredentialChecker(settings map[string]interface{}) (*credentialChecker, error) {
	raw, configured := settings["content_credentials"]
	if !configured {
		return nil, nil
	}
	block, _ := raw.(map[string]interface{})
	path, _ := block["trust_anchors"].(string)
	if path == "" || len(block) != 1 {
		return nil, errors.New("content_credentials must be a settings block with only trust_anchors, the path of a PEM certificate file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open content_credentials.trust_anchors: %w", err)
	}
	defer f.Close()
	rest, err := io.ReadAll(io.LimitReader(f, maxTrustAnchorBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read content_credentials.trust_anchors: %w", err)
	}
	if len(rest) > maxTrustAnchorBytes {
		return nil, fmt.Errorf("content_credentials.trust_anchors is larger than %d bytes", maxTrustAnchorBytes)
	}
	c := &credentialChecker{anchors: x509.NewCertPool(), now: time.Now}
	found := 0
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil {
			return nil, errors.New("content_credentials.trust_anchors has an entry that is not a readable certificate")
		}
		c.anchors.AddCert(cert)
		found++
	}
	if found == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("content_credentials.trust_anchors is not a clean list of PEM certificates")
	}
	return c, nil
}

func (c *credentialChecker) check(raw []byte) credentialResult {
	result, err := c.verify(raw)
	switch {
	case errors.Is(err, errCredentialUnsupported):
		return credentialResult{outcome: credentialUnsupported, detail: err.Error(), says: result.says}
	case err != nil:
		return credentialResult{outcome: credentialMalformed, detail: err.Error()}
	}
	return result
}

func tampered(why string) (credentialResult, error) {
	return credentialResult{outcome: credentialTampered, detail: why}, nil
}

func (c *credentialChecker) verify(raw []byte) (credentialResult, error) {
	store, err := findStore(raw)
	if err != nil || store == nil {
		return credentialResult{}, err
	}
	_, contents, _, err := readBox(store.data)
	if err != nil {
		return credentialResult{}, err
	}
	budget := maxJUMBFBoxes
	root, err := parseJUMBF(contents, 0, &budget)
	if err != nil {
		return credentialResult{}, err
	}
	if len(root.children) == 0 {
		return credentialResult{}, malformed("the manifest store is empty")
	}
	manifest := root.children[len(root.children)-1] // the last manifest is the active one
	switch manifest.kind {
	case "c2ma":
	case "c2um", "c2cm":
		return credentialResult{}, unsupported("update or compressed manifest")
	default:
		return credentialResult{}, malformed("the active manifest has an unknown type")
	}
	parts := map[string]*jumbfBox{}
	for _, child := range manifest.children {
		if parts[child.kind] != nil && child.kind != "" {
			return credentialResult{}, malformed("the manifest repeats a part")
		}
		parts[child.kind] = child
	}
	assertions, claimBox, signatureBox := parts["c2as"], parts["c2cl"], parts["c2cs"]
	if assertions == nil || claimBox == nil || signatureBox == nil || assertions.label != "c2pa.assertions" || signatureBox.label != "c2pa.signature" {
		return credentialResult{}, malformed("the manifest has no claim, signature or assertions")
	}
	claimBytes, err := claimBox.cbor()
	if err != nil {
		return credentialResult{}, err
	}
	signature, err := signatureBox.cbor()
	if err != nil {
		return credentialResult{}, err
	}
	chain, ok, err := verifyCOSE(signature, claimBytes)
	if err != nil {
		return credentialResult{}, err
	}
	if !ok {
		return tampered("the signature does not match the credential")
	}

	// From here the claim is what the signer signed.
	decoded, err := decodeCBOR(claimBytes)
	if err != nil {
		return credentialResult{}, err
	}
	claim, _ := decoded.(map[any]any)
	if claim == nil {
		return credentialResult{}, malformed("the claim is not a map")
	}
	if ref, _ := claim["signature"].(string); localPath(ref, manifest.label) != "c2pa.signature" {
		return credentialResult{}, malformed("the claim does not name its own signature")
	}
	claimAlg, _ := claim["alg"].(string)
	var says declaration
	bound, binding, problem, err := checkAssertions(claimBox.label, claim, claimAlg, manifest.label, assertions, &says)
	says.readHistory(root.children[:len(root.children)-1])
	if err == nil && problem == "" {
		switch {
		case store.loose:
			err = unsupported("the signature holds, but the content hash of this file type is not checked, so the credential may belong to another file")
		case store.bmff != (bound != "c2pa.hash.data"):
			err = unsupported("a content hash that does not fit the file type")
		case store.bmff:
			problem, err = checkBMFFHash(bound, binding, claimAlg, raw)
		default:
			problem, err = checkDataHash(binding, claimAlg, raw, store)
		}
	}
	if err != nil {
		return credentialResult{says: says}, err
	}
	if problem != "" {
		return tampered(problem)
	}

	leaf := chain[0]
	result := credentialResult{outcome: credentialTrusted, signer: leaf.Subject.CommonName, says: says}
	if len(leaf.Subject.Organization) > 0 {
		result.signer = leaf.Subject.Organization[0]
	}
	if why := c.distrust(chain); why != "" {
		result.outcome, result.detail = credentialUntrusted, why
	}
	return result, nil
}

// localPath resolves a JUMBF URI within one manifest, or returns "".
func localPath(uri, manifest string) string {
	path, ok := strings.CutPrefix(uri, "self#jumbf=")
	if !ok {
		return ""
	}
	if strings.HasPrefix(path, "/") {
		path, ok = strings.CutPrefix(path, "/c2pa/"+manifest+"/")
		if !ok {
			return ""
		}
	}
	return path
}

func newHash(name string) (hash.Hash, error) {
	switch name {
	case "sha256":
		return sha256.New(), nil
	case "sha384":
		return sha512.New384(), nil
	case "sha512":
		return sha512.New(), nil
	}
	return nil, unsupported("hash algorithm is missing or unknown")
}

// checkAssertions confirms that the signed claim and the assertion store agree
// exactly, and returns the content hash assertion with its label. It notes what
// the signed assertions say about the making.
func checkAssertions(claimLabel string, claim map[any]any, claimAlg, manifest string, store *jumbfBox, says *declaration) (bound string, binding map[any]any, problem string, err error) {
	lists := []string{"assertions"}
	switch claimLabel {
	case "c2pa.claim":
	case "c2pa.claim.v2":
		lists = []string{"created_assertions", "gathered_assertions"}
	default:
		return "", nil, "", unsupported("claim version")
	}
	stored := map[string]*jumbfBox{}
	for _, box := range store.children {
		stored[box.label] = box
	}
	bindings, otherBindings := 0, 0
	for _, name := range lists {
		raw, present := claim[name]
		if !present {
			continue
		}
		refs, ok := raw.([]any)
		if !ok {
			return "", nil, "", malformed("the claim's assertion list is not readable")
		}
		for _, entry := range refs {
			ref, _ := entry.(map[any]any)
			uri, _ := ref["url"].(string)
			want, _ := ref["hash"].([]byte)
			label, ok := strings.CutPrefix(localPath(uri, manifest), "c2pa.assertions/")
			if !ok || len(want) == 0 {
				return "", nil, "", malformed("the claim has an assertion reference outside its own manifest")
			}
			alg := claimAlg
			if own, present := ref["alg"].(string); present {
				alg = own
			}
			h, err := newHash(alg)
			if err != nil {
				return "", nil, "", err
			}
			box := stored[label]
			if box == nil {
				return "", nil, "a signed assertion is missing or listed twice", nil
			}
			delete(stored, label)
			h.Write(box.contents)
			if !bytes.Equal(h.Sum(nil), want) {
				return "", nil, "a signed assertion was changed", nil
			}
			switch base := assertionLabel(label); {
			case isActions(base):
				says.readActions(box)
			case (base == "c2pa.hash.data" || base == "c2pa.hash.bmff" || base == "c2pa.hash.bmff.v2" || base == "c2pa.hash.bmff.v3") && name != "gathered_assertions":
				bindings++
				bound = base
				data, err := box.cbor()
				if err != nil {
					return "", nil, "", err
				}
				value, err := decodeCBOR(data)
				if err != nil {
					return "", nil, "", err
				}
				binding, _ = value.(map[any]any)
			case strings.HasPrefix(base, "c2pa.hash."):
				otherBindings++
			}
		}
	}
	switch {
	case len(stored) > 0:
		return "", nil, "the credential contains an assertion that was not signed", nil
	case otherBindings > 0:
		return "", nil, "", unsupported("content binding other than a single c2pa.hash.data or c2pa.hash.bmff")
	case bindings != 1 || binding == nil:
		return "", nil, "", malformed("the credential must have exactly one content hash")
	}
	return bound, binding, "", nil
}

// checkDataHash compares the image with the signed content hash. The signer may
// leave bytes out of the hash only inside the manifest store itself; anything
// else would let unsigned image data pass as signed.
func checkDataHash(binding map[any]any, claimAlg string, raw []byte, store *embeddedStore) (problem string, err error) {
	alg := claimAlg
	if own, present := binding["alg"].(string); present {
		alg = own
	}
	h, err := newHash(alg)
	if err != nil {
		return "", err
	}
	want, _ := binding["hash"].([]byte)
	var exclusions []any
	if value, present := binding["exclusions"]; present && value != nil {
		var ok bool
		if exclusions, ok = value.([]any); !ok || len(exclusions) > maxHashExclusions {
			return "", malformed("the content hash exclusions are not readable")
		}
	}
	pos := 0
	for _, entry := range exclusions {
		row, _ := entry.(map[any]any)
		start, okStart := row["start"].(int64)
		length, okLength := row["length"].(int64)
		if !okStart || !okLength || start < 0 || length < 0 {
			return "", malformed("the content hash exclusions are not readable")
		}
		if start < int64(store.start) || start > int64(store.end) || length > int64(store.end)-start {
			return "the content hash leaves out bytes that are not part of the credential, so the image is not proven intact", nil
		}
		if start < int64(pos) {
			return "", malformed("the content hash exclusions overlap or are out of order")
		}
		h.Write(raw[pos:start])
		pos = int(start + length)
	}
	h.Write(raw[pos:])
	if !bytes.Equal(h.Sum(nil), want) {
		return "the image bytes changed after signing", nil
	}
	return "", nil
}

var coseHashes = map[int64]crypto.Hash{
	-7: crypto.SHA256, -35: crypto.SHA384, -36: crypto.SHA512, // ES256, ES384, ES512
	-37: crypto.SHA256, -38: crypto.SHA384, -39: crypto.SHA512, // PS256, PS384, PS512
	-8: 0, // EdDSA hashes internally
}

// sigStructure is the COSE Signature1 input for a detached payload. Lengths use
// their shortest form, as COSE requires.
func sigStructure(protected, payload []byte) []byte {
	out := append([]byte{0x84, 0x6A}, "Signature1"...)
	for _, part := range [][]byte{protected, nil, payload} {
		switch n := len(part); {
		case n < 24:
			out = append(out, 0x40|byte(n))
		case n < 1<<8:
			out = append(out, 0x58, byte(n))
		case n < 1<<16:
			// #nosec G115 -- n is below 1<<16 here.
			out = append(out, 0x59, byte(n>>8), byte(n))
		default:
			// #nosec G115 -- the parts come from one inspected file, far below 4 GiB.
			out = binary.BigEndian.AppendUint32(append(out, 0x5A), uint32(n))
		}
		out = append(out, part...)
	}
	return out
}

// verifyCOSE checks a detached COSE_Sign1 signature with the certificate it
// carries. Whether that certificate is trusted is a separate question.
func verifyCOSE(data, payload []byte) (chain []*x509.Certificate, ok bool, err error) {
	value, err := decodeCBOR(data)
	if err != nil {
		return nil, false, err
	}
	if tag, tagged := value.(cborTag); tagged {
		if tag.number != 18 {
			return nil, false, malformed("the signature is not COSE_Sign1")
		}
		value = tag.value
	}
	parts, _ := value.([]any)
	if len(parts) != 4 || parts[2] != nil {
		return nil, false, malformed("the signature is not a detached COSE_Sign1")
	}
	protected, okProtected := parts[0].([]byte)
	loose, okLoose := parts[1].(map[any]any)
	signature, okSignature := parts[3].([]byte)
	if !okProtected || !okLoose || !okSignature {
		return nil, false, malformed("the signature is not a detached COSE_Sign1")
	}
	value, err = decodeCBOR(protected)
	if err != nil {
		return nil, false, err
	}
	header, _ := value.(map[any]any)
	alg, okAlg := header[int64(1)].(int64)
	if !okAlg {
		return nil, false, malformed("the signature names no algorithm")
	}
	digest, known := coseHashes[alg]
	if !known {
		return nil, false, unsupported("signature algorithm")
	}
	if _, critical := header[int64(2)]; critical {
		return nil, false, unsupported("critical signature header")
	}

	var found []any
	for _, source := range []map[any]any{header, loose} {
		for _, key := range []any{int64(33), "x5chain"} {
			if value, present := source[key]; present {
				found = append(found, value)
			}
		}
	}
	if len(found) != 1 {
		return nil, false, malformed("the signature must carry exactly one certificate chain")
	}
	certs, isList := found[0].([]any)
	if !isList {
		certs = found
	}
	if len(certs) == 0 || len(certs) > maxCredentialCerts {
		return nil, false, malformed("the certificate chain is empty or too long")
	}
	for _, entry := range certs {
		der, _ := entry.([]byte)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, false, malformed("a signer certificate is not readable")
		}
		// Checking a signature gets much slower as the key grows, and this chain
		// is not trusted yet.
		if key, isRSA := cert.PublicKey.(*rsa.PublicKey); isRSA && key.N.BitLen() > maxCredentialRSABits {
			return nil, false, unsupported("certificate key size")
		}
		chain = append(chain, cert)
	}

	signed := sigStructure(protected, payload)
	sum := signed
	if digest != 0 {
		h := digest.New()
		h.Write(signed)
		sum = h.Sum(nil)
	}
	mismatch := malformed("the signature algorithm does not fit the signer's key")
	switch key := chain[0].PublicKey.(type) {
	case *ecdsa.PublicKey:
		size := (key.Curve.Params().BitSize + 7) / 8
		if alg != -7 && alg != -35 && alg != -36 {
			return nil, false, mismatch
		}
		if size < 32 {
			return nil, false, unsupported("signer key type")
		}
		if len(signature) != 2*size {
			return chain, false, nil
		}
		r, s := new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])
		return chain, ecdsa.Verify(key, sum, r, s), nil
	case *rsa.PublicKey:
		if alg != -37 && alg != -38 && alg != -39 {
			return nil, false, mismatch
		}
		if key.N.BitLen() < 2048 {
			return nil, false, unsupported("signer key size")
		}
		return chain, rsa.VerifyPSS(key, digest, sum, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil, nil
	case ed25519.PublicKey:
		if alg != -8 {
			return nil, false, mismatch
		}
		return chain, ed25519.Verify(key, signed, signature), nil
	}
	return nil, false, unsupported("signer key type")
}

// Key purposes that C2PA accepts for signing content.
var signingPurposes = []asn1.ObjectIdentifier{
	{1, 3, 6, 1, 5, 5, 7, 3, 4},     // email protection
	{1, 3, 6, 1, 5, 5, 7, 3, 36},    // document signing
	{1, 3, 6, 1, 4, 1, 62558, 2, 1}, // C2PA claim signing
}

func hasPurpose(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	return (oid.Equal(signingPurposes[0]) && slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageEmailProtection)) ||
		slices.ContainsFunc(cert.UnknownExtKeyUsage, oid.Equal)
}

// distrust returns why the signer is not trusted, or "".
func (c *credentialChecker) distrust(chain []*x509.Certificate) string {
	if c.anchors == nil {
		return "no trust anchors are set, so nobody vouches for the signer"
	}
	leaf, now := chain[0], c.now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return "the signer's certificate is not valid today, and time-stamps that could prove an earlier signing time are not checked"
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "the signer's certificate is not a signing certificate"
	}
	pool := x509.NewCertPool()
	for _, cert := range chain[1:] {
		pool.AddCert(cert)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: c.anchors, Intermediates: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return "the signer's certificate does not lead to a configured trust anchor"
	}
	for _, path := range paths {
		for _, purpose := range signingPurposes {
			allowed := hasPurpose(leaf, purpose)
			for i := 1; i < len(path)-1; i++ { // an issuer that limits its purposes limits the signer too
				limited := len(path[i].ExtKeyUsage)+len(path[i].UnknownExtKeyUsage) > 0
				allowed = allowed && (!limited || hasPurpose(path[i], purpose) || slices.Contains(path[i].ExtKeyUsage, x509.ExtKeyUsageAny))
			}
			if allowed {
				return ""
			}
		}
	}
	return "the signer's certificate is not issued for signing content"
}

// checkContentCredentials reports one alert per outcome found in the event's
// images. It never changes or replaces the module's other findings.
func (s *Shield) checkContentCredentials(event *core.SecurityEvent) {
	c := s.credentials
	if c == nil {
		return
	}
	var results []credentialResult
	add := func(value interface{}) {
		raw := frameBytes(value)
		if len(raw) == 0 || len(raw) > maxCredentialMedia {
			results = append(results, credentialResult{outcome: credentialUnsupported, detail: "an image is unreadable or larger than 8 MiB"})
			return
		}
		results = append(results, c.check(raw))
	}
	frames, _ := event.Details["frames"].([]interface{})
	// A log collector may keep its own text line in RawData beside the frames.
	if len(event.RawData) > 0 && (len(frames) == 0 || isJPEG(event.RawData) || isPNG(event.RawData)) {
		add(event.RawData)
	}
	for i, frame := range frames {
		if i == maxCredentialFrames {
			results = append(results, credentialResult{outcome: credentialUnsupported, detail: fmt.Sprintf("only the first %d frames are checked", maxCredentialFrames)})
			break
		}
		add(frame)
	}

	var counts [credentialOutcomes]int
	var first [credentialOutcomes]credentialResult
	for _, r := range results {
		if counts[r.outcome] == 0 {
			first[r.outcome] = r
		}
		counts[r.outcome]++
		c.counts[r.outcome].Add(1)
	}
	report := func(outcome credentialOutcome, severity core.Severity, title, text, kind string) {
		if counts[outcome] > 0 {
			s.raiseAlert(event, severity, title, fmt.Sprintf("%d of %d checked image(s): %s", counts[outcome], len(results), text), kind)
		}
	}
	const meaning = " A credential proves who signed the image and that it is unchanged since; it does not prove that what it shows is true."
	signer := func(o credentialOutcome) string {
		name := []rune(first[o].signer)
		return fmt.Sprintf("%q", string(name[:min(len(name), 100)]))
	}
	report(credentialTrusted, core.SeverityInfo, "Content Credentials Intact, Trusted Signer",
		fmt.Sprintf("the Content Credentials are intact and signed by %s, which a configured trust anchor vouches for. Certificate revocation and the image's earlier history were not checked.%s", signer(credentialTrusted), meaning),
		"content_credentials_trusted")
	report(credentialUntrusted, core.SeverityLow, "Content Credentials Intact, Untrusted Signer",
		fmt.Sprintf("the Content Credentials are intact, but the signer is not trusted: %s. The certificate calls itself %s, and anyone can create such a name.%s", first[credentialUntrusted].detail, signer(credentialUntrusted), meaning),
		"content_credentials_untrusted")
	report(credentialTampered, core.SeverityHigh, "Content Credentials Do Not Match the Image",
		fmt.Sprintf("the Content Credentials fail verification: %s. The image or its credential was altered after signing; ordinary editing by software that ignores credentials can also cause this.", first[credentialTampered].detail),
		"content_credentials_tampered")
	report(credentialMalformed, core.SeverityMedium, "Content Credentials Malformed",
		fmt.Sprintf("the Content Credentials could not be read: %s. Nothing about the image's origin was established.", first[credentialMalformed].detail),
		"content_credentials_malformed")
	report(credentialUnsupported, core.SeverityInfo, "Content Credentials Not Checked",
		fmt.Sprintf("not verified: %s. Nothing about the image's origin was established.", first[credentialUnsupported].detail),
		"content_credentials_unsupported")
}
