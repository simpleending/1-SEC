package auth

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	samlProtocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlSignatureNS = "http://www.w3.org/2000/09/xmldsig#"
	maxSAMLBytes    = 1 << 20
)

const samlLongest = 24 * time.Hour // usual answers hold for minutes, a few for hours

var adminName = regexp.MustCompile(`(?i)admin|superuser|^root(@|$)`)

// checkSAMLClaims reports what a stolen signing key is used for: an answer that
// holds for days, or one for an administrator that a script posts unasked.
func (f *Fortress) checkSAMLClaims(event *core.SecurityEvent, raw string) {
	said := samlFields(event, raw)
	name := cmp.Or(getStringDetail(event, "username"), getStringDetail(event, "name_id"), getStringDetail(event, "subject"))
	admin := adminName.MatchString(truncate(name, 200))
	why, severity := "", core.SeverityMedium
	from, err1 := time.Parse(time.RFC3339, cmp.Or(said["notbefore"], said["issueinstant"]))
	until, err2 := time.Parse(time.RFC3339, said["notonorafter"])
	if err1 == nil && err2 == nil && until.Sub(from) > samlLongest {
		why = fmt.Sprintf("It holds for %.0f days; sign-in answers normally hold for minutes.", until.Sub(from).Hours()/24)
		if admin {
			severity = core.SeverityHigh
		}
	}
	// Sign-ins that start at the identity provider answer no request either, so
	// this counts only for an administrator and a script.
	if request, told := said["inresponseto"]; told && request == "" && admin && scriptClient.MatchString(truncate(event.UserAgent, 200)) {
		why, severity = strings.TrimSpace(why+" No sign-in request led to it, and a script posted it for an administrator."), core.SeverityHigh
	}
	if why == "" {
		return
	}
	f.raiseAlert(event, severity, "SAML Sign-in Answer May Be Forged",
		fmt.Sprintf("The SAML answer for %q from %s is unusual. %s Someone with a stolen signing key can write such answers. Check that the identity provider logged this sign-in. MITRE ATT&CK T1606.002.", name, event.SourceIP, why),
		"saml_suspicious_claims")
}

// samlFields reads the time limits and the answered request from the report's
// fields, its claims, or else the XML itself.
func samlFields(event *core.SecurityEvent, raw string) map[string]string {
	said := map[string]string{}
	note := func(key string, value any) {
		text, ok := value.(string)
		if !ok {
			return
		}
		switch key = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(key)); key {
		case "notbefore", "notonorafter", "issueinstant", "inresponseto":
			said[key] = truncate(strings.TrimSpace(text), 100)
		}
	}
	for key, value := range event.Details {
		note(key, value)
	}
	claims, _ := event.Details["claims"].(map[string]any)
	if text := getStringDetail(event, "claims"); text != "" && len(text) <= 1<<16 {
		_ = json.Unmarshal([]byte(text), &claims)
	}
	for key, value := range claims {
		note(key, value)
	}
	if raw == "" || said["notonorafter"] != "" || len(raw) > 2*maxSAMLBytes {
		return said
	}
	text, reason := decodeSAML(raw)
	if reason != "" || len(text) > maxSAMLBytes {
		return said
	}
	decoder := xml.NewDecoder(strings.NewReader(text))
	for range 8192 {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		if element, ok := token.(xml.StartElement); ok && element.Name == (xml.Name{Space: samlAssertionNS, Local: "Conditions"}) {
			note("NotBefore", samlAttr(element, "NotBefore"))
			note("NotOnOrAfter", samlAttr(element, "NotOnOrAfter"))
			break
		}
	}
	return said
}

// decodeSAML takes XML as it is, base64, or a form field.
func decodeSAML(raw string) (text, reason string) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if !strings.HasPrefix(raw, "<") && strings.Contains(raw, "SAMLResponse=") {
		values, err := url.ParseQuery(raw)
		if err != nil || len(values["SAMLResponse"]) != 1 {
			return "", "Malformed or ambiguous SAMLResponse form field"
		}
		raw = values.Get("SAMLResponse")
	}
	if !strings.HasPrefix(raw, "<") {
		decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
		if err != nil {
			return "", "SAML response is neither XML nor valid base64"
		}
		raw = string(decoded)
	}
	return raw, ""
}

func (f *Fortress) handleSAMLResponse(event *core.SecurityEvent) {
	raw := getStringDetail(event, "saml_response")
	if raw == "" {
		raw = getStringDetail(event, "body")
	}
	f.checkSAMLClaims(event, raw)
	if raw == "" {
		return
	}
	if reason := inspectSAMLResponse(raw); reason != "" {
		f.raiseAlert(event, core.SeverityHigh, "Suspicious SAML Response Structure", reason, "saml_structure_violation")
	}
}

// Inspect structure only; signature authenticity and claim validation belong to the IdP/SP verifier.
// Ref: https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html
func inspectSAMLResponse(raw string) string {
	if len(raw) > 2*maxSAMLBytes {
		return "SAML input exceeds the inspection limit"
	}
	raw, reason := decodeSAML(raw)
	if reason != "" {
		return reason
	}
	if len(raw) > maxSAMLBytes {
		return "Decoded SAML response exceeds the inspection limit"
	}

	type element struct {
		name xml.Name
		id   string
	}
	type signature struct {
		parentID                string
		signedInfos, references int
	}
	var stack []element
	var currentSignature *signature
	var responseID string
	var assertionIDs []string
	ids, signed := make(map[string]bool), make(map[string]bool)
	rootSeen := false
	nodes := 0
	decoder := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(raw, "\ufeff")))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "Malformed SAML XML"
		}
		switch tok := token.(type) {
		case xml.Directive:
			return "DTD and other XML directives are not permitted in SAML responses"
		case xml.ProcInst:
			if tok.Target != "xml" || rootSeen {
				return "Unexpected processing instruction in SAML XML"
			}
		case xml.CharData:
			if len(stack) == 0 && strings.TrimSpace(string(tok)) != "" {
				return "Unexpected data outside the SAML Response"
			}
		case xml.StartElement:
			nodes++
			if nodes > 8192 || len(stack) >= 64 || len(tok.Attr) > 128 {
				return "SAML XML exceeds element, depth, or attribute limits"
			}
			id := ""
			attrs := make(map[xml.Name]bool)
			for _, attr := range tok.Attr {
				if attrs[attr.Name] {
					return "Duplicate XML attributes in SAML response"
				}
				attrs[attr.Name] = true
				if attr.Name.Local == "ID" || attr.Name.Local == "Id" || attr.Name.Local == "id" {
					if id != "" || attr.Value == "" || ids[attr.Value] {
						return "Duplicate or ambiguous XML IDs in SAML response"
					}
					id = attr.Value
					ids[id] = true
				}
			}
			var parent element
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			} else {
				if rootSeen || tok.Name != (xml.Name{Space: samlProtocolNS, Local: "Response"}) {
					return "Expected a single SAML 2.0 Response root"
				}
				rootSeen = true
				responseID = id
			}
			switch tok.Name.Local {
			case "Response":
				if tok.Name.Space != samlProtocolNS || len(stack) != 0 || samlAttr(tok, "ID") == "" {
					return "Unexpected or unidentified SAML Response"
				}
			case "Assertion", "EncryptedAssertion":
				if tok.Name.Space != samlAssertionNS || len(stack) != 1 || parent.name.Local != "Response" {
					return "SAML assertion is outside the expected Response position or namespace"
				}
				if tok.Name.Local == "Assertion" {
					if samlAttr(tok, "ID") == "" {
						return "SAML Assertion has no unambiguous ID"
					}
					assertionIDs = append(assertionIDs, id)
				}
			case "Signature":
				if tok.Name.Space != samlSignatureNS || currentSignature != nil ||
					(parent.name.Local != "Response" && parent.name.Local != "Assertion") || signed[parent.id] {
					return "XML signature is outside the expected SAML signed element"
				}
				currentSignature = &signature{parentID: parent.id}
			case "SignedInfo":
				if tok.Name.Space != samlSignatureNS || currentSignature == nil || parent.name != (xml.Name{Space: samlSignatureNS, Local: "Signature"}) {
					return "Misplaced XML SignedInfo"
				}
				currentSignature.signedInfos++
			case "Reference":
				if tok.Name.Space != samlSignatureNS || currentSignature == nil || parent.name != (xml.Name{Space: samlSignatureNS, Local: "SignedInfo"}) ||
					samlAttr(tok, "URI") != "#"+currentSignature.parentID {
					return "XML signature reference does not bind to its enclosing Response or Assertion"
				}
				currentSignature.references++
			case "Transform":
				algorithm := samlAttr(tok, "Algorithm")
				if currentSignature != nil && algorithm != samlSignatureNS+"enveloped-signature" &&
					algorithm != "http://www.w3.org/2001/10/xml-exc-c14n#" && algorithm != "http://www.w3.org/2001/10/xml-exc-c14n#WithComments" {
					return "Unsupported XML signature transform may exclude authentication claims"
				}
			}
			stack = append(stack, element{name: tok.Name, id: id})
		case xml.EndElement:
			if tok.Name == (xml.Name{Space: samlSignatureNS, Local: "Signature"}) && currentSignature != nil {
				if currentSignature.signedInfos != 1 || currentSignature.references != 1 {
					return "SAML signature must have exactly one SignedInfo and one reference"
				}
				signed[currentSignature.parentID] = true
				currentSignature = nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	if !rootSeen || len(stack) != 0 {
		return "Incomplete SAML Response"
	}
	if !signed[responseID] {
		for _, id := range assertionIDs {
			if !signed[id] {
				return "SAML assertion is outside signed Response or Assertion content"
			}
		}
	}
	// Encrypted assertions remain opaque; the service provider must decrypt and verify them.
	return ""
}

func samlAttr(element xml.StartElement, name string) string {
	for _, attr := range element.Attr {
		if attr.Name.Space == "" && attr.Name.Local == name {
			return attr.Value
		}
	}
	return ""
}
