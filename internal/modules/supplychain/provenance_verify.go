package supplychain

// Opt-in local verification of signed SLSA build provenance supplied in a build
// or deploy event. Only operator-held public keys are used: keyless Sigstore
// signatures (Fulcio, Rekor) are not supported. The artifact digest comes from
// the event, because the module does not read the artifact itself.

import (
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"sync/atomic"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dsse"
)

const (
	inTotoPayloadType     = "application/vnd.in-toto+json"
	maxProvenancePolicies = 1024
	maxProvenanceSubjects = 4096
)

type provenanceOutcome int

const (
	provenanceVerified provenanceOutcome = iota
	provenanceSignatureInvalid
	provenancePolicyMismatch
	provenanceUnverifiable
)

type provenancePolicy struct {
	artifact  string // exact name or path.Match pattern
	subject   string // expected subject name; empty means the artifact name
	builderID string
	source    string // normalized repository
}

type provenanceVerifier struct {
	keys     []crypto.PublicKey
	policies []provenancePolicy

	verified, signatureInvalid, policyMismatch, unverifiable atomic.Int64
}

// ProvenanceStats counts artifact events by local verification outcome.
// Unverifiable is kept apart so that missing evidence never reads as a pass.
type ProvenanceStats struct {
	Enabled                                                  bool
	Verified, SignatureInvalid, PolicyMismatch, Unverifiable int64
}

func (s *Sentinel) ProvenanceStats() ProvenanceStats {
	v := s.provenance
	if v == nil {
		return ProvenanceStats{}
	}
	return ProvenanceStats{true, v.verified.Load(), v.signatureInvalid.Load(), v.policyMismatch.Load(), v.unverifiable.Load()}
}

func newProvenanceVerifier(settings map[string]interface{}) (*provenanceVerifier, error) {
	raw, configured := settings["provenance_verification"]
	if !configured {
		return nil, nil
	}
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil, errors.New("provenance_verification must be a settings block")
	}
	for key := range block {
		if key != "public_keys" && key != "policies" {
			return nil, fmt.Errorf("provenance_verification has an unknown setting %q", key)
		}
	}
	files, ok := block["public_keys"].([]interface{})
	if !ok || len(files) == 0 {
		return nil, errors.New("provenance_verification.public_keys must list PEM public key files")
	}
	var paths []string
	for _, file := range files {
		name, ok := file.(string)
		if !ok || name == "" {
			return nil, errors.New("provenance_verification.public_keys entries must be file paths")
		}
		paths = append(paths, name)
	}
	v := &provenanceVerifier{}
	var err error
	if v.keys, err = dsse.LoadKeys(paths); err != nil {
		return nil, fmt.Errorf("provenance_verification: %w", err)
	}
	policies, ok := block["policies"].([]interface{})
	if !ok || len(policies) == 0 || len(policies) > maxProvenancePolicies {
		return nil, fmt.Errorf("provenance_verification.policies must list 1 to %d policies", maxProvenancePolicies)
	}
	for i, entry := range policies {
		policy, err := parseProvenancePolicy(entry)
		if err != nil {
			return nil, fmt.Errorf("provenance_verification.policies entry %d: %w", i+1, err)
		}
		v.policies = append(v.policies, policy)
	}
	return v, nil
}

func parseProvenancePolicy(entry interface{}) (provenancePolicy, error) {
	var p provenancePolicy
	row, ok := entry.(map[string]interface{})
	if !ok {
		return p, errors.New("must be a settings block")
	}
	var sourceURI string
	targets := map[string]*string{"artifact": &p.artifact, "subject": &p.subject, "builder_id": &p.builderID, "source_uri": &sourceURI}
	for key, raw := range row {
		target, known := targets[key]
		value, ok := raw.(string)
		if !known || !ok || value == "" {
			return p, errors.New("accepts only nonempty text for artifact, subject, builder_id and source_uri")
		}
		*target = value
	}
	if p.artifact == "" || p.builderID == "" || sourceURI == "" {
		return p, errors.New("requires artifact, builder_id and source_uri")
	}
	if _, err := path.Match(p.artifact, ""); err != nil {
		return p, errors.New("artifact is not a valid name pattern")
	}
	if p.source, ok = normalizeRepository(sourceURI); !ok {
		return p, errors.New("source_uri must be a repository URL such as https://github.com/org/repo")
	}
	return p, nil
}

// normalizeRepository reduces the spellings of one repository URL to a single
// form. The transport, a trailing ".git" and any "@ref" are not part of the
// repository's identity.
func normalizeRepository(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimPrefix(raw, "git+"))
	if err != nil || u.Host == "" || u.RawQuery != "" {
		return "", false
	}
	switch u.Scheme {
	case "https", "http", "git", "ssh":
	default:
		return "", false
	}
	repo, _, _ := strings.Cut(u.EscapedPath(), "@")
	repo = strings.TrimSuffix(strings.Trim(repo, "/"), ".git")
	if repo == "" || path.Clean(repo) != repo || strings.HasPrefix(repo, "..") {
		return "", false
	}
	return strings.ToLower(u.Host) + "/" + repo, true
}

type inTotoStatement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

type buildFacts struct {
	version   string
	builderID string
	sources   []string
}

// readPredicate takes the source only from where the build platform states the
// repository it built. Other dependencies are not consulted: a hostile build
// could list the expected repository among them. A single dependency counts only
// when the build had no parameters that could name another source.
func readPredicate(st inTotoStatement) (buildFacts, error) {
	// cosign puts both predicates in the older statement.
	if st.Type != "https://in-toto.io/Statement/v1" && st.Type != "https://in-toto.io/Statement/v0.1" {
		return buildFacts{}, errors.New("the statement type is not supported")
	}
	switch st.PredicateType {
	case "https://slsa.dev/provenance/v1":
		var p struct {
			BuildDefinition struct {
				ExternalParameters   map[string]json.RawMessage `json:"externalParameters"`
				ResolvedDependencies []struct {
					URI string `json:"uri"`
				} `json:"resolvedDependencies"`
			} `json:"buildDefinition"`
			RunDetails struct {
				Builder struct {
					ID string `json:"id"`
				} `json:"builder"`
			} `json:"runDetails"`
		}
		if json.Unmarshal(st.Predicate, &p) != nil {
			return buildFacts{}, errors.New("the SLSA v1 predicate is not readable")
		}
		facts := buildFacts{version: "SLSA v1", builderID: p.RunDetails.Builder.ID}
		for _, name := range []string{"workflow", "source"} {
			raw, present := p.BuildDefinition.ExternalParameters[name]
			if !present {
				continue
			}
			var text string
			var object struct {
				Repository string `json:"repository"`
				URI        string `json:"uri"`
			}
			before := len(facts.sources)
			if json.Unmarshal(raw, &text) == nil && text != "" {
				facts.sources = append(facts.sources, text)
			} else if json.Unmarshal(raw, &object) == nil {
				for _, value := range []string{object.Repository, object.URI} {
					if value != "" {
						facts.sources = append(facts.sources, value)
					}
				}
			}
			if len(facts.sources) == before {
				return buildFacts{}, fmt.Errorf("the provenance states its %s in a form that is not supported", name)
			}
		}
		if deps := p.BuildDefinition.ResolvedDependencies; len(p.BuildDefinition.ExternalParameters) == 0 && len(deps) == 1 && deps[0].URI != "" {
			facts.sources = []string{deps[0].URI}
		}
		return facts, nil
	case "https://slsa.dev/provenance/v0.2":
		var p struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
			Invocation struct {
				ConfigSource struct {
					URI string `json:"uri"`
				} `json:"configSource"`
			} `json:"invocation"`
		}
		if json.Unmarshal(st.Predicate, &p) != nil {
			return buildFacts{}, errors.New("the SLSA v0.2 predicate is not readable")
		}
		facts := buildFacts{version: "SLSA v0.2 (older format)", builderID: p.Builder.ID}
		if uri := p.Invocation.ConfigSource.URI; uri != "" {
			facts.sources = []string{uri}
		}
		return facts, nil
	}
	return buildFacts{}, errors.New("the statement or predicate type is not supported; SLSA provenance v1 or v0.2 is required")
}

func normalizeSHA256(value string) string {
	value = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "sha256:")
	if raw, err := hex.DecodeString(value); err != nil || len(raw) != 32 {
		return ""
	}
	return value
}

// reportedDigest returns the artifact's SHA-256 as the event states it.
func reportedDigest(event *core.SecurityEvent) (string, error) {
	digest := ""
	for _, key := range []string{"artifact_digest", "hash"} {
		reported := getStringDetail(event, key)
		value := normalizeSHA256(reported)
		if value == "" {
			if key == "artifact_digest" && reported != "" {
				return "", errors.New("the event's artifact_digest is not a SHA-256 digest")
			}
			continue
		}
		if digest != "" && digest != value {
			return "", errors.New("the event reports two different SHA-256 digests")
		}
		digest = value
	}
	if digest == "" {
		return "", errors.New("the event reports no SHA-256 digest for the artifact")
	}
	return digest, nil
}

// suppliedEnvelope reads the event's provenance text: envelope JSON or base64 of it.
func suppliedEnvelope(event *core.SecurityEvent) ([]byte, error) {
	value := strings.TrimSpace(getStringDetail(event, "provenance"))
	if value == "" {
		return nil, errors.New("no signed provenance was supplied")
	}
	if len(value) > 2*dsse.MaxEnvelopeBytes {
		return nil, errors.New("the supplied provenance is too large")
	}
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return []byte(value), nil
}

func (v *provenanceVerifier) policyFor(artifact string) *provenancePolicy {
	for i := range v.policies {
		if ok, _ := path.Match(v.policies[i].artifact, artifact); ok || v.policies[i].artifact == artifact {
			return &v.policies[i]
		}
	}
	return nil
}

func (v *provenanceVerifier) check(event *core.SecurityEvent) (provenanceOutcome, string) {
	data, err := suppliedEnvelope(event)
	if err != nil {
		return provenanceUnverifiable, err.Error()
	}
	envelope, err := dsse.Parse(data)
	if err != nil {
		return provenanceUnverifiable, err.Error()
	}
	if err := envelope.Verify(v.keys); errors.Is(err, dsse.ErrUnsigned) {
		return provenanceUnverifiable, err.Error()
	} else if err != nil {
		return provenanceSignatureInvalid, err.Error()
	}
	if envelope.PayloadType != inTotoPayloadType {
		return provenanceUnverifiable, "the signed payload is not an in-toto statement"
	}
	var statement inTotoStatement
	if json.Unmarshal(envelope.Payload, &statement) != nil {
		return provenanceUnverifiable, "the signed in-toto statement is not readable"
	}
	facts, err := readPredicate(statement)
	if err != nil {
		return provenanceUnverifiable, err.Error()
	}
	if len(statement.Subject) == 0 || len(statement.Subject) > maxProvenanceSubjects {
		return provenanceUnverifiable, fmt.Sprintf("the statement must name 1 to %d subjects", maxProvenanceSubjects)
	}
	artifact := getStringDetail(event, "artifact_name")
	if artifact == "" {
		return provenanceUnverifiable, "the event does not name the artifact"
	}
	policy := v.policyFor(artifact)
	if policy == nil {
		return provenanceUnverifiable, "no configured policy covers this artifact"
	}
	digest, err := reportedDigest(event)
	if err != nil {
		return provenanceUnverifiable, err.Error()
	}

	if facts.builderID != policy.builderID {
		return provenancePolicyMismatch, fmt.Sprintf("the builder is %q, not the expected one", truncate(facts.builderID, 200))
	}
	if len(facts.sources) == 0 {
		return provenanceUnverifiable, "the provenance does not state its source repository in a supported field"
	}
	for _, source := range facts.sources {
		if repo, ok := normalizeRepository(source); !ok || repo != policy.source {
			return provenancePolicyMismatch, fmt.Sprintf("the source repository is %q, not the expected one", truncate(source, 200))
		}
	}
	want := policy.subject
	if want == "" {
		want = artifact
	}
	named := false
	for _, subject := range statement.Subject {
		if subject.Name != want {
			continue
		}
		named = true
		if normalizeSHA256(subject.Digest["sha256"]) == digest {
			return provenanceVerified, facts.version
		}
	}
	if named {
		return provenancePolicyMismatch, "the signed SHA-256 for this artifact differs from the one in the event"
	}
	return provenancePolicyMismatch, "the signed statement does not cover an artifact with this name"
}

// verifyProvenance runs the local check and reports anything but success. It
// returns true only for verified provenance.
func (s *Sentinel) verifyProvenance(event *core.SecurityEvent) bool {
	v := s.provenance
	outcome, detail := v.check(event)
	artifact := truncate(getStringDetail(event, "artifact_name"), 200)
	claimed := ""
	if event.Details["provenance_policy_result"] == "passed" {
		claimed = " The event source reported a pass; the local check does not accept it."
	}
	switch outcome {
	case provenanceVerified:
		v.verified.Add(1)
		s.logger.Info().Str("artifact", artifact).Str("format", detail).Msg("provenance signature and policy verified for the reported digest")
		return true
	case provenanceSignatureInvalid:
		v.signatureInvalid.Add(1)
		s.raiseAlert(event, core.SeverityHigh, "Artifact Provenance Signature Invalid",
			fmt.Sprintf("The provenance supplied for artifact %q failed the local signature check: %s. It was altered or signed by someone else.%s", artifact, detail, claimed),
			"provenance_signature_invalid")
	case provenancePolicyMismatch:
		v.policyMismatch.Add(1)
		s.raiseAlert(event, core.SeverityHigh, "Artifact Provenance Policy Mismatch",
			fmt.Sprintf("The provenance for artifact %q is signed by a configured key but breaks the release policy: %s.%s", artifact, detail, claimed),
			"provenance_policy_mismatch")
	default:
		v.unverifiable.Add(1)
		s.raiseAlert(event, core.SeverityMedium, "Artifact Provenance Not Verified",
			fmt.Sprintf("The provenance for artifact %q could not be verified locally: %s. This is not a pass.%s", artifact, detail, claimed),
			"provenance_unverifiable")
	}
	return false
}
