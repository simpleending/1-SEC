package core

import (
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Severity represents the severity level of a security event or alert.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "INFO"
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err != nil {
		return err
	}
	switch str {
	case "INFO":
		*s = SeverityInfo
	case "LOW":
		*s = SeverityLow
	case "MEDIUM":
		*s = SeverityMedium
	case "HIGH":
		*s = SeverityHigh
	case "CRITICAL":
		*s = SeverityCritical
	default:
		*s = SeverityInfo
	}
	return nil
}

// SecurityEvent is the standard event structure published to the event bus.
type SecurityEvent struct {
	activity          activityRef
	Sensor            *SensorEvidence `json:"sensor,omitempty"`
	ObservationOnly   bool            `json:"observation_only,omitempty"`
	sensorAuthority   *sensorAuthority
	parentEvidence    *eventEvidence
	correlationTenant string
	entities          []entity               // taken from the triggering event; never serialized
	names             []nameField            // names from that event, for the text of the alert
	providerAccount   *providerAccount       // the same, for actions at a sign-in service
	mail              *MailPlace             // the same, for a mail that may be moved
	subject           *AlertSubject          // the same
	ID                string                 `json:"id"`
	Timestamp         time.Time              `json:"timestamp"`
	Source            string                 `json:"source"`
	Module            string                 `json:"module"`
	Type              string                 `json:"type"`
	Severity          Severity               `json:"severity"`
	Summary           string                 `json:"summary"`
	Details           map[string]interface{} `json:"details,omitempty"`
	RawData           []byte                 `json:"raw_data,omitempty"`
	SourceIP          string                 `json:"source_ip,omitempty"`
	DestIP            string                 `json:"dest_ip,omitempty"`
	UserAgent         string                 `json:"user_agent,omitempty"`
	RequestID         string                 `json:"request_id,omitempty"`
}

// UnmarshalJSON preserves process identifiers exactly across HTTP/broker decoding. Other
// numeric telemetry keeps its existing float64 representation. Converting these
// identifiers through float64 could round a fractional PID into a different target.
func (e *SecurityEvent) UnmarshalJSON(data []byte) error {
	type eventAlias SecurityEvent
	decoded := eventAlias(*e)
	decoded.activity = activityRef{}
	decoded.sensorAuthority = nil
	decoded.parentEvidence = nil
	decoded.entities = nil
	decoded.names = nil
	decoded.providerAccount = nil
	decoded.mail = nil
	decoded.subject = nil
	decoded.correlationTenant = ""
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var raw struct {
		Details map[string]json.RawMessage `json:"details"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for _, key := range []string{"process_id", "pid", "source_pid"} {
		if value, exists := raw.Details[key]; exists {
			if _, numeric := decoded.Details[key].(float64); numeric {
				decoded.Details[key] = json.Number(string(value))
			}
		}
	}
	*e = SecurityEvent(decoded)
	return nil
}

// CanonicalizeEventRouting maps hostile routing tokens to deterministic NATS
// subject tokens while preserving original input in Details.
func CanonicalizeEventRouting(event *SecurityEvent) {
	if event == nil {
		return
	}
	if event.Details == nil {
		event.Details = make(map[string]interface{})
	}
	if !validRoutingToken(event.Module) {
		event.Details["original_module"] = event.Module
		event.Module = "external"
	}
	if !validRoutingToken(event.Type) {
		event.Details["original_type"] = event.Type
		event.Type = "unknown"
	}
}

func validRoutingToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

// NewSecurityEvent creates a new SecurityEvent with a generated ID and current timestamp.
func NewSecurityEvent(module, eventType string, severity Severity, summary string) *SecurityEvent {
	return &SecurityEvent{
		ID:        uuid.New().String(),
		Timestamp: time.Now().UTC(),
		Module:    module,
		Type:      eventType,
		Severity:  severity,
		Summary:   summary,
		Details:   make(map[string]interface{}),
	}
}

// Marshal serializes the event to JSON.
func (e *SecurityEvent) Marshal() ([]byte, error) {
	return json.Marshal(e)
}

// UnmarshalSecurityEvent deserializes a SecurityEvent from JSON.
func UnmarshalSecurityEvent(data []byte) (*SecurityEvent, error) {
	var event SecurityEvent
	if err := json.Unmarshal(data, &event); err != nil {
		return nil, err
	}
	return &event, nil
}

// ---------------------------------------------------------------------------
// Canonical Event Types — the versioned telemetry contract.
// Every event type that modules accept is declared here so adapters and users
// know exactly what to send. Modules declare which types they handle via
// EventTypes() and the router only dispatches matching events.
// ---------------------------------------------------------------------------

// EventSchema describes a canonical event type: its name, the Details keys it
// requires, and which keys are optional.
type EventSchema struct {
	Type         string   `json:"type"`
	Category     string   `json:"category"`
	RequiredKeys []string `json:"required_keys"`
	OptionalKeys []string `json:"optional_keys"`
	Description  string   `json:"description"`
}

// CanonicalEventSchemas returns the full versioned event spec.
// Adapters and the /api/v1/event-schemas endpoint expose this so users can
// validate their telemetry before sending it.
func CanonicalEventSchemas() []EventSchema {
	schemas := []EventSchema{
		// ── Auth & Identity ─────────────────────────────────────────────
		{Type: "auth_failure", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{"method", "reason", "action", "status", "jti", "token_id", "claims", "token", "authorization", "headers"}, Description: "Failed authentication attempt"},
		{Type: "auth_success", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{"user_id", "event_time", "session_id", "method", "country_code", "auth_scope", "auth_method", "tls_fingerprint", "proxy_headers", "login_latency_ms", "country", "hostname", "client_hostname", "logon_type", "login_type", "signin_type", "sign_in_type", "auth_flow", "session_type", "access_type", "interactive", "is_interactive", "account_type", "identity_type", "user_type", "principal_type", "is_tor", "tor", "tor_exit", "anonymous_proxy", "is_anonymizer", "anonymizer", "is_anonymous", "is_proxy", "ip_type", "network_type", "asn_type", "risk_detail", "risk_type", "success", "status", "latitude", "longitude", "risk_level", "client_app", "authentication_protocol", "result_code", "lm_package"}, Description: "Successful authentication"},
		{Type: "login_attempt", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{"method"}, Description: "Login attempt (success/failure determined by details)"},
		{Type: "login_failure", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{"reason", "action", "status", "jti", "token_id", "claims", "token"}, Description: "Alias for auth_failure"},
		{Type: "login_success", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{"user_id", "event_time", "session_id", "country_code", "auth_scope", "auth_method", "tls_fingerprint", "proxy_headers", "login_latency_ms", "country", "hostname", "client_hostname", "method", "logon_type", "login_type", "signin_type", "sign_in_type", "auth_flow", "session_type", "access_type", "interactive", "is_interactive", "account_type", "identity_type", "user_type", "principal_type", "is_tor", "tor", "tor_exit", "anonymous_proxy", "is_anonymizer", "anonymizer", "is_anonymous", "is_proxy", "ip_type", "network_type", "asn_type", "risk_detail", "risk_type", "success", "status", "latitude", "longitude", "risk_level", "client_app", "authentication_protocol", "result_code", "lm_package"}, Description: "Alias for auth_success"},
		{Type: "auth_attempt", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{"method"}, Description: "Generic auth attempt from syslog"},
		{Type: "session_activity", Category: "auth", RequiredKeys: []string{"session_id"}, OptionalKeys: []string{"user_id", "username", "event_time", "country_code", "country", "action"}, Description: "Session activity for impossible travel / hijack detection"},
		{Type: "logout", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"username", "user_id", "session_id", "session_scope", "event_time", "jti", "token_id", "claims", "token", "authorization", "headers"}, Description: "Session ended; session_scope all means every session of the user"},
		{Type: "mfa_attempt", Category: "auth", RequiredKeys: []string{"success", "method"}, OptionalKeys: []string{"username", "user_id", "action", "reason", "status"}, Description: "MFA challenge attempt"},
		{Type: "oauth_grant", Category: "auth", RequiredKeys: []string{"app_id", "scopes", "username"}, OptionalKeys: []string{"app_name", "redirect_uri", "grant_type"}, Description: "OAuth consent grant"},
		{Type: "oauth_consent", Category: "auth", RequiredKeys: []string{"app_id", "scopes", "username"}, OptionalKeys: []string{"app_name", "grant_type", "redirect_uri"}, Description: "OAuth consent event"},
		{Type: "oauth_token", Category: "auth", RequiredKeys: []string{"app_id", "username"}, OptionalKeys: []string{"grant_type", "scopes", "app_name", "redirect_uri"}, Description: "OAuth token issuance"},
		{Type: "token_usage", Category: "auth", RequiredKeys: []string{"token_id", "action"}, OptionalKeys: []string{"username", "jti", "claims", "token"}, Description: "API token / key usage"},
		{Type: "api_key_usage", Category: "auth", RequiredKeys: []string{"token_id", "action"}, OptionalKeys: []string{"username", "jti", "claims", "token", "tenant_id", "account_id", "principal_id", "resource"}, Description: "API key usage event"},
		{Type: "password_spray", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{}, Description: "Distributed password spray indicator"},
		{Type: "distributed_auth", Category: "auth", RequiredKeys: []string{"username"}, OptionalKeys: []string{}, Description: "Distributed auth attack indicator"},
		{Type: "saml_response", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"saml_response", "body"}, Description: "SAML response structure inspection; provide XML, base64 or a SAMLResponse form in saml_response or body"},

		// ── Identity ────────────────────────────────────────────────────
		{Type: "user_created", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"username", "subject_id", "event_time", "email", "name", "source", "created_by", "account_kind", "uid", "shell"}, Description: "New user/identity created"},
		{Type: "user_updated", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"username", "subject_id", "event_time", "changed_fields", "mutation_type", "session_id", "actor", "new_email", "old_email", "account_id", "email", "action", "actor_id", "initiated_by", "status", "account_kind", "uid", "old_uid", "shell", "old_shell", "old_username", "new_username", "mail_rule", "mail_rule_for", "mail_rule_of", "forward_to", "rule_name"}, Description: "User identity/profile updated"},
		{Type: "account_updated", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"username", "subject_id", "event_time", "changed_fields", "mutation_type", "session_id", "actor", "new_email", "old_email", "account_id", "email", "action"}, Description: "Alias for user identity/profile update"},
		{Type: "profile_updated", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"username", "subject_id", "event_time", "changed_fields", "mutation_type", "session_id", "actor", "new_email", "old_email", "account_id", "email", "action"}, Description: "Alias for user identity/profile update"},
		{Type: "email_changed", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"old_email", "new_email", "session_id", "actor", "initiated_by", "account_id", "email", "mutation_type", "action", "changed_fields"}, Description: "User account email changed"},
		{Type: "account_email_changed", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"old_email", "new_email", "session_id", "actor", "initiated_by", "account_id", "email", "mutation_type", "action", "changed_fields"}, Description: "Alias for user account email change"},
		{Type: "password_changed", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"session_id", "actor", "initiated_by", "account_id", "new_email", "email", "mutation_type", "action", "changed_fields", "username", "account_kind"}, Description: "User account password changed"},
		{Type: "password_reset", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"session_id", "actor", "initiated_by", "recovery_channel", "account_id", "new_email", "email", "mutation_type", "action", "changed_fields"}, Description: "Password reset or recovery flow completed"},
		{Type: "account_recovery", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"session_id", "actor", "initiated_by", "recovery_channel", "new_email", "account_id", "email", "mutation_type", "action", "changed_fields"}, Description: "Account recovery or ownership transfer event"},
		{Type: "role_change", Category: "identity", RequiredKeys: []string{"new_role"}, OptionalKeys: []string{"old_role", "granted_by", "permission", "user_id", "username", "group_name", "group_sid", "role_kind", "account_kind"}, Description: "Role or privilege change"},
		{Type: "provider_warning", Category: "identity", RequiredKeys: []string{"warning"}, OptionalKeys: []string{"username", "user_id", "risk_level", "reason", "target_name", "event_time"}, Description: "Finding of the sign-in service itself: leaked_password, attacker_in_the_middle, stolen_token, listed_address, risky_user, reported_by_person, impersonation, log_turned_off, api_token_created or identity_provider_added"},
		{Type: "service_account_activity", Category: "identity", RequiredKeys: []string{"account_id", "action"}, OptionalKeys: []string{"resource", "tenant_id", "principal_id"}, Description: "Service account action"},
		{Type: "identity_verification", Category: "identity", RequiredKeys: []string{"user_id"}, OptionalKeys: []string{"method", "result", "subject_id"}, Description: "Identity verification event"},

		// ── Network ─────────────────────────────────────────────────────
		{Type: "network_connection", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"dest_port", "protocol", "bytes_out", "bytes_in", "duration_ms", "dest_host", "user", "packet_anomalies", "domain", "query_type", "query_length", "auth_protocol", "ticket_type", "username", "service_name", "amplification_factor", "kerberos_message", "krb_message_type", "message_type", "msg_type", "request_type", "event_id", "windows_event_id", "encryption_type", "ticket_encryption_type", "ticket_encryption", "TicketEncryptionType", "etype", "cipher", "encryption", "spn", "service_principal_name", "sname", "ServiceName", "target_spn", "target_service", "service", "client_principal", "TargetUserName", "account_name", "account", "ticket_lifetime", "ticket_lifetime_seconds", "ticket_lifetime_minutes", "ticket_lifetime_hours", "ticket_lifetime_days", "ticket_duration", "ticket_validity", "ticket_start", "ticket_start_time", "start_time", "valid_from", "ticket_end", "ticket_end_time", "end_time", "valid_until", "valid_to", "renew_lifetime", "ticket_renew_lifetime", "renewable_lifetime", "renew_till", "renew_until", "ticket_renew_till", "host", "headers", "user_agent", "process_name", "src_port", "state", "action", "tcp_flags", "direction", "interface", "firewall", "started_at", "application", "flow_id", "reported_by"}, Description: "Network connection (flow record)"},
		{Type: "network_file", Category: "network", RequiredKeys: []string{"hash"}, OptionalKeys: []string{"filename", "file_type", "md5", "sha1", "sha256", "application", "src_port", "dest_port", "protocol", "flow_id"}, Description: "File that a network sensor saw on the wire"},
		{Type: "dns_query", Category: "network", RequiredKeys: []string{"domain"}, OptionalKeys: []string{"query_type", "response_size", "response_code"}, Description: "DNS query"},
		{Type: "dns_response", Category: "network", RequiredKeys: []string{"domain"}, OptionalKeys: []string{"query_type", "response_size", "response_code"}, Description: "DNS response"},
		{Type: "rdp_connection", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"username", "auth_protocol", "technique", "ticket_type", "encryption_type", "service_name", "ticket_lifetime"}, Description: "RDP connection for lateral movement detection"},
		{Type: "smb_connection", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"username", "auth_protocol", "technique", "ticket_type", "encryption_type", "service_name", "ticket_lifetime", "share"}, Description: "SMB connection for lateral movement detection"},
		{Type: "kerberos_event", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"ticket_type", "encryption_type", "service_name", "ticket_lifetime", "username", "technique", "auth_protocol", "kerberos_message", "krb_message_type", "message_type", "msg_type", "request_type", "event_id", "windows_event_id", "ticket_encryption_type", "ticket_encryption", "TicketEncryptionType", "etype", "cipher", "encryption", "spn", "service_principal_name", "sname", "ServiceName", "target_spn", "target_service", "service", "user", "client_principal", "TargetUserName", "account_name", "account", "ticket_lifetime_seconds", "ticket_lifetime_minutes", "ticket_lifetime_hours", "ticket_lifetime_days", "ticket_duration", "ticket_validity", "ticket_start", "ticket_start_time", "start_time", "valid_from", "ticket_end", "ticket_end_time", "end_time", "valid_until", "valid_to", "renew_lifetime", "ticket_renew_lifetime", "renewable_lifetime", "renew_till", "renew_until", "ticket_renew_till", "protocol", "method", "operation", "rpc_operation", "rpc_method", "rpc_call", "function", "interface", "rpc_interface", "interface_uuid", "rpc_uuid", "uuid", "endpoint", "named_pipe"}, Description: "Kerberos authentication event"},

		// ── HTTP / API ──────────────────────────────────────────────────
		{Type: "http_request", Category: "http", RequiredKeys: []string{"path", "method"}, OptionalKeys: []string{"user_id", "resource_id", "user_role", "body", "body_truncated", "content_type", "query", "headers", "headers_truncated", "cookies", "webhook_provider", "session_id", "url_param", "unexpected_params", "status_code", "tenant_id", "server_url", "mcp_server_url", "target_url", "endpoint", "authorization", "token", "jti", "token_id", "claims", "username", "query_string", "url", "host", "user_agent"}, Description: "HTTP request for API and injection analysis"},
		{Type: "api_request", Category: "http", RequiredKeys: []string{"path", "method"}, OptionalKeys: []string{"user_id", "resource_id", "user_role", "body", "body_truncated", "content_type", "headers", "headers_truncated", "cookies", "webhook_provider", "session_id", "url_param", "unexpected_params", "status_code", "tenant_id", "server_url", "mcp_server_url", "target_url", "endpoint", "authorization", "token", "query", "jti", "token_id", "claims", "username", "query_string", "url", "host", "user_agent"}, Description: "API request (alias for http_request)"},
		{Type: "http_response", Category: "http", RequiredKeys: []string{"status_code"}, OptionalKeys: []string{"request_id", "tenant_id", "enforcement_outcome", "response_size", "response_body", "path", "method", "user_id", "cors_origin", "cors_credentials", "error_body", "response_headers", "response_headers_truncated"}, Description: "HTTP response for data exposure and anomaly detection"},
		{Type: "api_response", Category: "http", RequiredKeys: []string{"status_code"}, OptionalKeys: []string{"request_id", "tenant_id", "enforcement_outcome", "response_size", "response_body", "path", "method", "user_id", "cors_origin", "cors_credentials", "error_body", "response_headers", "response_headers_truncated"}, Description: "API response (alias for http_response)"},
		{Type: "graphql_request", Category: "http", RequiredKeys: []string{"query"}, OptionalKeys: []string{"operation_name", "variables", "user_id"}, Description: "GraphQL request"},
		{Type: "jwt_validation", Category: "http", RequiredKeys: []string{"token"}, OptionalKeys: []string{"header", "algorithm", "claims", "jti", "token_id", "authorization", "headers"}, Description: "JWT token validation event"},
		{Type: "token_event", Category: "http", RequiredKeys: []string{"token"}, OptionalKeys: []string{"header", "algorithm", "claims", "jti", "token_id", "authorization", "headers"}, Description: "Token event (alias for jwt_validation)"},
		{Type: "scan", Category: "http", OptionalKeys: []string{"payload", "payload_size", "prompt"}, Description: "Text sent with 1sec scan, read by the web attack and AI prompt rules"},
		{Type: "query", Category: "http", RequiredKeys: []string{}, OptionalKeys: []string{"path", "body", "query"}, Description: "Generic query event for injection scanning"},
		{Type: "file_upload", Category: "http", RequiredKeys: []string{}, OptionalKeys: []string{"filename", "content_type", "file_name", "upload_name", "mime_type", "declared_format", "declared_type", "file_type", "upload_path", "destination", "stored_path", "path", "url"}, Description: "File upload for binary analysis (uses RawData)"},

		// ── Process & Runtime ───────────────────────────────────────────
		{Type: "process_start", Category: "runtime", RequiredKeys: []string{"process_name"}, OptionalKeys: []string{"executable_path", "process_start_time", "parent_process_id", "process_uid", "command_line", "parent_process", "pid", "user"}, Description: "Process started"},
		{Type: "process_exec", Category: "runtime", RequiredKeys: []string{"process_name"}, OptionalKeys: []string{"command_line", "parent_process", "path", "executable_path", "hash", "expected_hash", "validated_hash", "executed_hash", "validated_path", "executed_path"}, Description: "Process execution"},
		{Type: "file_change", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"action", "hash", "old_hash", "new_path", "process_name", "entropy", "partial_encryption", "bytes_encrypted", "file_size", "encryption_pattern", "entropy_before"}, Description: "File modification detected"},
		{Type: "file_modified", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"process_name", "entropy", "new_path", "partial_encryption", "bytes_encrypted", "file_size", "encryption_pattern", "entropy_before"}, Description: "File modified (with optional entropy for ransomware)"},
		{Type: "file_created", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"process_name"}, Description: "File created"},
		{Type: "file_deleted", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"process_name"}, Description: "File deleted"},
		{Type: "file_renamed", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"process_name", "new_path", "entropy", "partial_encryption", "bytes_encrypted", "file_size", "encryption_pattern", "entropy_before"}, Description: "File renamed"},
		{Type: "privilege_change", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"user", "action", "target", "user_id", "old_role", "new_role", "granted_by", "permission"}, Description: "Privilege escalation event"},
		{Type: "setuid", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"user", "target", "action", "path", "change_type", "process_name", "hash", "expected_hash"}, Description: "Setuid change"},
		{Type: "capability_change", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"user", "action", "target"}, Description: "Linux capability change"},
		{Type: "container_event", Category: "runtime", RequiredKeys: []string{"action"}, OptionalKeys: []string{"container_id"}, Description: "Container lifecycle event"},
		{Type: "memory_injection", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"technique", "target_process", "source_process", "target_pid"}, Description: "Memory injection detected"},
		{Type: "process_hollowing", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"target_process", "source_process", "technique", "target_pid"}, Description: "Process hollowing detected"},
		{Type: "dll_injection", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"target_process", "source_process", "technique", "target_pid"}, Description: "DLL injection detected"},
		{Type: "persistence_created", Category: "runtime", RequiredKeys: []string{"name"}, OptionalKeys: []string{"command", "user", "path", "action", "source_process", "vendor_level"}, Description: "Persistence mechanism created"},
		{Type: "scheduled_task", Category: "runtime", RequiredKeys: []string{"name"}, OptionalKeys: []string{"command", "working_directory", "user", "path", "action", "source_process", "vendor_level"}, Description: "Scheduled task created/modified"},
		{Type: "wmi_subscription", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"name", "command", "user", "path"}, Description: "WMI event subscription"},
		{Type: "registry_run_key", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"path", "command", "name", "user", "action", "source_process", "vendor_level"}, Description: "Registry run key modification"},
		{Type: "startup_item", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"name", "command", "user", "path", "action", "source_process", "vendor_level"}, Description: "Startup item created"},
		{Type: "cron_job", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"name", "command", "user", "path", "action", "source_process", "vendor_level"}, Description: "Cron job created/modified"},
		{Type: "systemd_service", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"name", "command", "user", "path", "action", "source_process", "vendor_level"}, Description: "Systemd service created/modified"},
		{Type: "firmware_event", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"component", "hash", "expected_hash", "secure_boot", "action"}, Description: "Firmware/UEFI event"},
		{Type: "uefi_event", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"component", "hash", "expected_hash", "action", "secure_boot"}, Description: "UEFI event"},
		{Type: "bootloader_change", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"component", "hash", "action", "expected_hash", "secure_boot"}, Description: "Bootloader modification"},
		{Type: "windows_service", Category: "runtime", RequiredKeys: []string{"name"}, OptionalKeys: []string{"command", "user", "action", "start_type", "service_type", "reported_by"}, Description: "A Windows service was installed"},
		{Type: "powershell_script", Category: "runtime", RequiredKeys: []string{"script_rule"}, OptionalKeys: []string{"script_excerpt", "script_id", "other_rules", "path", "user_sid", "pid", "script_cut", "reported_by"}, Description: "A PowerShell script matched a rule"},
		{Type: "log_cleared", Category: "runtime", RequiredKeys: []string{"log"}, OptionalKeys: []string{"user", "saved_first", "reported_by"}, Description: "An event log was erased"},
		{Type: "audit_policy_change", Category: "runtime", RequiredKeys: []string{"removed"}, OptionalKeys: []string{"user", "reported_by"}, Description: "The system stopped recording some events"},
		{Type: "protection_change", Category: "runtime", RequiredKeys: []string{"change"}, OptionalKeys: []string{"setting", "value", "user", "product", "reported_by"}, Description: "Settings of the virus protection changed"},
		{Type: "account_change", Category: "runtime", RequiredKeys: []string{"account", "action"}, OptionalKeys: []string{"user", "weakened", "caller_computer", "reported_by"}, Description: "An account was enabled, disabled, locked, deleted or changed"},
		{Type: "share_write", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"user", "share", "reported_by"}, Description: "A program file was written over the network"},
		{Type: "registry_change", Category: "runtime", RequiredKeys: []string{"path"}, OptionalKeys: []string{"lead", "value", "process_name", "executable_path", "user", "reported_by"}, Description: "A guarded registry value changed"},
		{Type: "sysmon_lead", Category: "runtime", RequiredKeys: []string{"lead"}, OptionalKeys: []string{"path", "process_name", "executable_path", "user", "pipe", "signature", "reported_by"}, Description: "A less common record of Sysmon"},
		{Type: "external_finding", Category: "runtime", RequiredKeys: []string{"rule"}, OptionalKeys: []string{"audit_record", "finding_id", "resource", "account_id", "region", "description", "sample", "reported_by", "vendor_level", "rule_id", "techniques", "process_name", "command_line", "path", "user", "host_id", "connection", "dest_port", "protocol", "category", "message", "action", "dest_host", "flow_id"}, Description: "Rule match reported by another security tool"},
		{Type: "fileless_execution", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"process_name", "command_line", "parent_process", "script_content"}, Description: "Fileless execution detected"},
		{Type: "powershell_exec", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"command_line", "process_name", "parent_process", "script_content"}, Description: "PowerShell execution"},
		{Type: "wmi_exec", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"command_line", "technique", "username", "auth_protocol", "ticket_type", "encryption_type", "service_name", "ticket_lifetime", "process_name", "parent_process", "script_content"}, Description: "WMI execution"},
		{Type: "mshta_exec", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"command_line", "process_name", "parent_process", "script_content"}, Description: "MSHTA execution"},

		// ── Ransomware ──────────────────────────────────────────────────
		{Type: "network_egress", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"bytes", "destination"}, Description: "Network egress for exfiltration detection"},
		{Type: "data_transfer", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"bytes", "destination"}, Description: "Data transfer event"},
		{Type: "upload", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"bytes", "destination"}, Description: "Upload event"},
		{Type: "canary_triggered", Category: "ransomware", RequiredKeys: []string{"canary_path"}, OptionalKeys: []string{"process_name"}, Description: "Canary file accessed"},
		{Type: "process_execution", Category: "ransomware", RequiredKeys: []string{"command_line"}, OptionalKeys: []string{"process_name"}, Description: "Process execution for ransomware command detection"},
		{Type: "command_execution", Category: "ransomware", RequiredKeys: []string{"command_line"}, OptionalKeys: []string{"process_name"}, Description: "Command execution event"},
		{Type: "shadow_copy_delete", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"method", "command_line", "process_name", "target"}, Description: "Shadow copy / VSS deletion"},
		{Type: "vss_manipulation", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"method", "process_name", "target"}, Description: "VSS manipulation"},
		{Type: "backup_destruction", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"target", "method", "backup_type", "process_name", "action"}, Description: "Backup destruction detected"},
		{Type: "backup_delete", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"target", "backup_type", "process_name", "action"}, Description: "Backup deletion"},
		{Type: "wiper_activity", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"target", "method", "wiper_type", "process_name", "bytes_written", "offset", "write_pattern"}, Description: "Wiper activity detected"},
		{Type: "disk_write", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"target", "wiper_type", "process_name", "bytes_written", "offset", "write_pattern"}, Description: "Direct disk write"},
		{Type: "mbr_write", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"target", "wiper_type", "process_name", "bytes_written", "offset", "write_pattern"}, Description: "MBR write detected"},
		{Type: "partition_write", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"target", "wiper_type", "process_name", "bytes_written", "offset", "write_pattern"}, Description: "Partition table write"},

		// ── IoT / OT ────────────────────────────────────────────────────
		{Type: "management_access", Category: "iot", RequiredKeys: []string{"target", "action", "operator", "identity_verified"}, OptionalKeys: []string{"command", "username"}, Description: "Management access with identity verified by a trusted gateway"},
		{Type: "management_exposure", Category: "iot", RequiredKeys: []string{"target", "publicly_reachable"}, OptionalKeys: []string{"device_id", "vendor"}, Description: "Management-interface exposure reported by a trusted inventory integration"},
		{Type: "device_connect", Category: "iot", RequiredKeys: []string{"device_id"}, OptionalKeys: []string{"device_type", "mac_address", "firmware_version", "vendor", "protocol", "username", "password", "command", "action", "identity_verified", "dst_zone", "src_zone", "zone", "status"}, Description: "IoT device connection"},
		{Type: "device_activity", Category: "iot", RequiredKeys: []string{"device_id"}, OptionalKeys: []string{"device_type", "protocol", "mac_address", "firmware_version", "vendor", "username", "password", "command", "action", "identity_verified", "dst_zone", "src_zone", "zone", "status"}, Description: "IoT device activity"},
		{Type: "iot_traffic", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"device_id", "protocol", "mac_address", "firmware_version", "device_type", "vendor", "username", "password", "command", "action"}, Description: "IoT network traffic"},
		{Type: "protocol_message", Category: "iot", RequiredKeys: []string{"protocol"}, OptionalKeys: []string{"payload", "payload_size", "function_code", "function_name", "type_id", "cause", "object_class", "direction", "command", "value", "target", "address", "quantity", "unit_id", "dest_port", "device_id", "substation", "station", "site", "src_zone", "dst_zone", "operator"}, Description: "OT protocol message (Modbus/DNP3/S7/CIP/IEC 104/OPCUA/BACnet/MQTT/CoAP)"},
		{Type: "firmware_update", Category: "iot", RequiredKeys: []string{"device_id"}, OptionalKeys: []string{"firmware_version", "firmware_hash", "expected_hash", "observed_at", "vendor", "model", "release_train", "mac_address", "action", "command", "operation", "command_line", "username", "user", "operator", "identity_verified", "src_zone", "device_type"}, Description: "Firmware update event"},
		{Type: "firmware_check", Category: "iot", RequiredKeys: []string{"device_id"}, OptionalKeys: []string{"firmware_version", "firmware_hash", "observed_at", "vendor", "model", "release_train", "mac_address", "expected_hash"}, Description: "Firmware integrity check"},
		{Type: "ot_command", Category: "iot", RequiredKeys: []string{"protocol"}, OptionalKeys: []string{"command", "function_code", "target", "value", "operator", "identity_verified", "action", "src_zone", "dst_zone", "process_name", "device_id", "substation", "station", "station_id", "site", "common_address", "type_id", "function_name", "device_type"}, Description: "OT/SCADA command"},
		{Type: "scada_command", Category: "iot", RequiredKeys: []string{"protocol"}, OptionalKeys: []string{"command", "target", "value", "operator", "identity_verified", "function_code", "action", "src_zone", "dst_zone", "process_name", "device_id", "substation", "station", "station_id", "site", "common_address", "type_id", "function_name", "device_type"}, Description: "SCADA command"},
		{Type: "plc_command", Category: "iot", RequiredKeys: []string{"protocol"}, OptionalKeys: []string{"command", "target", "operator", "identity_verified", "function_code", "value", "action", "src_zone", "dst_zone", "process_name", "device_id", "substation", "station", "station_id", "site", "common_address", "type_id", "function_name", "device_type"}, Description: "PLC command"},
		{Type: "network_flow", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"src_zone", "dst_zone", "dest_port", "protocol", "device_id", "domain", "query_type", "query_length", "auth_protocol", "ticket_type", "username", "service_name", "amplification_factor", "bytes_out", "bytes_in", "dest_host", "host", "headers", "user_agent", "process_name"}, Description: "Network flow for segmentation enforcement"},
		{Type: "iot_network", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"src_zone", "dst_zone", "device_id", "dest_port", "protocol"}, Description: "IoT network flow"},

		// ── Supply Chain ────────────────────────────────────────────────
		{Type: "package_install", Category: "supply_chain", RequiredKeys: []string{"package_name"}, OptionalKeys: []string{"version", "registry", "hash", "expected_hash", "scope", "install_script", "preinstall_script", "postinstall_script", "package_json", "build_log", "code_snippet", "artifact_content", "artifact_preview", "diff", "provenance", "new_dependencies", "added_dependencies", "files", "file_list", "new_files", "added_files", "artifact_name"}, Description: "Package installation"},
		{Type: "build_artifact", Category: "supply_chain", RequiredKeys: []string{"artifact_name"}, OptionalKeys: []string{"signature", "provenance", "hash", "artifact_digest", "provenance_policy_result", "source_revision", "workflow_id", "issuer", "artifact_preview", "artifact_content", "code_snippet", "build_log", "files", "file_list", "new_files", "added_files", "diff"}, Description: "Build artifact event"},
		{Type: "artifact_deploy", Category: "supply_chain", RequiredKeys: []string{"artifact_name"}, OptionalKeys: []string{"signature", "provenance", "hash", "artifact_digest", "provenance_policy_result", "source_revision", "workflow_id", "issuer", "artifact_preview", "artifact_content", "code_snippet", "build_log", "expected_hash"}, Description: "Deployment artifact event"},
		{Type: "cicd_event", Category: "supply_chain", RequiredKeys: []string{"action"}, OptionalKeys: []string{"pipeline_name", "user", "pipeline_config", "script", "diff", "build_log"}, Description: "CI/CD pipeline event"},
		{Type: "sbom_scan", Category: "supply_chain", RequiredKeys: []string{}, OptionalKeys: []string{"vulnerability_count", "critical_count", "high_count", "findings", "build_log", "artifact_name", "action", "status", "stage", "environment", "deployed", "running", "in_use", "exploited", "known_exploited", "known_exploited_count", "exploited_count", "kev", "kev_count"}, Description: "SBOM vulnerability scan result"},

		// ── Cloud Posture ───────────────────────────────────────────────
		{Type: "config_change", Category: "cloud", RequiredKeys: []string{"resource"}, OptionalKeys: []string{"request_recorded", "result", "correlation_id", "resource_type", "change_type", "user", "old_value", "new_value", "action", "region", "error_code", "request", "policy_document", "provider", "public_access", "acl", "ingress_cidr", "port", "content", "service", "instance_type", "audit_record", "recipient_account", "actor_account", "account_id", "principal_id", "description", "reason", "message", "old_policy", "previous_policy", "assume_role_policy", "trust_policy"}, Description: "Cloud resource configuration change"},
		{Type: "resource_update", Category: "cloud", RequiredKeys: []string{"resource"}, OptionalKeys: []string{"resource_type", "change_type", "user", "old_value", "new_value", "action", "region", "error_code", "request", "policy_document", "provider", "public_access", "acl", "ingress_cidr", "port", "content", "description", "reason", "message", "old_policy", "previous_policy", "assume_role_policy", "trust_policy"}, Description: "Cloud resource update"},
		{Type: "iac_deploy", Category: "cloud", RequiredKeys: []string{"resource"}, OptionalKeys: []string{"resource_type", "change_type", "user", "old_value", "new_value", "action", "region", "error_code", "request", "policy_document", "provider", "public_access", "acl", "ingress_cidr", "port", "content", "description", "reason", "message", "old_policy", "previous_policy", "assume_role_policy", "trust_policy"}, Description: "Infrastructure-as-code deployment"},
		{Type: "config_scan", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"findings", "critical_count", "high_count", "resource", "scope_id", "region", "finding", "port", "observed_at", "scan_complete", "provider", "resource_type"}, Description: "Cloud configuration scan"},
		{Type: "posture_check", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"resource_type", "acl", "public_access", "ingress_cidr", "port", "publicly_accessible", "policy", "resource", "scope_id", "region", "finding", "observed_at", "scan_complete", "provider", "findings", "critical_count", "high_count"}, Description: "Cloud posture check"},
		{Type: "secret_detected", Category: "cloud", RequiredKeys: []string{"secret_type"}, OptionalKeys: []string{"location", "file", "content", "finding", "match", "matched", "value", "secret", "secret_value", "snippet", "raw"}, Description: "Secret/credential detected in code or config"},
		{Type: "credential_found", Category: "cloud", RequiredKeys: []string{"secret_type"}, OptionalKeys: []string{"location", "file", "content", "finding", "match", "matched", "value", "secret", "secret_value", "snippet", "raw"}, Description: "Credential found"},
		{Type: "log_entry", Category: "cloud", RequiredKeys: []string{"content"}, OptionalKeys: []string{"action", "resource", "user", "region", "error_code", "request", "policy_document", "new_value", "provider"}, Description: "Log entry for secret scanning"},
		{Type: "audit_log", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"groups", "impersonated_user", "namespace", "path", "claimed_addresses", "status_code", "dry_run", "selector", "request_recorded", "signer", "certificate_request", "started_action", "result", "correlation_id", "public_access", "ingress_cidr", "port", "auth_scope", "username", "content", "action", "resource", "user", "region", "error_code", "request", "policy_document", "new_value", "provider", "change_type", "service", "instance_type", "audit_record", "old_value", "recipient_account", "actor_account", "account_id", "principal_id", "resource_type", "description", "reason", "message", "assume_role_policy", "trust_policy"}, Description: "Audit log entry"},
		{Type: "policy_check", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"framework", "pass_count", "fail_count", "total_checks", "critical_count", "scope", "environment", "findings", "failed_checks"}, Description: "Compliance policy check"},
		{Type: "compliance_scan", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"framework", "pass_count", "fail_count", "total_checks", "critical_count", "scope", "environment", "findings", "failed_checks"}, Description: "Compliance scan result"},

		// ── LLM / AI ────────────────────────────────────────────────────
		{Type: "llm_input", Category: "ai", RequiredKeys: []string{"prompt"}, OptionalKeys: []string{"session_id", "user_id", "system_prompt", "context", "rag_context", "user_input", "source", "environment", "user_agent"}, Description: "LLM prompt input for injection/jailbreak scanning"},
		{Type: "llm_output", Category: "ai", RequiredKeys: []string{"output"}, OptionalKeys: []string{"session_id", "response"}, Description: "LLM output for data leakage scanning"},
		{Type: "llm_token_usage", Category: "ai", RequiredKeys: []string{"user_id", "tokens_used"}, OptionalKeys: []string{}, Description: "LLM token budget tracking"},
		{Type: "tool_call", Category: "ai", RequiredKeys: []string{"agent_id", "tool"}, OptionalKeys: []string{"outcome", "status", "executed", "blocked", "target", "action", "tool_args", "arguments", "args", "params", "payload", "input", "url", "server_url", "mcp_server_url", "route_uri", "target_url", "endpoint", "body", "connection", "user_id"}, Description: "AI agent tool call"},
		{Type: "function_call", Category: "ai", RequiredKeys: []string{"agent_id", "tool"}, OptionalKeys: []string{"outcome", "status", "executed", "blocked", "target", "action", "tool_args", "arguments", "args", "params", "payload", "input", "url", "server_url", "mcp_server_url", "route_uri", "target_url", "endpoint", "body", "connection", "user_id"}, Description: "AI agent function call"},

		// ── AI Containment ──────────────────────────────────────────────
		{Type: "agent_action", Category: "ai_containment", RequiredKeys: []string{"agent_id", "action"}, OptionalKeys: []string{"outcome", "status", "executed", "blocked", "tool", "target", "tool_args", "arguments", "args", "params", "payload", "input", "url", "server_url", "mcp_server_url", "route_uri", "target_url", "endpoint", "body", "connection", "user_id"}, Description: "AI agent action for policy enforcement"},
		{Type: "ai_api_call", Category: "ai_containment", RequiredKeys: []string{"endpoint"}, OptionalKeys: []string{"model", "user", "authorized"}, Description: "AI API call for shadow AI detection"},
		{Type: "agent_spawn", Category: "ai_containment", RequiredKeys: []string{"agent_id"}, OptionalKeys: []string{"parent_id", "capabilities", "parent_agent", "authorized", "executed", "delegation_chain"}, Description: "AI agent spawned"},

		// ── Agentic Web Access ──────────────────────────────────────────
		{Type: "agent_web_fetch", Category: "agentic_web", RequiredKeys: []string{"agent_id", "url"}, OptionalKeys: []string{"method", "accept_header", "response_content_type", "status_code", "content_hash", "domain", "response_size", "endpoint_url", "session_id"}, Description: "AI agent fetching web content (HTML, markdown, llms.txt)"},
		{Type: "agent_markdown_ingest", Category: "agentic_web", RequiredKeys: []string{"agent_id", "content"}, OptionalKeys: []string{"source_url", "domain", "content_hash", "content_length", "endpoint_type", "endpoint_url", "session_id"}, Description: "AI agent ingesting markdown content from llms.txt or Accept: text/markdown endpoints"},
		{Type: "agent_payment", Category: "agentic_web", RequiredKeys: []string{"agent_id", "amount", "recipient"}, OptionalKeys: []string{"currency", "protocol", "merchant_id", "network", "delegated_by", "spending_limit", "wallet_id", "authorized", "approved_by", "decision"}, Description: "AI agent initiating a payment (x402, crypto, or other)"},
		{Type: "agent_identity_delegation", Category: "agentic_web", RequiredKeys: []string{"agent_id", "delegated_by"}, OptionalKeys: []string{"scopes", "expires_at", "delegation_chain", "attestation", "attestation_verified", "connection", "grant_id"}, Description: "AI agent delegation; trusted verifier supplies boolean attestation_verified and an expiry bound to the agent and principal"},
		{Type: "x402_payment", Category: "agentic_web", RequiredKeys: []string{"amount", "recipient"}, OptionalKeys: []string{"agent_id", "currency", "network", "status_code", "merchant_id", "wallet_id", "protocol", "delegated_by", "spending_limit", "authorized", "approved_by", "decision"}, Description: "HTTP 402 payment protocol transaction"},
		{Type: "llms_txt_access", Category: "agentic_web", RequiredKeys: []string{"domain"}, OptionalKeys: []string{"agent_id", "content", "endpoint_url", "content_hash", "response_size", "url", "accept_header", "status_code", "source_url", "endpoint_type", "session_id"}, Description: "Access to a site's llms.txt or llms-full.txt endpoint"},

		// ── Token Vault (Auth0) ────────────────────────────────────────
		{Type: "token_exchange", Category: "token_vault", RequiredKeys: []string{"connection"}, OptionalKeys: []string{"agent_id", "subject_token_type", "scopes", "user_id", "authorized", "executed", "approval_required", "delegated_by", "delegation_chain"}, Description: "Auth0 Token Vault token exchange request (RFC 8693)"},
		{Type: "token_exchange_request", Category: "token_vault", RequiredKeys: []string{"connection"}, OptionalKeys: []string{"agent_id", "subject_token_type", "grant_type", "scopes"}, Description: "Token exchange request initiated"},
		{Type: "token_exchange_response", Category: "token_vault", RequiredKeys: []string{"connection", "success"}, OptionalKeys: []string{"error", "error_description", "scopes", "expires_in"}, Description: "Token exchange response received"},
		{Type: "connected_account_link", Category: "token_vault", RequiredKeys: []string{"user_id", "connection"}, OptionalKeys: []string{"scopes", "access_type"}, Description: "User linked a third-party account via Auth0 Connected Accounts"},
		{Type: "connected_account_unlink", Category: "token_vault", RequiredKeys: []string{"user_id", "connection"}, OptionalKeys: []string{}, Description: "User unlinked a third-party account"},
		{Type: "connected_account_usage", Category: "token_vault", RequiredKeys: []string{"user_id", "connection"}, OptionalKeys: []string{"agent_id", "action", "scopes"}, Description: "Connected account token used by an agent or application"},

		// ── Data Poisoning ──────────────────────────────────────────────
		{Type: "training_update", Category: "data_poisoning", RequiredKeys: []string{"dataset_id"}, OptionalKeys: []string{"hash", "change_percent", "record_count", "source", "dataset_config", "loader_config", "config", "content", "observed_at", "lineage_id"}, Description: "Training data update"},
		{Type: "dataset_update", Category: "data_poisoning", RequiredKeys: []string{"dataset_id"}, OptionalKeys: []string{"hash", "change_percent", "record_count", "source", "dataset_config", "loader_config", "config", "content", "observed_at", "lineage_id"}, Description: "Dataset update"},
		{Type: "rag_retrieval", Category: "data_poisoning", RequiredKeys: []string{"query"}, OptionalKeys: []string{"retrieved_content", "sources", "context", "source", "similarity_score"}, Description: "RAG retrieval for injection detection"},
		{Type: "inference_result", Category: "data_poisoning", RequiredKeys: []string{"model_id"}, OptionalKeys: []string{"confidence", "input_hash", "tensor_shape", "embedding_shape", "tensor_elements", "embedding_elements", "sparsity_ratio", "body", "predicted_class"}, Description: "Model inference result for drift and tensor metadata validation"},
		{Type: "model_inference", Category: "data_poisoning", RequiredKeys: []string{"model_id"}, OptionalKeys: []string{"confidence", "input_hash", "tensor_shape", "embedding_shape", "tensor_elements", "embedding_elements", "sparsity_ratio", "body", "endpoint", "model", "user", "authorized", "predicted_class"}, Description: "Model inference request/result for drift and tensor metadata validation"},
		{Type: "prediction", Category: "data_poisoning", RequiredKeys: []string{"model_id"}, OptionalKeys: []string{"confidence", "input_hash", "tensor_shape", "embedding_shape", "tensor_elements", "embedding_elements", "sparsity_ratio", "body", "predicted_class"}, Description: "Prediction event for drift and tensor metadata validation"},
		{Type: "model_update", Category: "data_poisoning", RequiredKeys: []string{"model_id"}, OptionalKeys: []string{"weight_hash", "expected_hash", "version", "source"}, Description: "Model weight update"},

		// ── Quantum / Crypto ────────────────────────────────────────────
		{Type: "tls_handshake", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"tls_version", "cipher_suite", "key_exchange", "server_name", "supported_groups", "proposed_curves", "protocol", "purpose", "offered_versions", "supported_versions", "client_max_version", "ja3", "ja3s", "ja4", "fingerprint", "flow_id"}, Description: "TLS handshake for weak crypto detection"},
		{Type: "tls_connection", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"tls_version", "cipher_suite", "key_exchange", "server_name", "supported_groups", "proposed_curves", "protocol", "purpose", "offered_versions", "supported_versions", "client_max_version"}, Description: "TLS connection event"},
		{Type: "crypto_usage", Category: "crypto", RequiredKeys: []string{"algorithm"}, OptionalKeys: []string{"key_size", "purpose", "component", "action", "operation", "event_name", "command", "key_name", "key_label", "key_id", "key_type", "resource", "destination_address", "to_address", "recipient", "destination", "new_destination", "new_address", "new_recipient", "first_time_destination", "destination_known", "whitelisted", "amount", "asset", "currency", "outcome", "status", "result"}, Description: "Cryptographic algorithm usage"},
		{Type: "certificate_event", Category: "crypto", RequiredKeys: []string{"domain"}, OptionalKeys: []string{"days_until_expiry", "days_until_valid", "chain_status", "lifetime_days", "key_algorithm", "key_size", "issuer", "signature_algorithm", "server_name", "purpose", "self_signed", "fingerprint", "known_fingerprint", "expected_fingerprint", "pinned_fingerprint", "fingerprint_changed", "finding", "reason", "requester_known", "in_inventory", "subject"}, Description: "Certificate event"},
		{Type: "crypto_inventory", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"algorithm", "key_size", "component", "observed_at", "asset_id", "owner_id"}, Description: "Crypto inventory scan"},
		{Type: "crypto_scan_finding", Category: "crypto", RequiredKeys: []string{"target", "check"}, OptionalKeys: []string{"detail", "fix", "kind", "title", "object", "lost", "more"}, Description: "A failed check of an own server or key file, from the scheduled scan"},
		{Type: "bulk_transfer", Category: "crypto", RequiredKeys: []string{"bytes_transferred"}, OptionalKeys: []string{"protocol", "cipher_suite", "key_exchange", "capture_type"}, Description: "Bulk data transfer for HNDL detection"},

		// ── Deepfake ────────────────────────────────────────────────────
		{Type: "audio_analysis", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"sample_rate", "caller_id", "claimed_identity", "duration_seconds", "audio_format", "channels"}, Description: "Audio for deepfake analysis (uses RawData)"},
		{Type: "video_analysis", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"frames", "codec", "fps", "claimed_identity", "channel"}, Description: "Video for deepfake analysis (uses RawData or Details.frames)"},
		{Type: "email_received", Category: "deepfake", RequiredKeys: []string{"sender"}, OptionalKeys: []string{"subject", "body", "sender_domain", "recipient", "headers", "message_id", "in_reply_to", "references", "quoted_content", "attachments", "attachment_details", "mail_source", "mail_incomplete", "picture_codes", "pictures_not_read"}, Description: "Email for phishing/BEC detection"},
		{Type: "message_received", Category: "deepfake", RequiredKeys: []string{"sender"}, OptionalKeys: []string{"body", "sender_domain", "subject", "headers", "message_id", "in_reply_to", "references", "quoted_content"}, Description: "Message for phishing detection"},
		{Type: "high_value_request", Category: "deepfake", RequiredKeys: []string{"request_type"}, OptionalKeys: []string{"amount", "requester", "claimed_identity", "urgency", "channel", "body", "sender_domain"}, Description: "High-value request for deepfake-assisted fraud"},

		// ── Also accepted ───────────────────────────────────────────────
		{Type: "agent_created", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "parent_id", "capabilities"}, Description: "Alias for agent_spawn"},
		{Type: "agent_error", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "error_type", "target_agent"}, Description: "An agent failed; target_agent is the agent it handed work to"},
		{Type: "agent_timeout", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "error_type", "target_agent"}, Description: "An agent ran out of time"},
		{Type: "agent_retry", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "error_type", "target_agent"}, Description: "An agent tried again after a failure"},
		{Type: "agent_goal", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "goal", "plan", "decision", "source"}, Description: "The goal an agent is working on"},
		{Type: "agent_plan", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "goal", "plan", "decision", "source", "action", "scope", "approval_required", "approval_given", "tool_count", "plan_steps", "delegate_to", "delegate_scope"}, Description: "The plan an agent made"},
		{Type: "agent_decision", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "goal", "plan", "decision", "source", "action", "scope", "approval_required", "approval_given", "tool_count", "plan_steps", "delegate_to", "delegate_scope"}, Description: "A decision an agent took"},
		{Type: "agent_impersonation", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "action", "impersonated_user", "approval_required"}, Description: "An agent acted as a person"},
		{Type: "approval_bypass", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "action", "impersonated_user", "approval_required"}, Description: "An agent acted without a required approval"},
		{Type: "agent_memory_write", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "content", "memory_type", "source", "session_id"}, Description: "Text saved to an agent's memory"},
		{Type: "context_update", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "content", "memory_type", "source", "session_id"}, Description: "Text added to an agent's context"},
		{Type: "rag_inject", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"agent_id", "content", "memory_type", "source", "session_id"}, Description: "Retrieved text added to an agent's context"},
		{Type: "llm_api_call", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"endpoint", "model", "user", "authorized"}, Description: "Alias for ai_api_call"},
		{Type: "mcp_tool_list", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"tool_name", "description", "server_name", "description_hash", "parameters"}, Description: "One tool from an MCP server's list"},
		{Type: "tool_register", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"tool_name", "description", "server_name", "description_hash", "parameters"}, Description: "A tool was offered to an agent"},
		{Type: "tool_update", Category: "ai_containment", RequiredKeys: []string{}, OptionalKeys: []string{"tool_name", "description", "server_name", "description_hash", "parameters"}, Description: "A tool offered to an agent changed"},
		{Type: "mcp_tool_content", Category: "ai_containment", RequiredKeys: []string{"finding"}, OptionalKeys: []string{"agent_id", "session_id", "tool_name", "server_name", "direction", "kinds", "orders", "hidden", "outcome"}, Description: "Planted orders or private data that the MCP gateway found in a tool call or its answer"},
		{Type: "assistant_settings_change", Category: "ai_containment", RequiredKeys: []string{"kind"}, OptionalKeys: []string{"changed", "assistant", "file_path", "server_name", "setting", "program", "server_url", "project", "detail", "fix", "more"}, Description: "A new or changed MCP server, hook or risky setting of an AI assistant on this computer, found by assistant_check"},
		{Type: "network_request", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"protocol", "dest_host", "user", "ticket_type", "kerberos_message", "krb_message_type", "message_type", "msg_type", "request_type", "event_id", "windows_event_id", "encryption_type", "ticket_encryption_type", "ticket_encryption", "TicketEncryptionType", "etype", "cipher", "encryption", "service_name", "spn", "service_principal_name", "sname", "ServiceName", "target_spn", "target_service", "service", "username", "client_principal", "TargetUserName", "account_name", "account", "ticket_lifetime", "ticket_lifetime_seconds", "ticket_lifetime_minutes", "ticket_lifetime_hours", "ticket_lifetime_days", "ticket_duration", "ticket_validity", "ticket_start", "ticket_start_time", "start_time", "valid_from", "ticket_end", "ticket_end_time", "end_time", "valid_until", "valid_to", "renew_lifetime", "ticket_renew_lifetime", "renewable_lifetime", "renew_till", "renew_until", "ticket_renew_till", "auth_protocol", "technique", "method", "operation", "rpc_operation", "rpc_method", "rpc_call", "function", "interface", "rpc_interface", "interface_uuid", "rpc_uuid", "uuid", "endpoint", "named_pipe", "host", "headers", "user_agent", "process_name", "dest_port", "bytes_out", "bytes_in", "application", "flow_id"}, Description: "Outgoing request, checked for AI services nobody approved"},
		{Type: "api_config", Category: "http", RequiredKeys: []string{}, OptionalKeys: []string{"path", "cors_origin", "cors_credentials", "error_body", "response_headers", "method"}, Description: "API settings, checked for weak CORS, headers and error pages"},
		{Type: "api_upstream_response", Category: "http", RequiredKeys: []string{}, OptionalKeys: []string{"upstream_url", "response_body", "status_code", "validated", "tls", "redirect_count"}, Description: "Answer from another service that your API uses"},
		{Type: "grpc_request", Category: "http", RequiredKeys: []string{}, OptionalKeys: []string{"path", "content_type", "metadata", "authorization", "user_role", "method", "user_id", "resource_id", "body", "query", "headers"}, Description: "gRPC request"},
		{Type: "token_revocation", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"username", "user_id", "session_id", "session_scope", "event_time", "jti", "token_id", "claims", "token", "authorization", "headers"}, Description: "A token was revoked; later use raises an alert"},
		{Type: "auth_downgrade", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"username", "from_method", "to_method", "reason"}, Description: "Sign-in fell back to a weaker method"},
		{Type: "passkey_auth", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"action", "method", "origin", "username", "attestation", "expected_origin", "previous_method"}, Description: "Sign-in with a passkey"},
		{Type: "passkey_register", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"action", "method", "origin", "username", "attestation", "expected_origin", "previous_method"}, Description: "A passkey was added to an account"},
		{Type: "webauthn_ceremony", Category: "auth", RequiredKeys: []string{}, OptionalKeys: []string{"action", "method", "origin", "username", "attestation", "expected_origin", "previous_method"}, Description: "WebAuthn sign-in or registration"},
		{Type: "container_config", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"image", "run_as_root", "read_only_root_fs", "capabilities", "namespace"}, Description: "Settings of a container"},
		{Type: "pod_security", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"image", "run_as_root", "read_only_root_fs", "capabilities", "namespace"}, Description: "Security settings of a Kubernetes pod"},
		{Type: "k8s_admission", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"audit_record", "provider", "groups", "impersonated_user", "resource_type", "path", "claimed_addresses", "status_code", "error_code", "dry_run", "selector", "request_recorded", "host_access", "containers", "mounts", "owner", "hooks", "static_pod", "namespace", "resource", "user", "action", "role", "verbs", "resources", "privileged", "host_network", "host_pid", "policy_action", "capabilities", "service_account", "apparmor_profile", "apparmor_policy", "seccomp_profile", "seccomp_policy", "operation", "restore_name", "backup_name", "annotations"}, Description: "Kubernetes admission request"},
		{Type: "k8s_network_policy", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"audit_record", "provider", "groups", "impersonated_user", "resource_type", "path", "claimed_addresses", "status_code", "error_code", "dry_run", "selector", "request_recorded", "open_ingress", "namespace", "resource", "user", "action", "role", "verbs", "resources", "privileged", "host_network", "host_pid", "policy_action", "capabilities", "service_account", "apparmor_profile", "apparmor_policy", "seccomp_profile", "seccomp_policy", "operation", "restore_name", "backup_name", "annotations"}, Description: "Kubernetes network policy change"},
		{Type: "k8s_rbac_change", Category: "cloud", RequiredKeys: []string{}, OptionalKeys: []string{"audit_record", "provider", "groups", "impersonated_user", "resource_type", "path", "claimed_addresses", "status_code", "error_code", "dry_run", "selector", "request_recorded", "role_kind", "subjects", "rules", "namespace", "resource", "user", "action", "role", "verbs", "resources", "privileged", "host_network", "host_pid", "policy_action", "capabilities", "service_account", "apparmor_profile", "apparmor_policy", "seccomp_profile", "seccomp_policy", "operation", "restore_name", "backup_name", "annotations"}, Description: "Kubernetes role or binding change"},
		{Type: "context_injection", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"query", "retrieved_content", "sources"}, Description: "Text added to a model's context from a document store"},
		{Type: "data_ingestion", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"dataset_id", "hash", "change_percent", "record_count", "source", "dataset_config", "loader_config", "config", "content", "observed_at", "lineage_id"}, Description: "Records loaded into a training dataset"},
		{Type: "dataset_change", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"dataset_id", "hash", "change_percent", "record_count", "source", "dataset_config", "loader_config", "config", "content", "observed_at", "lineage_id"}, Description: "Alias for dataset_update"},
		{Type: "training_data_update", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"dataset_id", "hash", "change_percent", "record_count", "source", "dataset_config", "loader_config", "config", "content", "observed_at", "lineage_id"}, Description: "Alias for training_update"},
		{Type: "llms_txt_fetch", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"domain", "content_hash", "url", "content_length", "agent_id"}, Description: "Copy of a site's llms.txt, checked for unexpected changes"},
		{Type: "markdown_endpoint_fetch", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"domain", "content_hash", "url", "content_length", "agent_id"}, Description: "Copy of a site's markdown page, checked for unexpected changes"},
		{Type: "model_deploy", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"model_id", "weight_hash", "expected_hash", "version", "source"}, Description: "A model went live"},
		{Type: "weight_change", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"model_id", "weight_hash", "expected_hash", "version", "source"}, Description: "A model's weights changed"},
		{Type: "model_download", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"model_name", "registry", "hash", "signature", "download_count", "author", "created_days_ago", "artifact_preview", "content", "model_preview", "model_config", "filename", "artifact_name", "expected_hash", "file_size"}, Description: "A model was downloaded"},
		{Type: "model_registry", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"model_name", "registry", "hash", "signature", "download_count", "author", "created_days_ago", "artifact_preview", "content", "model_preview", "model_config", "filename", "artifact_name"}, Description: "A model's entry in a registry"},
		{Type: "rag_query", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"query", "retrieved_content", "sources"}, Description: "Alias for rag_retrieval"},
		{Type: "audio_message", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"sample_rate", "caller_id", "claimed_identity", "duration_seconds", "audio_format", "channels"}, Description: "Recorded voice message (uses RawData)"},
		{Type: "audio_upload", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"sample_rate", "caller_id", "claimed_identity", "duration_seconds", "audio_format", "channels"}, Description: "Uploaded audio (uses RawData)"},
		{Type: "voice_call", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"sample_rate", "caller_id", "claimed_identity", "duration_seconds", "audio_format", "channels"}, Description: "Voice call (uses RawData)"},
		{Type: "video_call", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"frames", "codec", "fps", "claimed_identity", "channel"}, Description: "Video call (uses RawData or Details.frames)"},
		{Type: "video_upload", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"frames", "codec", "fps", "claimed_identity", "channel"}, Description: "Uploaded video (uses RawData or Details.frames)"},
		{Type: "email_sent", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"sender", "subject", "body", "sender_domain", "headers", "message_id", "in_reply_to", "references", "quoted_content"}, Description: "Outgoing email"},
		{Type: "executive_request", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"request_type", "amount", "requester", "claimed_identity", "urgency", "channel", "body", "sender_domain"}, Description: "Request made in a manager's name"},
		{Type: "urgent_request", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"request_type", "amount", "requester", "claimed_identity", "urgency", "channel", "body", "sender_domain"}, Description: "Request that asks for quick action"},
		{Type: "wire_transfer_request", Category: "deepfake", RequiredKeys: []string{}, OptionalKeys: []string{"request_type", "amount", "requester", "claimed_identity", "urgency", "channel", "body", "sender_domain", "references", "reference"}, Description: "Request to send money"},
		{Type: "account_created", Category: "identity", RequiredKeys: []string{}, OptionalKeys: []string{"user_id", "username", "subject_id", "event_time", "email", "name", "source", "created_by"}, Description: "Alias for user_created"},
		{Type: "identity_created", Category: "identity", RequiredKeys: []string{}, OptionalKeys: []string{"user_id", "username", "subject_id", "event_time", "email", "name", "source", "created_by"}, Description: "Alias for user_created"},
		{Type: "kyc_check", Category: "identity", RequiredKeys: []string{}, OptionalKeys: []string{"user_id", "method", "result", "subject_id"}, Description: "Alias for identity_verification"},
		{Type: "permission_grant", Category: "identity", RequiredKeys: []string{}, OptionalKeys: []string{"action", "user_id", "old_role", "new_role", "granted_by", "permission", "mailbox", "mailbox_right", "shared_with", "shared_file"}, Description: "A permission was given to a user"},
		{Type: "firmware_boot", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"device_id", "implant_type", "bootloader", "persistence_method", "survives_factory_reset", "firmware_hash", "expected_hash"}, Description: "Firmware check while a device starts"},
		{Type: "firmware_flash", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"device_id", "implant_type", "bootloader", "persistence_method", "survives_factory_reset", "firmware_hash", "expected_hash", "action", "command", "operation", "command_line", "username", "user", "operator", "identity_verified", "src_zone", "device_type", "vendor", "firmware_version"}, Description: "New firmware was written to a device"},
		{Type: "ot_wiper", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"device_id", "wiper_type", "target_protocol", "action", "target", "process_name"}, Description: "Destructive program on industrial equipment"},
		{Type: "ics_destructive", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"device_id", "wiper_type", "target_protocol", "action", "target", "process_name"}, Description: "Alias for ot_wiper"},
		{Type: "ot_coordinated", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"protocols", "attack_phase", "target_count", "device_id", "threat_group"}, Description: "Attack on industrial equipment over several protocols"},
		{Type: "multi_protocol_attack", Category: "iot", RequiredKeys: []string{}, OptionalKeys: []string{"protocols", "attack_phase", "target_count", "device_id", "threat_group"}, Description: "Alias for ot_coordinated"},
		{Type: "prompt", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"prompt", "session_id", "user_id", "system_prompt", "context", "rag_context", "user_input"}, Description: "Alias for llm_input"},
		{Type: "llm_request", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"prompt", "session_id", "user_id", "system_prompt", "context", "rag_context", "user_input"}, Description: "Alias for llm_input"},
		{Type: "completion", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"output", "session_id", "response"}, Description: "Alias for llm_output"},
		{Type: "llm_response", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"output", "session_id", "response"}, Description: "Alias for llm_output"},
		{Type: "embedding_query", Category: "data_poisoning", RequiredKeys: []string{}, OptionalKeys: []string{"query", "retrieved_content", "context", "source", "similarity_score"}, Description: "Search in a vector store"},
		{Type: "document_upload", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"raw_data", "text_content", "content_type", "filename", "raw_bytes"}, Description: "Document given to a model"},
		{Type: "file_attachment", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"raw_data", "text_content", "content_type", "filename", "raw_bytes"}, Description: "File given to a model"},
		{Type: "image_input", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"raw_data", "text_content", "content_type", "filename", "raw_bytes"}, Description: "Image given to a model"},
		{Type: "llm_citation", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"content", "output", "claim_type"}, Description: "Source that a model named"},
		{Type: "llm_factual_claim", Category: "ai", RequiredKeys: []string{}, OptionalKeys: []string{"content", "output", "claim_type"}, Description: "Statement of fact that a model made"},
		{Type: "amplification_attack", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"protocol", "amplification_factor", "reflector_ip", "bytes_received"}, Description: "Reflected traffic reported by a network sensor"},
		{Type: "reflection_attack", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"protocol", "amplification_factor", "reflector_ip", "bytes_received"}, Description: "Alias for amplification_attack"},
		{Type: "connection_attempt", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"dest_port"}, Description: "Attempt to open a connection"},
		{Type: "connection_established", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"dest_port", "protocol", "bytes_out", "bytes_in", "duration_ms", "packet_anomalies"}, Description: "Alias for network_connection"},
		{Type: "port_scan", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"dest_port"}, Description: "Connection seen by a scan sensor; send one per port"},
		{Type: "syn_scan", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"dest_port"}, Description: "Half-open connection seen by a scan sensor; send one per port"},
		{Type: "lateral_movement", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"ticket_type", "encryption_type", "service_name", "ticket_lifetime", "username", "technique", "auth_protocol", "kerberos_message", "krb_message_type", "message_type", "msg_type", "request_type", "event_id", "windows_event_id", "ticket_encryption_type", "ticket_encryption", "TicketEncryptionType", "etype", "cipher", "encryption", "spn", "service_principal_name", "sname", "ServiceName", "target_spn", "target_service", "service", "user", "client_principal", "TargetUserName", "account_name", "account", "ticket_lifetime_seconds", "ticket_lifetime_minutes", "ticket_lifetime_hours", "ticket_lifetime_days", "ticket_duration", "ticket_validity", "ticket_start", "ticket_start_time", "start_time", "valid_from", "ticket_end", "ticket_end_time", "end_time", "valid_until", "valid_to", "renew_lifetime", "ticket_renew_lifetime", "renewable_lifetime", "renew_till", "renew_until", "ticket_renew_till", "protocol", "method", "operation", "rpc_operation", "rpc_method", "rpc_call", "function", "interface", "rpc_interface", "interface_uuid", "rpc_uuid", "uuid", "endpoint", "named_pipe"}, Description: "Movement from one internal computer to another"},
		{Type: "psexec", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"ticket_type", "encryption_type", "service_name", "ticket_lifetime", "username", "technique", "auth_protocol"}, Description: "Remote command through PsExec"},
		{Type: "ssh_connection", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"ticket_type", "encryption_type", "service_name", "ticket_lifetime", "username", "technique", "auth_protocol", "client_software", "server_software", "hassh", "signed_in"}, Description: "SSH connection between computers"},
		{Type: "winrm_connection", Category: "network", RequiredKeys: []string{}, OptionalKeys: []string{"ticket_type", "encryption_type", "service_name", "ticket_lifetime", "username", "technique", "auth_protocol"}, Description: "WinRM connection between computers"},
		{Type: "bulk_data_transfer", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"bytes_transferred", "protocol", "cipher_suite", "key_exchange", "capture_type"}, Description: "Alias for bulk_transfer"},
		{Type: "encrypted_exfiltration", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"bytes_transferred", "protocol", "cipher_suite", "key_exchange", "capture_type"}, Description: "Large encrypted transfer to an outside address"},
		{Type: "traffic_capture", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"bytes_transferred", "protocol", "cipher_suite", "key_exchange", "capture_type"}, Description: "Copy of encrypted traffic was made"},
		{Type: "cert_issued", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"domain", "days_until_expiry", "lifetime_days", "key_algorithm", "key_size", "issuer", "signature_algorithm", "server_name", "purpose", "self_signed", "fingerprint", "known_fingerprint", "expected_fingerprint", "pinned_fingerprint", "fingerprint_changed", "finding", "reason", "requester_known", "in_inventory"}, Description: "A certificate was issued"},
		{Type: "cert_expiry", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"domain", "days_until_expiry", "lifetime_days", "key_algorithm", "key_size", "issuer", "signature_algorithm"}, Description: "A certificate is about to expire"},
		{Type: "crypto_scan", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"algorithm", "key_size", "component", "observed_at", "asset_id", "owner_id"}, Description: "Alias for crypto_inventory"},
		{Type: "encryption_operation", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"algorithm", "key_size", "purpose", "component", "action", "operation", "event_name", "command", "key_name", "key_label", "key_id", "key_type", "resource", "destination_address", "to_address", "recipient", "destination", "new_destination", "new_address", "new_recipient", "first_time_destination", "destination_known", "whitelisted", "amount", "asset", "currency", "outcome", "status", "result"}, Description: "Data was encrypted"},
		{Type: "key_generation", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"algorithm", "key_size", "purpose", "component", "action", "operation", "event_name", "command", "key_name", "key_label", "key_id", "key_type", "resource", "outcome", "status", "result"}, Description: "A key was made"},
		{Type: "ssl_connection", Category: "crypto", RequiredKeys: []string{}, OptionalKeys: []string{"tls_version", "cipher_suite", "key_exchange", "server_name", "supported_groups", "proposed_curves", "protocol", "purpose", "offered_versions", "supported_versions", "client_max_version"}, Description: "Alias for tls_connection"},
		{Type: "backup_status", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"backup_id", "restore_test_backup_id", "restore_test_result", "backup_at", "restore_test_at", "asset_id"}, Description: "Result of a backup and its restore test"},
		{Type: "credential_access", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"technique", "tool_name", "process_name", "target", "path", "file_path", "executable_path", "action", "granted_access", "call_trace", "hostname", "method", "operation", "rpc_operation", "rpc_method", "rpc_call", "function", "protocol", "interface", "rpc_interface", "interface_uuid", "rpc_uuid", "uuid", "service_name", "endpoint", "named_pipe", "properties", "object_properties", "access_rights", "username"}, Description: "Access to saved passwords or tickets"},
		{Type: "credential_dump", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"technique", "tool_name", "process_name", "target", "path", "executable_path", "action", "granted_access", "hostname"}, Description: "Saved passwords or tickets were copied out"},
		{Type: "esxi_command", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"action", "vm_name", "datastore", "process_name", "command_line", "vm_count", "hostname"}, Description: "Command on an ESXi host"},
		{Type: "hypervisor_activity", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"action", "vm_name", "datastore", "process_name", "command_line", "vm_count", "hostname"}, Description: "Action on a virtual machine host"},
		{Type: "vm_encryption", Category: "ransomware", RequiredKeys: []string{}, OptionalKeys: []string{"action", "vm_name", "datastore", "process_name", "command_line", "vm_count", "hostname"}, Description: "Virtual machine disks were encrypted"},
		{Type: "driver_load", Category: "runtime", RequiredKeys: []string{}, OptionalKeys: []string{"driver_name", "path", "process_name", "hash"}, Description: "A driver was loaded"},
		{Type: "dependency_add", Category: "supply_chain", RequiredKeys: []string{}, OptionalKeys: []string{"package_name", "version", "registry", "hash", "expected_hash", "scope", "install_script", "preinstall_script", "postinstall_script", "package_json", "build_log", "code_snippet", "artifact_content", "artifact_preview", "diff", "provenance", "new_dependencies", "added_dependencies", "files", "file_list", "new_files", "added_files", "artifact_name"}, Description: "A dependency was added"},
		{Type: "package_update", Category: "supply_chain", RequiredKeys: []string{}, OptionalKeys: []string{"package_name", "version", "registry", "hash", "expected_hash", "scope", "install_script", "preinstall_script", "postinstall_script", "package_json", "build_log", "code_snippet", "artifact_content", "artifact_preview", "diff", "provenance", "new_dependencies", "added_dependencies", "files", "file_list", "new_files", "added_files", "artifact_name"}, Description: "A package was updated"},
		{Type: "pipeline_config_change", Category: "supply_chain", RequiredKeys: []string{}, OptionalKeys: []string{"action", "pipeline_name", "user", "pipeline_config", "script", "diff", "build_log"}, Description: "A build pipeline's settings changed"},
		{Type: "pipeline_run", Category: "supply_chain", RequiredKeys: []string{}, OptionalKeys: []string{"action", "pipeline_name", "user", "pipeline_config", "script", "diff", "build_log"}, Description: "A build pipeline ran"},

		// ── Syslog (catch-all) ──────────────────────────────────────────
		{Type: "syslog_event", Category: "syslog", RequiredKeys: []string{}, OptionalKeys: []string{"syslog_facility", "syslog_severity", "syslog_hostname", "syslog_app"}, Description: "Unclassified syslog event"},
	}
	for i := range schemas {
		pidKeys := []string{"process_id", "pid"}
		switch schemas[i].Type {
		case "process_start", "process_exec", "fileless_execution", "powershell_exec", "wmi_exec", "mshta_exec":
		case "memory_injection", "process_hollowing", "dll_injection":
			pidKeys = []string{"source_pid"}
		default:
			continue
		}
		for _, key := range append(pidKeys, "process_host", "hostname", "syslog_hostname", "host_id", "container_id", "pid_namespace") {
			if !slices.Contains(schemas[i].OptionalKeys, key) {
				schemas[i].OptionalKeys = append(schemas[i].OptionalKeys, key)
			}
		}
	}
	return schemas
}

// EventSchemaMap returns schemas indexed by event type for fast lookup.
func EventSchemaMap() map[string]EventSchema {
	schemas := CanonicalEventSchemas()
	m := make(map[string]EventSchema, len(schemas))
	for _, s := range schemas {
		m[s.Type] = s
	}
	return m
}

// eventSchemas is built once and only read. EventSchemaMap returns a copy.
var eventSchemas = sync.OnceValue(EventSchemaMap)

// EventSchemaFor returns the schema for one event type.
func EventSchemaFor(eventType string) (EventSchema, bool) {
	schema, ok := eventSchemas()[eventType]
	return schema, ok
}

// ValidateEvent checks that a SecurityEvent has the required Details keys for
// its declared Type. Returns a list of missing keys (empty = valid).
func ValidateEvent(event *SecurityEvent) []string {
	schema, ok := EventSchemaFor(event.Type)
	if !ok {
		return nil // unknown type — no schema to validate against
	}
	var missing []string
	for _, key := range schema.RequiredKeys {
		if event.Details == nil {
			missing = append(missing, key)
			continue
		}
		val, exists := event.Details[key]
		if !exists {
			missing = append(missing, key)
			continue
		}
		// Check for empty string values
		if str, ok := val.(string); ok && str == "" {
			missing = append(missing, key)
		}
	}
	return missing
}
