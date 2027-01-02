package core

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/exposure"
	"github.com/rs/zerolog"
	"gopkg.in/yaml.v3"
)

// Config holds the entire 1SEC configuration.
type Config struct {
	emptyFile        string                  // the config file exists but holds nothing
	localKey         string                  // see UseLocalKey
	Exposure         exposure.Config         `yaml:"exposure,omitempty" json:"-"`
	HostCheck        HostCheckConfig         `yaml:"host_check,omitempty"`
	Server           ServerConfig            `yaml:"server"`
	Bus              BusConfig               `yaml:"bus"`
	Alerts           AlertConfig             `yaml:"alerts"`
	Incidents        IncidentConfig          `yaml:"incidents,omitempty"`
	Syslog           SyslogConfig            `yaml:"syslog"`
	Collectors       CollectorsConfig        `yaml:"collectors,omitempty"`
	WebDoor          WebDoorConfig           `yaml:"web_door,omitempty"`
	Rules            RulesConfig             `yaml:"rules,omitempty"`
	Modules          map[string]ModuleConfig `yaml:"modules"`
	Logging          LoggingConfig           `yaml:"logging"`
	RustEngine       RustEngineConfig        `yaml:"rust_engine"`
	Enforcement      *EnforcementConfig      `yaml:"enforcement,omitempty"`
	Archive          ArchiveConfig           `yaml:"archive"`
	Cloud            CloudConfig             `yaml:"cloud"`
	TokenVault       TokenVaultConfig        `yaml:"token_vault"`
	Escalation       EscalationConfig        `yaml:"escalation"`
	ManagementAccess ManagementAccessConfig  `yaml:"management_access"`
	Sensors          SensorConfig            `yaml:"sensors"`
	Operators        OperatorConfig          `yaml:"operators"`
	Audit            AuditConfig             `yaml:"audit"`
	AuditReceiver    AuditReceiverConfig     `yaml:"audit_receiver"`
}

// TokenVaultConfig holds settings for Auth0 Token Vault integration.
// Token Vault is a sub-component of AI Containment (Module 11) that enables
// secure OAuth 2.0 token delegation for AI agents via Auth0.
type TokenVaultConfig struct {
	Enabled           bool   `yaml:"enabled"`
	Auth0Domain       string `yaml:"auth0_domain"`
	Auth0ClientID     string `yaml:"auth0_client_id"`
	Auth0ClientSecret string `yaml:"auth0_client_secret"`
}

// CloudConfig holds settings for reporting to the 1SEC cloud dashboard.
type CloudConfig struct {
	Enabled               bool   `yaml:"enabled"`
	APIURL                string `yaml:"api_url"`
	APIKey                string `yaml:"api_key"`
	HeartbeatInterval     int    `yaml:"heartbeat_interval"`      // seconds, <= 0 uses 60
	CommandPollInterval   int    `yaml:"command_poll_interval"`   // seconds, <= 0 uses 15 when explicitly enabled
	RemoteCommandsEnabled bool   `yaml:"remote_commands_enabled"` // opt-in; telemetry never grants remote control
	InstanceID            string `yaml:"instance_id"`             // enrolled device identity; unique per engine
	ShareLiveView         bool   `yaml:"share_live_view"`         // opt-in; module state, optional checks and alert titles
	ShareLiveLog          bool   `yaml:"share_live_log"`          // opt-in; adds recent engine log messages to the live view
}

// EnforcementConfig holds the automated response / enforcement layer settings.
type EnforcementConfig struct {
	Enabled         bool                          `yaml:"enabled"`
	DryRun          bool                          `yaml:"dry_run"`
	Preset          string                        `yaml:"preset,omitempty"` // "lax", "safe", "balanced", "strict", "vps-agent"
	GlobalAllowList []string                      `yaml:"global_allow_list,omitempty"`
	Policies        map[string]ResponsePolicyYAML `yaml:"policies,omitempty"`
	ApprovalGate    ApprovalGateConfig            `yaml:"approval_gate"`
	// AlertBatching sends one summary per module and source address to
	// alerts.webhook_urls in place of one message per alert.
	AlertBatching *AlertBatcherConfig `yaml:"alert_batching,omitempty"`
	// ActionChains run when a policy rule names one: action "chain" with
	// params.name. Nothing runs a chain on its own.
	ActionChains []ActionChain `yaml:"action_chains,omitempty"`
	// IdentityProviders are the sign-in services that the actions end_sessions,
	// suspend_user and require_new_password may change.
	IdentityProviders []IdentityProviderConfig `yaml:"identity_providers,omitempty"`
	// RepeatBlocks, IPv6BlockPrefix and BlockList are about the action block_ip.
	RepeatBlocks    *RepeatBlocksConfig `yaml:"repeat_blocks,omitempty"`
	IPv6BlockPrefix int                 `yaml:"ipv6_block_prefix,omitempty"` // 128 (default) or 64
	// IPv4BlockRange widens block_ip to a range after attacks from several addresses in it.
	IPv4BlockRange *IPv4BlockRangeConfig `yaml:"ipv4_block_range,omitempty"`
	BlockList      BlockListConfig       `yaml:"block_list,omitempty"`
	// Isolate allows a person to run "1sec isolate". No policy can use it.
	Isolate *IsolateConfig `yaml:"isolate,omitempty"`
	mu      sync.RWMutex   `yaml:"-"` // protects DryRun from concurrent access
}

// GetDryRun returns the current dry-run state (thread-safe).
func (ec *EnforcementConfig) GetDryRun() bool {
	ec.mu.RLock()
	defer ec.mu.RUnlock()
	return ec.DryRun
}

// SetDryRun sets the dry-run state (thread-safe).
func (ec *EnforcementConfig) SetDryRun(v bool) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	ec.DryRun = v
}

// ResponsePolicyYAML is the YAML-friendly representation of a response policy.
type ResponsePolicyYAML struct {
	Module           string             `yaml:"-"`
	Enabled          bool               `yaml:"enabled"`
	MinSeverity      string             `yaml:"min_severity"`
	Actions          []ResponseRuleYAML `yaml:"actions"`
	CooldownSeconds  int                `yaml:"cooldown_seconds"`
	DryRun           bool               `yaml:"dry_run"`
	AllowList        []string           `yaml:"allow_list,omitempty"`
	MaxActionsPerMin int                `yaml:"max_actions_per_min"`
}

// ResponseRuleYAML is the YAML-friendly representation of a response rule.
type ResponseRuleYAML struct {
	Action       string            `yaml:"action"`
	MinSeverity  string            `yaml:"min_severity"`
	Params       map[string]string `yaml:"params,omitempty"`
	DryRun       bool              `yaml:"dry_run"`
	SkipApproval bool              `yaml:"skip_approval,omitempty"` // bypass approval gate for this rule
	Description  string            `yaml:"description,omitempty"`
	// AlsoAlertTypes runs this action for these alert types below min_severity.
	AlsoAlertTypes []string `yaml:"also_alert_types,omitempty"`
}

// ServerConfig holds API server settings.
type ServerConfig struct {
	Host                       string   `yaml:"host"`
	Port                       int      `yaml:"port"`
	APIKeys                    []string `yaml:"api_keys"`
	ReadOnlyKeys               []string `yaml:"read_only_keys"`
	AllowUnauthenticatedRead   bool     `yaml:"allow_unauthenticated_read"`
	AllowInsecureLegacyAPIKeys bool     `yaml:"allow_insecure_legacy_api_keys,omitempty"`
	CORSOrigins                []string `yaml:"cors_origins"`
	TLSCert                    string   `yaml:"tls_cert"` // path to TLS certificate file
	TLSKey                     string   `yaml:"tls_key"`  // path to TLS private key file
}

// SyslogConfig holds syslog ingestion settings.
type SyslogConfig struct {
	MaxConnections     int    `yaml:"max_connections"`
	ReadTimeoutSeconds int    `yaml:"read_timeout_seconds"`
	Enabled            bool   `yaml:"enabled"`
	Protocol           string `yaml:"protocol"` // "udp", "tcp", "both", or "tls" for the TLS port alone
	Host               string `yaml:"host"`
	Port               int    `yaml:"port"`
	TLSPort            int    `yaml:"tls_port,omitempty"` // RFC 5425, usually 6514; 0 is off
	TLSCert            string `yaml:"tls_cert,omitempty"`
	TLSKey             string `yaml:"tls_key,omitempty"`
	TLSClientCA        string `yaml:"tls_client_ca,omitempty"` // only senders with a certificate from this file
	ExpectEvery        string `yaml:"expect_every,omitempty"`  // longest normal quiet time of all senders together
}

// Uses tells if the receiver opens this port.
func (c SyslogConfig) Uses(port int) bool {
	return c.TLSPort != 0 && c.TLSPort == port || c.Protocol != "tls" && c.Port == port
}

// TLSConfig reads the certificate files. It returns nil when the TLS port is off.
func (c SyslogConfig) TLSConfig() (*tls.Config, error) {
	if c.TLSPort == 0 {
		if c.Protocol == "tls" || c.TLSCert != "" || c.TLSKey != "" || c.TLSClientCA != "" {
			return nil, errors.New("tls needs tls_port, for example 6514")
		}
		return nil, nil
	}
	if c.TLSPort < 1 || c.TLSPort > 65535 {
		return nil, fmt.Errorf("tls_port %d is out of range (1-65535)", c.TLSPort)
	}
	if c.TLSPort == c.Port && (c.Protocol == "tcp" || c.Protocol == "both") {
		return nil, fmt.Errorf("port and tls_port are both %d", c.Port)
	}
	if c.TLSCert == "" || c.TLSKey == "" {
		return nil, errors.New("tls_port needs tls_cert and tls_key")
	}
	pair, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("tls_cert and tls_key cannot be used: %w", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	if c.TLSClientCA != "" {
		if cfg.ClientCAs, err = loadCAFile(c.TLSClientCA); err != nil {
			return nil, fmt.Errorf("tls_client_ca: %w", err)
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// CollectorsConfig controls the reference collectors running with the engine.
type CollectorsConfig struct {
	Enabled  bool              `yaml:"enabled"`
	StateDir string            `yaml:"state_dir,omitempty"`
	Sources  []CollectorConfig `yaml:"sources"`

	AcceptedFindings []AcceptedFinding `yaml:"accepted_findings,omitempty"`

	// Decoys comes from auth_fortress.settings.decoy_accounts. The readers of
	// Windows leave out most sign-ins that worked, but not those of a decoy.
	Decoys DecoyAccounts `yaml:"-" json:"-"`
}

// DockerFolder is where Docker keeps its containers, unless it was moved.
const DockerFolder = "/var/lib/docker/containers"

type CollectorConfig struct {
	CheckpointDir string `yaml:"checkpoint_dir,omitempty"`
	Type          string `yaml:"type"`
	LogPath       string `yaml:"log_path"`
	Tag           string `yaml:"tag,omitempty"`
	// Region is where the bucket of aws_s3 is.
	Region string `yaml:"region,omitempty"`
	// TrustedProxies are the proxies before the web server that wrote a JSON log.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
	// Groups chooses what windows_events reads. Empty means the usual groups.
	Groups []string `yaml:"groups,omitempty"`
	// Programs are servers whose sign-ins journald also reads.
	Programs []string `yaml:"programs,omitempty"`
	// Containers reads the logs of the Docker containers with these names. log_path
	// is then the folder with all containers.
	Containers []string `yaml:"containers,omitempty"`
	// WholeFiles reads each file once from start to end, for folders in which a
	// cloud service puts finished files. Packed files are always read like this.
	WholeFiles bool `yaml:"whole_files,omitempty"`
	// Listen and Senders are for netflow: where to receive records, and from which
	// routers.
	Listen  string   `yaml:"listen,omitempty"`
	Senders []string `yaml:"senders,omitempty"`
	// UnusedRights makes aws_posture also ask which broad rights nobody uses. It
	// needs two more read rights and more calls.
	UnusedRights bool `yaml:"unused_rights,omitempty"`
	// Move lets the action move_mail put surely forged mail of an imap mailbox aside.
	Move bool `yaml:"move,omitempty"`
	// Roles makes aws_posture and aws_s3 read these AWS accounts, each through a
	// role in it, instead of the account of the sign-in.
	Roles []AWSRole `yaml:"roles,omitempty"`
	// ExpectEvery is the longest quiet time that is normal for this source.
	ExpectEvery string `yaml:"expect_every,omitempty"`
}

// JournalPrograms are the servers that programs can name.
var JournalPrograms = []string{"postfix", "dovecot", "postgresql", "mysql", "openvpn", "vsftpd", "proftpd"}

// checkNames refuses names that are not in known, and names that are there twice.
func checkNames(what string, names, known []string) error {
	for n, name := range names {
		if !slices.Contains(known, name) {
			return fmt.Errorf("%s: %q is unknown; it can be %s", what, name, strings.Join(known, ", "))
		}
		if slices.Contains(names[:n], name) {
			return fmt.Errorf("%s: %q is there twice", what, name)
		}
	}
	return nil
}

// WindowsEventGroups are the kinds of records that windows_events can read.
// The last ones are left out unless they are named: a busy file server writes
// very many records, and few computers have SQL Server.
var (
	WindowsEventGroups = []string{"signins", "powershell", "processes", "services", "tasks", "logs", "accounts", "kerberos",
		"directory", "defender", "remote_desktop", "sysmon"}
	WindowsEventExtraGroups = []string{"shares", "sqlserver"}
)

// WindowsGroups returns the groups that a windows_events source reads.
func (c CollectorConfig) WindowsGroups() []string {
	if len(c.Groups) == 0 {
		return WindowsEventGroups
	}
	return c.Groups
}

func (c CollectorsConfig) validateWindowsEvents(i int) error {
	source := c.Sources[i]
	if runtime.GOOS != "windows" {
		return fmt.Errorf("collectors.sources[%d].type windows_events works only on Windows", i)
	}
	if source.LogPath != "" {
		return fmt.Errorf("collectors.sources[%d].log_path is not used by windows_events; choose the logs with groups", i)
	}
	known := slices.Concat(WindowsEventGroups, WindowsEventExtraGroups)
	for n, group := range source.Groups {
		if !slices.Contains(known, group) {
			return fmt.Errorf("collectors.sources[%d].groups: %q is unknown; the groups are %s", i, group, strings.Join(known, ", "))
		}
		if slices.Contains(source.Groups[:n], group) {
			return fmt.Errorf("collectors.sources[%d].groups: %q is there twice", i, group)
		}
	}
	for j, other := range c.Sources {
		if j < i && other.Type == source.Type {
			return fmt.Errorf("collectors.sources[%d]: there can be only one windows_events source", i)
		}
		for kind, group := range map[string]string{"windows_signins": "signins", "sysmon": "sysmon"} {
			otherLog := kind == "windows_signins" && other.LogPath != "" && !strings.EqualFold(other.LogPath, "Security")
			if other.Type == kind && !otherLog && slices.Contains(source.WindowsGroups(), group) {
				return fmt.Errorf("collectors.sources[%d]: the %s source would read the same records as the group %q of windows_events; remove the source, or list the groups without %q", j, kind, group, group)
			}
		}
	}
	return nil
}

// netflow checks the settings of a source that receives instead of reading.
func (c CollectorConfig) netflow() error {
	if c.Type != "netflow" {
		if c.Listen != "" || len(c.Senders) > 0 {
			return fmt.Errorf("listen and senders are only for the type netflow")
		}
		return nil
	}
	if c.LogPath != "" {
		return fmt.Errorf("log_path is not used by netflow; remove it")
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if n, wrong := strconv.Atoi(port); err != nil || wrong != nil || n < 1 || n > 65535 || host != "" && net.ParseIP(strings.Trim(host, "[]")) == nil {
		return fmt.Errorf("listen must be an address of this computer and a port, such as 0.0.0.0:2055")
	}
	if len(c.Senders) == 0 || len(c.Senders) > 256 {
		return fmt.Errorf("senders must name 1 to 256 addresses of the routers that send records")
	}
	for _, entry := range c.Senders {
		if p, err := parseAllowed(entry); err != nil {
			return fmt.Errorf("senders: %w", err)
		} else if p.Bits() < 8 {
			return fmt.Errorf("senders: %q is too wide", entry)
		}
	}
	return nil
}

func (c CollectorsConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if len(c.Sources) == 0 {
		return fmt.Errorf("collectors.enabled requires at least one source")
	}
	for i, source := range c.Sources {
		setting := fmt.Sprintf("collectors.sources[%d].expect_every", i)
		if err := CheckExpectEvery(setting, source.ExpectEvery); err != nil {
			return err
		}
		if source.ExpectEvery != "" && slices.Contains([]string{"github", "okta", "office365", "aws_posture", "aws_s3", "cluster_posture", "imap"}, source.Type) {
			return fmt.Errorf("%s does not work for %s; the engine already reports when its calls fail", setting, source.Type)
		}
		if source.CheckpointDir != "" && (source.Type != "nginx" && source.Type != "journald" && !source.firewallJournal() || runtime.GOOS != "linux") && source.Type != "windows_events" && source.Type != "macos_signins" && !source.Move {
			return fmt.Errorf("collectors.sources[%d].checkpoint_dir requires the Linux nginx or journald collector, firewall without a log_path, windows_events, macos_signins or imap with move: true", i)
		}
		if source.WholeFiles && source.Type != "json" && source.Type != "jsonlog" {
			return fmt.Errorf("collectors.sources[%d].whole_files works only with the json collector", i)
		}
		if source.UnusedRights && source.Type != "aws_posture" {
			return fmt.Errorf("collectors.sources[%d].unused_rights works only with aws_posture", i)
		}
		if source.Move && source.Type != "imap" {
			return fmt.Errorf("collectors.sources[%d].move works only with imap", i)
		}
		if len(source.Programs) > 0 && source.Type != "journald" {
			return fmt.Errorf("collectors.sources[%d].programs works only with journald", i)
		}
		if err := checkNames(fmt.Sprintf("collectors.sources[%d].programs", i), source.Programs, JournalPrograms); err != nil {
			return err
		}
		if err := source.checkRoles(); err != nil {
			return fmt.Errorf("collectors.sources[%d].%w", i, err)
		}
		switch source.Type {
		case "nginx", "iis", "haproxy", "auth", "authlog", "pfsense", "json", "jsonlog", "github",
			"falco", "tetragon", "sysmon", "wazuh", "osquery", "okta", "keycloak", "entra", "office365", "aws_posture", "aws_s3", "cluster_posture", "windows_signins", "macos_signins", "windows_events", "journald", "mail", "imap",
			"firewall", "suricata", "zeek", "netflow", "vpc_flow":
		default:
			return fmt.Errorf("collectors.sources[%d].type %q is unknown", i, source.Type)
		}
		if (source.Region != "") != (source.Type == "aws_s3") {
			return fmt.Errorf("collectors.sources[%d].region is needed for aws_s3, and only there", i)
		}
		if len(source.TrustedProxies) > 0 {
			if source.Type != "nginx" && source.Type != "json" && source.Type != "jsonlog" {
				return fmt.Errorf("collectors.sources[%d].trusted_proxies works only for web logs (type json or nginx)", i)
			}
			if _, err := ReadTrustedProxies(source.TrustedProxies); err != nil {
				return fmt.Errorf("collectors.sources[%d].%w", i, err)
			}
		}
		if len(source.Containers) > 0 {
			if err := source.checkContainers(); err != nil {
				return fmt.Errorf("collectors.sources[%d].%w", i, err)
			}
			continue
		}
		if source.Type == "windows_events" {
			if err := c.validateWindowsEvents(i); err != nil {
				return err
			}
			continue
		}
		if len(source.Groups) > 0 {
			return fmt.Errorf("collectors.sources[%d].groups works only with windows_events", i)
		}
		if err := source.netflow(); err != nil {
			return fmt.Errorf("collectors.sources[%d]: %w", i, err)
		}
		if source.Type == "netflow" {
			continue
		}
		if source.Type == "windows_signins" {
			if runtime.GOOS != "windows" {
				return fmt.Errorf("collectors.sources[%d].type windows_signins works only on Windows", i)
			}
			continue // the Security log unless log_path names another one
		}
		if source.Type == "macos_signins" {
			if runtime.GOOS != "darwin" {
				return fmt.Errorf("collectors.sources[%d].type macos_signins works only on macOS", i)
			}
			if source.LogPath != "" {
				return fmt.Errorf("collectors.sources[%d].log_path is not used by macos_signins; remove it", i)
			}
			continue
		}
		if source.Type == "journald" {
			if runtime.GOOS != "linux" {
				return fmt.Errorf("collectors.sources[%d].type journald works only on Linux", i)
			}
			if source.LogPath != "" {
				return fmt.Errorf("collectors.sources[%d].log_path is not used by journald; remove it", i)
			}
			continue
		}
		if source.firewallJournal() {
			if runtime.GOOS != "linux" {
				return fmt.Errorf("collectors.sources[%d].log_path is required for firewall on this system; only Linux has a journal to read instead", i)
			}
			continue
		}
		if strings.TrimSpace(source.LogPath) == "" {
			return fmt.Errorf("collectors.sources[%d].log_path is required", i)
		}
	}
	return c.validateAccepted()
}

func (c CollectorConfig) checkContainers() error {
	if !slices.Contains([]string{"nginx", "haproxy", "auth", "authlog", "json", "jsonlog"}, c.Type) {
		return errors.New("containers works only with nginx, haproxy, auth and json")
	}
	if c.CheckpointDir != "" || c.WholeFiles {
		return errors.New("containers does not work with checkpoint_dir or whole_files")
	}
	if strings.ContainsAny(c.LogPath, "*?[") {
		return fmt.Errorf("log_path is the folder with the containers, such as %s", DockerFolder)
	}
	for _, name := range c.Containers {
		if _, err := path.Match(name, ""); err != nil || strings.TrimSpace(name) == "" || strings.Contains(name, "/") {
			return fmt.Errorf("containers: %q is not a name; use one such as web or shop-*", name)
		}
	}
	return nil
}

// firewallJournal is a firewall source that reads the journal, as it names no file.
func (c CollectorConfig) firewallJournal() bool {
	return c.Type == "firewall" && strings.TrimSpace(c.LogPath) == ""
}

// DefaultJournalState gives journald, macos_signins, firewall, windows_events and imap with move a folder for their place
// in the logs, so that a restart continues where it stopped.
func (c *Config) DefaultJournalState() {
	for i, source := range c.Collectors.Sources {
		if (source.Type == "journald" || source.firewallJournal() || source.Type == "macos_signins" || source.Type == "windows_events" || source.Move) && source.CheckpointDir == "" && c.Collectors.StateDir == "" {
			c.Collectors.Sources[i].CheckpointDir = filepath.Join(c.Bus.DataDir, "collectors")
		}
	}
}

// BusConfig holds NATS event bus settings.
type BusConfig struct {
	Token     string `yaml:"token,omitempty"`
	URL       string `yaml:"url"`
	Embedded  bool   `yaml:"embedded"`
	DataDir   string `yaml:"data_dir"`
	Port      int    `yaml:"port"`
	ClusterID string `yaml:"cluster_id,omitempty"` // accepted from older files; nothing uses it
	// Keep limits the stored events and alerts.
	Keep KeepConfig `yaml:"keep,omitempty"`
}

// AlertConfig holds alert pipeline settings.
type AlertConfig struct {
	MaxStore    int      `yaml:"max_store"`
	WebhookURLs []string `yaml:"webhook_urls"`
	// DeliveryDir stores pending webhook deliveries, failed ones and receipts,
	// so they survive a restart. Files hold alert content and webhook URLs.
	DeliveryDir string `yaml:"delivery_dir,omitempty"`
	// ReviewDir stores who reviewed an alert, when, the verdict and the note.
	ReviewDir     string `yaml:"review_dir,omitempty"`
	EnableConsole bool   `yaml:"enable_console"`
	// Outputs sends each alert to a log server (SIEM). Set in this file only.
	Outputs []OutputConfig `yaml:"outputs,omitempty"`
	// Silence reports log sources that stopped.
	Silence SilenceConfig `yaml:"silence"`
	// AliveURL is called every AliveEvery while the engine works, so that the
	// user's own monitor notices when it does not. Off when empty.
	AliveURL   string `yaml:"alive_url,omitempty"`
	AliveEvery string `yaml:"alive_every,omitempty"` // default 5m
}

// ModuleConfig holds per-module configuration.
type ModuleConfig struct {
	Enabled  bool                   `yaml:"enabled"`
	Settings map[string]interface{} `yaml:"settings"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// RustEngineConfig holds settings for the optional Rust sidecar engine.
type RustEngineConfig struct {
	FileHunt             bool              `yaml:"file_hunt,omitempty"`
	Enabled              bool              `yaml:"enabled"`
	Binary               string            `yaml:"binary"`
	Workers              int               `yaml:"workers"`
	BufferSize           int               `yaml:"buffer_size"`
	MinScore             float64           `yaml:"min_score"`
	AhoCorasickPrefilter bool              `yaml:"aho_corasick_prefilter"`
	Capture              RustCaptureConfig `yaml:"capture"`
}

// RustCaptureConfig holds packet capture settings for the Rust engine.
type RustCaptureConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Interface   string `yaml:"interface"`
	BPFFilter   string `yaml:"bpf_filter"`
	Promiscuous bool   `yaml:"promiscuous"`
}

// DefaultConfig returns a Config with sane defaults — zero-config works out of the box.
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			Host: "127.0.0.1",
			Port: 1780,
		},
		Bus: BusConfig{
			URL:      "nats://127.0.0.1:4222",
			Embedded: true,
			DataDir:  "./data/nats",
			Port:     4222,
		},
		Alerts: AlertConfig{
			MaxStore:      10000,
			EnableConsole: true,
			Silence:       SilenceConfig{Enabled: true, Learn: true},
		},
		Syslog: SyslogConfig{
			Enabled:  false,
			Protocol: "udp",
			Host:     "0.0.0.0",
			Port:     1514,
		},
		Modules: map[string]ModuleConfig{
			"network_guardian":   {Enabled: true, Settings: map[string]interface{}{}},
			"api_fortress":       {Enabled: true, Settings: map[string]interface{}{}},
			"iot_shield":         {Enabled: true, Settings: map[string]interface{}{}},
			"injection_shield":   {Enabled: true, Settings: map[string]interface{}{}},
			"supply_chain":       {Enabled: true, Settings: map[string]interface{}{}},
			"ransomware":         {Enabled: true, Settings: map[string]interface{}{}},
			"auth_fortress":      {Enabled: true, Settings: map[string]interface{}{}},
			"deepfake_shield":    {Enabled: true, Settings: map[string]interface{}{}},
			"identity_monitor":   {Enabled: true, Settings: map[string]interface{}{}},
			"llm_firewall":       {Enabled: true, Settings: map[string]interface{}{}},
			"ai_containment":     {Enabled: true, Settings: map[string]interface{}{}},
			"data_poisoning":     {Enabled: true, Settings: map[string]interface{}{}},
			"quantum_crypto":     {Enabled: true, Settings: map[string]interface{}{}},
			"runtime_watcher":    {Enabled: true, Settings: map[string]interface{}{}},
			"cloud_posture":      {Enabled: true, Settings: map[string]interface{}{}},
			"ai_analysis_engine": {Enabled: true, Settings: map[string]interface{}{}},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "console",
		},
		RustEngine: RustEngineConfig{
			Enabled:              false,
			Binary:               "1sec-engine",
			Workers:              0,
			BufferSize:           10000,
			MinScore:             0.1,
			AhoCorasickPrefilter: true,
			Capture: RustCaptureConfig{
				Enabled:     false,
				Interface:   "eth0",
				BPFFilter:   "",
				Promiscuous: true,
			},
		},
		Archive: DefaultArchiveConfig(),
		Audit:   AuditConfig{RequireRemoteAck: true},
		Cloud: CloudConfig{
			Enabled:           false,
			APIURL:            "https://1-sec.dev/api/v1",
			HeartbeatInterval: 60,
		},
		Escalation: DefaultEscalationConfig(),
	}
}

// ConfigFileMode is used for config writes because config files can contain
// API keys, cloud tokens, webhook credentials, and model provider keys.
const ConfigFileMode os.FileMode = 0600

// LoadConfigOptions controls compatibility behavior for config parsing.
type LoadConfigOptions struct {
	AllowUnknownFields bool
	RequireFile        bool
}

// ConfigOptionsFromEnv returns the ordinary parser settings for CLI callers.
func ConfigOptionsFromEnv() LoadConfigOptions {
	return LoadConfigOptions{AllowUnknownFields: envBool("ONESEC_ALLOW_UNKNOWN_CONFIG_FIELDS")}
}

// LoadConfig loads configuration from a YAML file, falling back to defaults.
func LoadConfig(path string) (*Config, error) {
	return LoadConfigWithOptions(path, ConfigOptionsFromEnv())
}

// LoadConfigWithOptions loads configuration from a YAML file with explicit
// compatibility options.
func LoadConfigWithOptions(path string, opts LoadConfigOptions) (*Config, error) {
	cfg := DefaultConfig()

	var data []byte
	if opts.RequireFile && path == "" {
		return nil, fmt.Errorf("an explicit config path cannot be empty")
	}
	if path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil && (opts.RequireFile || !os.IsNotExist(err)) {
			return nil, fmt.Errorf("reading config file: %w", err)
		}
	}
	if data != nil && strings.TrimSpace(string(data)) == "" {
		data = nil
		cfg.emptyFile = path
	}

	// Use strict YAML decoding to reject unknown fields that could indicate
	// injection of unexpected execution tags (CVE-2026-4292 prevention).
	if data == nil {
		// Keep defaults for a missing or empty config file.
	} else if opts.AllowUnknownFields {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parsing config file: %w", err)
		}
	} else {
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(cfg); err != nil {
			return nil, fmt.Errorf("parsing config file: %w", err)
		}
	}

	if err := keepOmittedModulesOn(cfg, data); err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	// Load API keys from environment if not set in config
	if len(cfg.Server.APIKeys) == 0 {
		if envKey := os.Getenv("ONESEC_API_KEY"); envKey != "" {
			cfg.Server.APIKeys = []string{envKey}
		}
	}

	// Load CORS origins from environment if set (comma-separated, appended to config values)
	if envCORS := os.Getenv("ONESEC_CORS_ORIGINS"); envCORS != "" {
		for _, origin := range strings.Split(envCORS, ",") {
			origin = strings.TrimSpace(origin)
			if origin != "" {
				cfg.Server.CORSOrigins = append(cfg.Server.CORSOrigins, origin)
			}
		}
	}

	// Load cloud dashboard API key from environment if not set in config
	if cfg.Cloud.APIKey == "" {
		if envKey := os.Getenv("ONESEC_CLOUD_API_KEY"); envKey != "" {
			cfg.Cloud.APIKey = envKey
			cfg.Cloud.Enabled = true
		}
	}
	if envURL := os.Getenv("ONESEC_CLOUD_API_URL"); envURL != "" {
		cfg.Cloud.APIURL = envURL
	}

	// Load Auth0 Token Vault config from environment
	if env := os.Getenv("AUTH0_DOMAIN"); env != "" {
		cfg.TokenVault.Auth0Domain = env
		cfg.TokenVault.Enabled = true
	}
	if env := os.Getenv("AUTH0_CLIENT_ID"); env != "" {
		cfg.TokenVault.Auth0ClientID = env
	}
	if env := os.Getenv("AUTH0_CLIENT_SECRET"); env != "" {
		cfg.TokenVault.Auth0ClientSecret = env
	}

	// Load Rust engine toggle from environment (ONESEC_RUST_ENGINE=true|false)
	if envRust := os.Getenv("ONESEC_RUST_ENGINE"); envRust != "" {
		cfg.RustEngine.Enabled = strings.EqualFold(envRust, "true") || envRust == "1"
	}

	// Load log level from environment (ONESEC_LOG_LEVEL=debug|info|warn|error)
	if envLog := os.Getenv("ONESEC_LOG_LEVEL"); envLog != "" {
		cfg.Logging.Level = strings.ToLower(strings.TrimSpace(envLog))
	}

	return cfg, nil
}

// SaveConfig writes the configuration to a YAML file.
func SaveConfig(cfg *Config, path string) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	return WritePrivateConfig(path, data)
}

// WritePrivateConfig also repairs permissions on existing secret-bearing files.
func WritePrivateConfig(path string, data []byte) error {
	return WritePrivateFile(path, data)
}

// keepOmittedModulesOn leaves a module on when the file configures it without
// saying "enabled". YAML decoding replaces the default entry, which would
// otherwise switch the module off without a word.
func keepOmittedModulesOn(cfg *Config, data []byte) error {
	var file struct {
		Modules map[string]map[string]any `yaml:"modules"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		return err
	}
	for name, fields := range file.Modules {
		if _, said := fields["enabled"]; !said {
			module := cfg.Modules[name]
			module.Enabled = true
			cfg.Modules[name] = module
		}
	}
	return nil
}

// IsModuleEnabled checks if a module is enabled in the configuration.
func (c *Config) IsModuleEnabled(name string) bool {
	mod, ok := c.Modules[name]
	if !ok {
		return true
	}
	return mod.Enabled
}

// GetModuleSettings returns the settings map for a module.
func (c *Config) GetModuleSettings(name string) map[string]interface{} {
	mod, ok := c.Modules[name]
	if !ok || mod.Settings == nil {
		return map[string]interface{}{}
	}
	return mod.Settings
}

// GetModuleSetting returns a specific setting value for a module.
func (c *Config) GetModuleSetting(module, key string, defaultVal interface{}) interface{} {
	settings := c.GetModuleSettings(module)
	if val, ok := settings[key]; ok {
		return val
	}
	return defaultVal
}

// ParseSeverity converts a string to a Severity value.
func ParseSeverity(s string) Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "LOW":
		return SeverityLow
	case "MEDIUM":
		return SeverityMedium
	case "HIGH":
		return SeverityHigh
	case "CRITICAL":
		return SeverityCritical
	default:
		return SeverityInfo
	}
}

// KnownSeverity reports whether ParseSeverity understands s. It reads any other
// word as INFO, which in a policy would mean acting on every alert.
func KnownSeverity(s string) bool {
	return ParseSeverity(s) != SeverityInfo || strings.EqualFold(strings.TrimSpace(s), "INFO")
}

// severityIssues lists the settings that name no known severity.
func (c *Config) severityIssues() (errs []string) {
	check := func(setting, value string) {
		if value != "" && !KnownSeverity(value) {
			errs = append(errs, fmt.Sprintf("%s %q is unknown (use INFO, LOW, MEDIUM, HIGH or CRITICAL)", setting, value))
		}
	}
	for i, rule := range c.Archive.SampleRules {
		check(fmt.Sprintf("archive.sample_rules[%d].max_severity", i), rule.MaxSeverity)
	}
	for from, timer := range c.Escalation.Timeouts {
		check("escalation.timeouts", from)
		check("escalation.timeouts."+from+".escalate_to", timer.EscalateTo)
	}
	if c.Enforcement == nil {
		return errs
	}
	for module, policy := range c.Enforcement.Policies {
		check("enforcement.policies."+module+".min_severity", policy.MinSeverity)
		for i, action := range policy.Actions {
			check(fmt.Sprintf("enforcement.policies.%s.actions[%d].min_severity", module, i), action.MinSeverity)
		}
	}
	check("enforcement.approval_gate.auto_approve_above", c.Enforcement.ApprovalGate.AutoApproveAbove)
	return errs
}

// LogLevel returns the parsed log level string.
func (c *Config) LogLevel() string {
	return strings.ToLower(c.Logging.Level)
}

// AuthEnabled returns true if API key authentication is configured.
func (c *Config) AuthEnabled() bool {
	return c.Operators.Enabled || len(c.Server.APIKeys) > 0 || len(c.Server.ReadOnlyKeys) > 0
}

// UseLocalKey lets the person who started the engine change things without
// setting up API keys. Reading on this computer stays open, so AuthEnabled does
// not change. It is refused when the API can be reached from other computers.
func (c *Config) UseLocalKey(key string) bool {
	if len(key) < 32 || c.AuthEnabled() || !c.ServerHostIsLoopback() {
		return false
	}
	c.localKey = key
	return true
}

// ServerHostIsLoopback returns true when the REST API bind host is loopback.
func (c *Config) ServerHostIsLoopback() bool {
	return isLoopbackHost(c.Server.Host)
}

// OpenReadAllowed returns true when unauthenticated read-only endpoints may be
// served in no-key mode.
func (c *Config) OpenReadAllowed() bool {
	return c.Server.AllowUnauthenticatedRead || c.ServerHostIsLoopback()
}

// TLSEnabled returns true if TLS certificate and key are configured.
func (c *Config) TLSEnabled() bool {
	return c.Server.TLSCert != "" && c.Server.TLSKey != ""
}

// ValidateAPIKey checks if the provided key matches any configured API key.
// Uses constant-time comparison to prevent timing attacks.
// Returns "write" for full-access keys, "read" for read-only keys, "" for invalid.
func (c *Config) ValidateAPIKey(key string) string {
	if c.localKey != "" && subtle.ConstantTimeCompare([]byte(key), []byte(c.localKey)) == 1 {
		return "write"
	}
	for _, valid := range c.Server.APIKeys {
		if subtle.ConstantTimeCompare([]byte(key), []byte(valid)) == 1 {
			return "write"
		}
	}
	for _, valid := range c.Server.ReadOnlyKeys {
		if subtle.ConstantTimeCompare([]byte(key), []byte(valid)) == 1 {
			return "read"
		}
	}
	return ""
}

// Validate checks the configuration for common errors and returns a list of
// warnings and a list of errors. Errors are fatal; warnings are informational.
func (c *Config) Validate() (warnings []string, errs []string) {
	if c.RustEngine.FileHunt && !filepath.IsAbs(c.RustEngine.Binary) {
		errs = append(errs, "rust_engine.file_hunt requires an absolute, trusted rust_engine.binary path")
	}
	if err := c.Exposure.Validate(); err != nil {
		errs = append(errs, err.Error())
	}
	if err := c.HostCheck.validate(); err != nil {
		errs = append(errs, err.Error())
	}
	for _, err := range []error{c.Bus.Keep.validate(), c.Alerts.Silence.validate(), c.Alerts.validateAlive(), CheckExpectEvery("syslog.expect_every", c.Syslog.ExpectEvery)} {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if c.Archive.KeepDays < 0 || c.Archive.KeepMB < 0 {
		errs = append(errs, "archive.keep_days and archive.keep_mb must not be negative (0 keeps everything)")
	}
	if err := c.Collectors.Validate(); err != nil {
		errs = append(errs, err.Error())
	}
	if _, err := c.WebDoor.WithDefaults(); err != nil && c.WebDoor.Enabled {
		errs = append(errs, err.Error())
	}
	warnings = append(warnings, c.webDoorWarnings()...)
	if _, _, err := c.Incidents.read(); err != nil {
		errs = append(errs, err.Error())
	}
	if err := c.Rules.validate(); err != nil {
		errs = append(errs, err.Error())
	}
	if err := validateAuditConfig(c); err != nil {
		errs = append(errs, err.Error())
	}
	if c.Operators.RequireNamed && (!c.Operators.Enabled || c.Cloud.RemoteCommandsEnabled) {
		errs = append(errs, "operators.require_named requires operators.enabled and cloud.remote_commands_enabled=false")
	}
	if c.Cloud.ShareLiveLog && !c.Cloud.ShareLiveView {
		errs = append(errs, "cloud.share_live_log requires cloud.share_live_view")
	}
	if c.Cloud.Enabled && c.Exposure.ShareFleetCounts && strings.TrimSpace(c.Cloud.InstanceID) == "" {
		warnings = append(warnings, "exposure.share_fleet_counts ignored until an enrolled cloud.instance_id and device key are configured")
	}
	if c.Cloud.ShareLiveView && c.Cloud.InstanceID == "" {
		errs = append(errs, "cloud.share_live_view requires the enrolled cloud.instance_id")
	}
	if _, err := NewManagementAccessPolicy(c.ManagementAccess); err != nil {
		errs = append(errs, err.Error())
	}
	// Server port
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		errs = append(errs, fmt.Sprintf("server.port %d is out of range (1-65535)", c.Server.Port))
	}

	// TLS files
	if c.Server.AllowInsecureLegacyAPIKeys {
		warnings = append(warnings, "shared API keys over non-loopback plaintext HTTP are enabled; restrict the backend to a trusted TLS-terminating proxy")
	}
	if c.Cloud.Enabled {
		if err := validateCloudAPIURL(c.Cloud.APIURL); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if (c.Server.TLSCert == "") != (c.Server.TLSKey == "") {
		errs = append(errs, "server.tls_cert and server.tls_key must be set together")
	}
	if c.TLSEnabled() {
		if _, err := os.Stat(c.Server.TLSCert); err != nil {
			errs = append(errs, fmt.Sprintf("tls_cert file not found: %s", c.Server.TLSCert))
		}
		if _, err := os.Stat(c.Server.TLSKey); err != nil {
			errs = append(errs, fmt.Sprintf("tls_key file not found: %s", c.Server.TLSKey))
		}
	}

	// Syslog
	if c.Syslog.Enabled {
		if c.Syslog.Port <= 0 || c.Syslog.Port > 65535 {
			errs = append(errs, fmt.Sprintf("syslog.port %d is out of range (1-65535)", c.Syslog.Port))
		}
		switch c.Syslog.Protocol {
		case "udp", "tcp", "both", "tls":
			// valid
		default:
			errs = append(errs, fmt.Sprintf("syslog.protocol %q is invalid (use udp, tcp, both, or tls)", c.Syslog.Protocol))
		}
		if _, err := c.Syslog.TLSConfig(); err != nil {
			errs = append(errs, "syslog: "+err.Error())
		}
	}

	// Bus port
	if c.Bus.Embedded && (c.Bus.Port <= 0 || c.Bus.Port > 65535) {
		errs = append(errs, fmt.Sprintf("bus.port %d is out of range (1-65535)", c.Bus.Port))
	}

	for i, target := range c.Alerts.WebhookURLs {
		if refusedWebhookHost(target) {
			warnings = append(warnings, fmt.Sprintf("alerts.webhook_urls entry %d is not a public address - its alerts will be refused, not sent", i+1))
		}
	}

	errs = append(errs, outputIssues(c.Alerts.Outputs)...)
	for i, o := range c.Alerts.Outputs {
		if o.TokenEnv != "" && envName.MatchString(o.TokenEnv) && os.Getenv(o.TokenEnv) == "" {
			warnings = append(warnings, fmt.Sprintf("alerts.outputs entry %d: the environment variable %s is empty; the engine will not start without it", i+1, o.TokenEnv))
		}
		if o.PasswordEnv != "" && envName.MatchString(o.PasswordEnv) && os.Getenv(o.PasswordEnv) == "" {
			warnings = append(warnings, fmt.Sprintf("alerts.outputs entry %d: the environment variable %s is empty; the engine will not start without it", i+1, o.PasswordEnv))
		}
	}

	// CORS wildcard warning
	for _, o := range c.Server.CORSOrigins {
		if o == "*" {
			warnings = append(warnings, "cors_origins contains wildcard '*' — any origin can make cross-origin requests")
			break
		}
	}

	// Auth warning
	if !c.AuthEnabled() {
		if c.OpenReadAllowed() {
			warnings = append(warnings, "no api_keys or read_only_keys configured - API read endpoints run in open mode on a loopback or explicitly allowed bind; mutating endpoints are blocked")
		} else {
			warnings = append(warnings, "no api_keys or read_only_keys configured and API is bound to a non-loopback host - only /health is accessible until keys are configured or server.allow_unauthenticated_read is set")
		}
	}
	if c.Enforcement != nil && c.Enforcement.AlertBatching != nil {
		if b := c.Enforcement.AlertBatching; b.WindowDuration < 0 || b.WindowDuration > 10*time.Minute || b.MaxBatchSize < 0 || b.MaxBatchSize > 1000 {
			errs = append(errs, "enforcement.alert_batching needs a window_duration of at most 10m and a max_batch_size of at most 1000")
		}
	}
	errs = append(errs, c.severityIssues()...)
	if c.Enforcement != nil {
		if _, err := c.Enforcement.Isolate.Kept(); err != nil {
			errs = append(errs, strings.Split(err.Error(), "\n")...)
		}
	}
	// Enforcement policy validation
	if c.Enforcement != nil && c.Enforcement.Enabled {
		errs = append(errs, c.Enforcement.identityIssues()...)
		errs = append(errs, c.mailMoveIssues()...)
		for _, action := range c.Enforcement.ApprovalGate.RequireApproval {
			if !knownAction(action) {
				errs = append(errs, fmt.Sprintf("enforcement.approval_gate.require_approval names unknown action %q", action))
			}
		}
		checkAllowed := func(where string, list []string) {
			for _, entry := range list {
				if _, err := parseAllowed(entry); err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", where, err))
				}
			}
		}
		checkAllowed("enforcement.global_allow_list", c.Enforcement.GlobalAllowList)
		if _, err := c.Enforcement.blockPolicy(); err != nil {
			errs = append(errs, strings.Split(err.Error(), "\n")...)
		}
		checkParams := func(where string, action string, params map[string]string) {
			if err := actionParamIssue(ActionType(action), params); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", where, err))
			} else if _, long, _ := parseDays(params["duration"]); long && ActionType(action) == ActionBlockIP {
				warnings = append(warnings, fmt.Sprintf("%s: duration %q is above the limit, so the block ends after 3650 days", where, params["duration"]))
			}
		}
		chains := NewChainExecutor(zerolog.Nop(), nil)
		for i := range c.Enforcement.ActionChains {
			chain := c.Enforcement.ActionChains[i]
			if chains.GetChains()[chain.Name] != nil {
				errs = append(errs, fmt.Sprintf("enforcement.action_chains names %q twice", chain.Name))
			}
			for _, step := range chain.Steps {
				if !knownAction(string(step.Action)) || step.Action == ActionChainRun {
					errs = append(errs, fmt.Sprintf("enforcement.action_chains %q step %q has unknown action %q", chain.Name, step.Name, step.Action))
				}
				checkParams(fmt.Sprintf("enforcement.action_chains %q step %q", chain.Name, step.Name), string(step.Action), step.Params)
			}
			if err := chains.RegisterChain(&chain); err != nil {
				errs = append(errs, "enforcement.action_chains: "+err.Error())
			}
		}
		for module, policy := range c.Enforcement.Policies {
			if policy.CooldownSeconds < 0 {
				errs = append(errs, fmt.Sprintf("enforcement.policies.%s.cooldown_seconds cannot be negative", module))
			}
			if policy.MaxActionsPerMin < 0 {
				errs = append(errs, fmt.Sprintf("enforcement.policies.%s.max_actions_per_min cannot be negative", module))
			}
			checkAllowed("enforcement.policies."+module+".allow_list", policy.AllowList)
			for i, action := range policy.Actions {
				checkParams(fmt.Sprintf("enforcement.policies.%s.actions[%d]", module, i), action.Action, action.Params)
				if !knownAction(action.Action) {
					errs = append(errs, fmt.Sprintf("enforcement.policies.%s.actions[%d].action %q is unknown", module, i, action.Action))
				}
				if action.Action == string(ActionChainRun) && chains.GetChains()[action.Params["name"]] == nil {
					errs = append(errs, fmt.Sprintf("enforcement.policies.%s.actions[%d] names no known action chain in params.name", module, i))
				}
			}
		}
		if c.Enforcement.Preset != "" {
			validPresets := map[string]bool{"safe": true, "lax": true, "balanced": true, "strict": true, "vps-agent": true}
			if !validPresets[c.Enforcement.Preset] {
				text := fmt.Sprintf("enforcement.preset %q is unknown (valid: safe, lax, balanced, strict, vps-agent)", c.Enforcement.Preset)
				if len(c.Enforcement.Policies) == 0 {
					errs = append(errs, text+"; without it there is no response at all")
				} else {
					warnings = append(warnings, text)
				}
			}
		}
	}

	return warnings, errs
}

func envBool(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
