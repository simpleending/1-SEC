package core

// Alert outputs send alerts to a log server (SIEM) or a mail server that the
// operator names. Unlike a webhook, such a server may be inside the private network. So outputs
// are set in the config file only, never over the API or from the cloud. The
// webhook sender keeps refusing private addresses.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/rs/zerolog"
)

// OutputConfig is one entry of alerts.outputs.
type OutputConfig struct {
	Name     string `yaml:"name" json:"name"`
	Type     string `yaml:"type" json:"type"` // one of AlertOutputTypes
	Address  string `yaml:"address,omitempty" json:"address,omitempty"`
	Protocol string `yaml:"protocol,omitempty" json:"protocol,omitempty"` // udp, tcp or tls
	Format   string `yaml:"format,omitempty" json:"format,omitempty"`     // cef, leef or json
	Framing  string `yaml:"framing,omitempty" json:"framing,omitempty"`   // octet or newline
	URL      string `yaml:"url,omitempty" json:"url,omitempty"`
	// TokenEnv names an environment variable. The token never is in the file.
	TokenEnv string `yaml:"token_env,omitempty" json:"token_env,omitempty"`
	Auth     string `yaml:"auth,omitempty" json:"auth,omitempty"` // elasticsearch: apikey, basic or bearer
	Index    string `yaml:"index,omitempty" json:"index,omitempty"`
	CAFile   string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`

	// For type jira.
	Project   string `yaml:"project,omitempty" json:"project,omitempty"`
	IssueType string `yaml:"issue_type,omitempty" json:"issue_type,omitempty"`

	// For type email; address is the server and protocol starttls, tls or plain.
	From         string   `yaml:"from,omitempty" json:"from,omitempty"`
	To           []string `yaml:"to,omitempty" json:"to,omitempty"`
	Username     string   `yaml:"username,omitempty" json:"username,omitempty"`
	PasswordEnv  string   `yaml:"password_env,omitempty" json:"password_env,omitempty"`
	MinSeverity  string   `yaml:"min_severity,omitempty" json:"min_severity,omitempty"`
	GroupMinutes int      `yaml:"group_minutes,omitempty" json:"group_minutes,omitempty"`
	MaxPerHour   int      `yaml:"max_per_hour,omitempty" json:"max_per_hour,omitempty"`
	Report       string   `yaml:"report,omitempty" json:"report,omitempty"` // daily or weekly
	ReportHour   *int     `yaml:"report_hour,omitempty" json:"report_hour,omitempty"`
}

const (
	maxAlertOutputs = 8
	maxCAFileBytes  = 1 << 20
	defaultESIndex  = "1sec-alerts"
)

var (
	outputName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	envName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	splunkIndex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$`)
	elasticName = regexp.MustCompile(`^[a-z0-9.][a-z0-9._-]{0,200}$`)
)

// AlertOutputTypes are the supported values of type.
func AlertOutputTypes() []string {
	return []string{"syslog", "splunk_hec", "elasticsearch", "email", "pagerduty", "servicenow", "jira"}
}

// opensTickets is true for a service where each alert calls somebody or makes a ticket.
func (o OutputConfig) opensTickets() bool {
	return o.Type == "pagerduty" || o.Type == "servicenow" || o.Type == "jira"
}

// withURL fills in the public address of PagerDuty.
func (o OutputConfig) withURL() OutputConfig {
	if o.Type == "pagerduty" && o.URL == "" {
		o.URL = pagerDutyURL
	}
	return o
}

// outputIssues checks alerts.outputs and contacts nobody.
func outputIssues(outputs []OutputConfig) (errs []string) {
	if len(outputs) > maxAlertOutputs {
		return []string{fmt.Sprintf("alerts.outputs holds at most %d entries", maxAlertOutputs)}
	}
	names := map[string]bool{}
	for i, o := range outputs {
		if err := o.check(); err != nil {
			errs = append(errs, fmt.Sprintf("alerts.outputs entry %d: %v", i+1, err))
		}
		if names[o.Name] {
			errs = append(errs, fmt.Sprintf("alerts.outputs entry %d: the name %q is used twice", i+1, o.Name))
		}
		names[o.Name] = true
	}
	return errs
}

func (o OutputConfig) check() error {
	if !outputName.MatchString(o.Name) {
		return errors.New("name is required: up to 32 small letters, digits, - or _")
	}
	var allowed []string
	switch o.Type {
	case "syslog":
		allowed = []string{"address", "protocol", "format", "framing", "ca_file"}
	case "splunk_hec":
		allowed = []string{"url", "token_env", "index", "ca_file"}
	case "elasticsearch":
		allowed = []string{"url", "token_env", "auth", "index", "ca_file"}
	case "email":
		allowed = []string{"address", "protocol", "ca_file", "from", "to", "username", "password_env", "min_severity", "group_minutes", "max_per_hour", "report", "report_hour"}
	case "pagerduty":
		allowed = []string{"url", "token_env", "ca_file", "min_severity", "max_per_hour"}
	case "servicenow":
		allowed = []string{"url", "token_env", "auth", "ca_file", "min_severity", "max_per_hour"}
	case "jira":
		allowed = []string{"url", "token_env", "auth", "ca_file", "project", "issue_type", "min_severity", "max_per_hour"}
	default:
		return fmt.Errorf("type %q is unknown (use %s)", o.Type, strings.Join(AlertOutputTypes(), ", "))
	}
	number := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	hour := ""
	if o.ReportHour != nil {
		hour = "set"
	}
	for _, field := range []struct{ name, value string }{
		{"address", o.Address}, {"protocol", o.Protocol}, {"format", o.Format}, {"framing", o.Framing}, {"url", o.URL},
		{"token_env", o.TokenEnv}, {"auth", o.Auth}, {"index", o.Index}, {"ca_file", o.CAFile}, {"project", o.Project}, {"issue_type", o.IssueType},
		{"from", o.From}, {"to", strings.Join(o.To, ",")}, {"username", o.Username}, {"password_env", o.PasswordEnv},
		{"min_severity", o.MinSeverity}, {"group_minutes", number(o.GroupMinutes)}, {"max_per_hour", number(o.MaxPerHour)}, {"report", o.Report}, {"report_hour", hour},
	} {
		if field.value != "" && !strings.Contains(" "+strings.Join(allowed, " ")+" ", " "+field.name+" ") {
			return fmt.Errorf("%s is not a setting of type %s", field.name, o.Type)
		}
	}
	// The value is not repeated: somebody may have pasted the token itself.
	if o.TokenEnv != "" && !envName.MatchString(o.TokenEnv) {
		return errors.New("token_env takes the name of an environment variable, not the token")
	}
	secure := false
	if o.Type == "email" {
		if err := o.checkEmail(); err != nil {
			return err
		}
		secure = o.Protocol != "plain"
	} else if o.Type == "syslog" {
		if err := o.checkSyslog(); err != nil {
			return err
		}
		secure = o.Protocol == "tls"
	} else {
		u, err := o.withURL().endpoint()
		if err != nil {
			return err
		}
		secure = u.Scheme == "https"
		if o.Type == "splunk_hec" {
			if o.TokenEnv == "" {
				return errors.New("token_env is required")
			}
			if o.Index != "" && !splunkIndex.MatchString(o.Index) {
				return fmt.Errorf("index %q is not a Splunk index name", o.Index)
			}
		} else if o.opensTickets() {
			if o.TokenEnv == "" {
				return errors.New("token_env is required")
			}
			if o.Auth != "" && o.Auth != "basic" && o.Auth != "bearer" {
				return fmt.Errorf("auth %q is unknown (use basic or bearer)", o.Auth)
			}
			if err := o.checkPace(); err != nil {
				return err
			}
			if o.Type == "jira" {
				if err := o.checkJira(); err != nil {
					return err
				}
			}
		} else {
			switch o.Auth {
			case "", "apikey", "basic", "bearer":
			default:
				return fmt.Errorf("auth %q is unknown (use apikey, basic or bearer)", o.Auth)
			}
			if o.Auth != "" && o.TokenEnv == "" {
				return errors.New("auth needs token_env")
			}
			if o.Index != "" && !elasticName.MatchString(o.Index) || o.Index == "." || o.Index == ".." {
				return fmt.Errorf("index %q is not an index name (small letters, digits, . _ -)", o.Index)
			}
		}
	}
	if o.CAFile != "" {
		if !secure {
			return errors.New("ca_file needs TLS")
		}
		if _, err := loadCAFile(o.CAFile); err != nil {
			return err
		}
	}
	return nil
}

func splitServer(address string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(address)
	n, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("address %q must be host:port", address)
	}
	return host, port, nil
}

func (o OutputConfig) checkSyslog() error {
	if _, _, err := splitServer(o.Address); err != nil {
		return err
	}
	switch o.Protocol {
	case "udp":
		if o.Framing != "" {
			return errors.New("framing is for tcp and tls; udp sends one record per packet")
		}
	case "tcp", "tls":
	default:
		return fmt.Errorf("protocol %q is unknown (use udp, tcp or tls)", o.Protocol)
	}
	switch o.Format {
	case "", "cef", "leef", "json":
	default:
		return fmt.Errorf("format %q is unknown (use cef, leef or json)", o.Format)
	}
	switch o.Framing {
	case "", "octet", "newline":
		return nil
	}
	return fmt.Errorf("framing %q is unknown (use octet or newline)", o.Framing)
}

// endpoint is the url of an HTTP output. Plain HTTP stays on this computer.
func (o OutputConfig) endpoint() (*url.URL, error) {
	u, err := url.Parse(o.URL)
	switch {
	case err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http":
		return nil, errors.New("url must be an https:// address")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("url cannot hold a user, password, query or fragment; the token comes from token_env")
	case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
		return nil, errors.New("url must use https; plain http is only for this computer (127.0.0.1)")
	}
	return u, nil
}

func loadCAFile(path string) (*x509.CertPool, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCAFileBytes {
		return nil, fmt.Errorf("ca_file %q is not a readable certificate file", path)
	}
	data, err := os.ReadFile(path)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("ca_file %q holds no PEM certificate", path)
	}
	return pool, nil
}

// outputTLS checks certificates, always. With ca_file, only that file is trusted.
func (o OutputConfig) outputTLS(host string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if o.CAFile == "" {
		return cfg, nil
	}
	pool, err := loadCAFile(o.CAFile)
	cfg.RootCAs = pool
	return cfg, err
}

// outputRetry is a variable so tests can wait less.
var outputRetry = DefaultWebhookRetryConfig

// AlertOutputs sends alerts to the servers of alerts.outputs. Each has its own
// queue, so a slow or dead one delays neither detection nor the others.
type AlertOutputs struct {
	list   []*alertOutput
	logger zerolog.Logger
}

type alertOutput struct {
	name, kind, target string
	bestEffort         bool
	queue              *WebhookDispatcher
	close              func()
	mail               *mailGroup // set for email, which collects alerts
	tickets            *ticketGroup
	report             *reportPlan
}

func newAlertOutputs(cfg *Config, logger zerolog.Logger) (*AlertOutputs, error) {
	if errs := outputIssues(cfg.Alerts.Outputs); len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	// Everything that can fail is done before the first queue starts.
	type prepared struct {
		*alertOutput
		retry WebhookRetryConfig
	}
	var ready []prepared
	for _, o := range cfg.Alerts.Outputs {
		p := prepared{&alertOutput{name: o.Name, kind: o.Type}, outputRetry()}
		if o.Type == "email" {
			s, err := newMailSender(o)
			if err != nil {
				return nil, fmt.Errorf("alerts.outputs %q: %w", o.Name, err)
			}
			p.target, p.close = "smtp+"+s.protocol+"://"+o.Address, func() {}
			p.retry.send, p.retry.Workers = s.send, 1
			out := p.alertOutput
			p.mail = newMailGroup(o, func(payload map[string]interface{}) { out.queue.Enqueue(out.target, payload, nil) })
			if o.Report != "" {
				p.report = &reportPlan{weekly: o.Report == "weekly", hour: defaultReportHour}
				if o.ReportHour != nil {
					p.report.hour = *o.ReportHour
				}
			}
		} else if o.Type == "syslog" {
			s, err := newSyslogSender(o)
			if err != nil {
				return nil, fmt.Errorf("alerts.outputs %q: %w", o.Name, err)
			}
			p.target, p.bestEffort, p.close = "syslog+"+o.Protocol+"://"+o.Address, o.Protocol == "udp", s.close
			p.retry.send, p.retry.Workers = s.send, 1 // one connection, in order
		} else {
			s, err := newHTTPOutput(o)
			if err != nil {
				return nil, fmt.Errorf("alerts.outputs %q: %w", o.Name, err)
			}
			p.target, p.close = o.Type+"+"+s.url, s.client.CloseIdleConnections
			p.retry.send, p.retry.Workers = s.send, 2
			if o.opensTickets() {
				p.retry.Workers, p.retry.ordered = 1, true // opened before closed
				out := p.alertOutput
				p.tickets = newTicketGroup(o, func(payload map[string]interface{}) { out.queue.Enqueue(out.target, payload, nil) })
			}
		}
		ready = append(ready, p)
	}

	all := &AlertOutputs{logger: logger.With().Str("component", "alert_outputs").Logger()}
	for _, p := range ready {
		p.queue = NewWebhookDispatcher(logger.With().Str("output", p.name).Logger(), p.retry)
		if dir := deliveryDir(cfg, "outputs"); dir != "" && !p.bestEffort {
			if err := p.queue.storeIn(filepath.Join(dir, p.name), p.target); err != nil {
				all.logger.Error().Err(err).Str("output", p.name).Msg("alerts for this output are kept in memory only")
			}
		}
		if p.bestEffort {
			all.logger.Warn().Str("output", p.name).Msg("syslog over udp is best effort: a lost packet is not noticed and not sent again")
		}
		all.list = append(all.list, p.alertOutput)
	}
	return all, nil
}

// Send queues the alert for every output and returns at once.
func (a *AlertOutputs) Send(alert *Alert) {
	data, err := json.Marshal(alert)
	var payload map[string]interface{}
	if err == nil {
		err = json.Unmarshal(data, &payload)
	}
	if err != nil {
		a.logger.Error().Err(err).Msg("an alert could not be written for alerts.outputs")
		return
	}
	for _, o := range a.list {
		if o.mail != nil {
			o.mail.add(alert)
			continue
		}
		if o.tickets != nil {
			o.tickets.add(alert)
			continue
		}
		o.queue.Enqueue(o.target, payload, nil) // senders only read the payload
	}
}

// Changed passes on that somebody took, closed or reopened an alert.
func (a *AlertOutputs) Changed(alert *Alert) {
	for _, o := range a.list {
		if o.tickets != nil {
			o.tickets.changed(alert)
		}
	}
}

// Stats counts alerts per output since the engine started.
func (a *AlertOutputs) Stats() []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(a.list))
	for _, o := range a.list {
		sent, waiting, failed, dropped, lastError := o.queue.counts()
		row := map[string]interface{}{
			"name": o.name, "type": o.kind, "target": o.target,
			"best_effort": o.bestEffort, "stored": o.queue.stored() != nil,
			"sent": sent, "waiting": waiting, "failed": failed, "dropped": dropped, "last_error": lastError, "failing": o.queue.failing.Load(),
		}
		if o.mail != nil { // here sent counts messages
			row["collecting"], row["held_by_hourly_limit"], row["not_listed"] = o.mail.counts()
		}
		if o.tickets != nil {
			row["held_by_hourly_limit"] = o.tickets.heldCount()
		}
		out = append(out, row)
	}
	return out
}

// Dispatchers gives the queues, for listing and repeating failed deliveries.
func (a *AlertOutputs) Dispatchers() []*WebhookDispatcher {
	out := make([]*WebhookDispatcher, len(a.list))
	for i, o := range a.list {
		out[i] = o.queue
	}
	return out
}

func (a *AlertOutputs) Stop() {
	for _, o := range a.list {
		if o.mail != nil {
			o.mail.stop()
		}
		o.queue.Stop()
		o.close()
	}
}
