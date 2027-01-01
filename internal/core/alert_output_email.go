package core

// Alerts by email. The first one is sent at once. Those that follow within a
// few minutes go out together in one message, and an hourly limit keeps a busy
// hour from filling the mailbox. A message holds a short summary of each alert,
// never its raw records.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultMailGroupMinutes = 5
	defaultMailPerHour      = 20
	maxMailRecipients       = 20
	maxAlertsInMail         = 25
	mailTimeout             = 30 * time.Second
)

// mailGroupUnit is a variable so tests can wait less.
var mailGroupUnit = time.Minute

// commandText is where a description starts to repeat a command or its input.
var commandText = regexp.MustCompile(`(?is)\(?\b(command( line)?|cmd|payload)\s*[:=].*`)

func (o OutputConfig) checkEmail() error {
	host, _, err := splitServer(o.Address)
	if err != nil {
		return err
	}
	switch o.Protocol {
	case "", "starttls", "tls":
	case "plain":
		if !isLoopbackHost(host) {
			return errors.New("protocol plain is only for this computer (127.0.0.1); use starttls or tls")
		}
	default:
		return fmt.Errorf("protocol %q is unknown (use starttls, tls or plain)", o.Protocol)
	}
	if _, err := mail.ParseAddress(o.From); err != nil {
		return errors.New("from must be one email address")
	}
	if len(o.To) == 0 || len(o.To) > maxMailRecipients {
		return fmt.Errorf("to must list 1 to %d email addresses", maxMailRecipients)
	}
	for _, to := range o.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("to: %q is not one email address", to)
		}
	}
	if (o.Username == "") != (o.PasswordEnv == "") {
		return errors.New("username and password_env are used together")
	}
	// The value is not repeated: somebody may have pasted the password itself.
	if o.PasswordEnv != "" && !envName.MatchString(o.PasswordEnv) {
		return errors.New("password_env takes the name of an environment variable, not the password")
	}
	if err := o.checkPace(); err != nil {
		return err
	}
	if o.GroupMinutes < 0 || o.GroupMinutes > 1440 {
		return errors.New("group_minutes must be 1 to 1440")
	}
	return o.checkReport()
}

// checkPace checks which alerts go out and how many, where each one reaches a person.
func (o OutputConfig) checkPace() error {
	if _, ok := mailSeverity(o.MinSeverity); !ok {
		return fmt.Errorf("min_severity %q is unknown (use info, low, medium, high or critical)", o.MinSeverity)
	}
	if o.MaxPerHour < 0 || o.MaxPerHour > 1000 {
		return errors.New("max_per_hour must be 1 to 1000")
	}
	return nil
}

func mailSeverity(name string) (Severity, bool) {
	if name == "" {
		return SeverityHigh, true
	}
	for s := SeverityInfo; s <= SeverityCritical; s++ {
		if strings.EqualFold(name, s.String()) {
			return s, true
		}
	}
	return 0, false
}

type mailAlert struct {
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Module      string   `json:"module"`
	Time        string   `json:"time"`
	Computer    string   `json:"computer"`
	ID          string   `json:"id"`
	Description string   `json:"description"`
	NextSteps   []string `json:"next_steps"`
}

// mailNote is what one message says, and what waits on disk for a dead server.
type mailNote struct {
	Alerts []mailAlert `json:"alerts"`
	More   int         `json:"more"` // alerts that are not listed
	Report *mailReport `json:"report,omitempty"`
}

// plainText removes line breaks and other control characters and cuts.
func plainText(s string, limit int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))), " ")
	if runes := []rune(s); len(runes) > limit {
		return string(runes[:limit]) + "..."
	}
	return s
}

func summarize(a *Alert) mailAlert {
	description := a.Description[:min(len(a.Description), 4000)]
	out := mailAlert{
		Title: plainText(a.Title, 120), Severity: a.Severity.String(), Module: plainText(a.Module, 64),
		Time: a.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC"), ID: plainText(a.ID, 64),
		Description: plainText(RedactCommandLine(commandText.ReplaceAllString(description, "")), 300),
	}
	for _, key := range []string{"hostname", "process_host", "syslog_hostname", "host_id"} {
		if name, ok := a.Metadata[key].(string); ok && name != "" && name != "-" {
			out.Computer = plainText(name, 100)
			break
		}
	}
	if out.Computer == "" {
		out.Computer, _ = os.Hostname()
	}
	for _, step := range a.Mitigations[:min(len(a.Mitigations), 4)] {
		out.NextSteps = append(out.NextSteps, plainText(step, 200))
	}
	return out
}

// mailGroup decides when a message leaves.
type mailGroup struct {
	lowest  Severity
	every   time.Duration
	perHour int
	emit    func(map[string]interface{})

	mu      sync.Mutex
	waiting mailNote
	timer   *time.Timer // set while later alerts are collected
	highest Severity    // the most serious one sent since collecting began
	sent    []time.Time // messages of the last hour
	stopped bool
	limited uint64 // times the hourly limit held a message back
	hidden  uint64 // alerts that were counted but not listed
}

func newMailGroup(o OutputConfig, emit func(map[string]interface{})) *mailGroup {
	g := &mailGroup{every: defaultMailGroupMinutes * mailGroupUnit, perHour: defaultMailPerHour, emit: emit}
	g.lowest, _ = mailSeverity(o.MinSeverity)
	if o.GroupMinutes > 0 {
		g.every = time.Duration(o.GroupMinutes) * mailGroupUnit
	}
	if o.MaxPerHour > 0 {
		g.perHour = o.MaxPerHour
	}
	return g
}

func (g *mailGroup) add(alert *Alert) {
	if alert.Severity < g.lowest {
		return
	}
	summary := summarize(alert)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return
	}
	// A more serious alert does not wait for the others.
	if (g.timer == nil || alert.Severity > g.highest) && g.allowed() {
		g.highest = alert.Severity
		g.send(mailNote{Alerts: []mailAlert{summary}})
		if g.timer == nil {
			g.wait()
		}
		return
	}
	if len(g.waiting.Alerts) < maxAlertsInMail {
		g.waiting.Alerts = append(g.waiting.Alerts, summary)
	} else {
		// Full: the least serious alert is counted instead of listed.
		least, _ := mailSeverity(g.waiting.Alerts[0].Severity)
		at := 0
		for i, a := range g.waiting.Alerts {
			if s, _ := mailSeverity(a.Severity); s < least {
				least, at = s, i
			}
		}
		if alert.Severity > least {
			g.waiting.Alerts = append(slices.Delete(g.waiting.Alerts, at, at+1), summary)
		}
		g.waiting.More++
		g.hidden++
	}
	if g.timer == nil {
		g.limited++
		g.wait()
	}
}

func (g *mailGroup) allowed() bool {
	g.sent = slices.DeleteFunc(g.sent, func(at time.Time) bool { return time.Since(at) >= time.Hour })
	return len(g.sent) < g.perHour
}

func (g *mailGroup) send(note mailNote) {
	g.sent = append(g.sent, time.Now())
	var payload map[string]interface{}
	data, err := json.Marshal(note)
	if err == nil && json.Unmarshal(data, &payload) == nil {
		g.emit(payload)
	}
}

func (g *mailGroup) wait() { g.timer = time.AfterFunc(g.every, g.flush) }

func (g *mailGroup) flush() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.timer = nil
	g.highest = SeverityInfo
	if g.stopped || len(g.waiting.Alerts) == 0 {
		return
	}
	if !g.allowed() {
		g.limited++
	} else {
		for _, a := range g.waiting.Alerts {
			s, _ := mailSeverity(a.Severity)
			g.highest = max(g.highest, s)
		}
		g.send(g.waiting)
		g.waiting = mailNote{}
	}
	g.wait()
}

// stop hands over what is still collected, so that it can be stored.
func (g *mailGroup) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopped = true
	if g.timer != nil {
		g.timer.Stop()
	}
	if len(g.waiting.Alerts) > 0 {
		g.send(g.waiting)
		g.waiting = mailNote{}
	}
}

func (g *mailGroup) counts() (collecting int, limited, hidden uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.waiting.Alerts) + g.waiting.More, g.limited, g.hidden
}

// permanentError is an answer that will not change by trying again.
type permanentError struct{ error }

func (permanentError) Is(target error) bool { return target == errWebhookTarget }

type mailSender struct {
	protocol, address, host string
	from                    *mail.Address
	to                      []*mail.Address
	username, password      string // the password is never logged or stored
	tls                     *tls.Config
}

func newMailSender(o OutputConfig) (*mailSender, error) {
	s := &mailSender{protocol: o.Protocol, address: o.Address, username: o.Username}
	if s.protocol == "" {
		s.protocol = "starttls"
	}
	var err error
	if s.host, _, err = splitServer(o.Address); err != nil {
		return nil, err
	}
	if s.from, err = mail.ParseAddress(o.From); err != nil {
		return nil, err
	}
	for _, entry := range o.To {
		to, err := mail.ParseAddress(entry)
		if err != nil {
			return nil, err
		}
		s.to = append(s.to, to)
	}
	if o.PasswordEnv != "" {
		if s.password = os.Getenv(o.PasswordEnv); s.password == "" {
			return nil, fmt.Errorf("the environment variable %s holds no password", o.PasswordEnv)
		}
	}
	s.tls, err = o.outputTLS(s.host)
	return s, err
}

// message writes the email. Text from alerts never reaches an address, and the
// only header that holds it is encoded and has no line breaks.
func (s *mailSender) message(delivery *WebhookDelivery) ([]byte, error) {
	var note mailNote
	data, err := json.Marshal(delivery.Payload)
	if err == nil {
		err = json.Unmarshal(data, &note)
	}
	if err != nil || len(note.Alerts) == 0 && note.Report == nil {
		return nil, permanentError{errors.New("the stored message cannot be read")}
	}
	subject := ""
	if note.Report != nil {
		subject = note.Report.subject()
	} else if total, first := len(note.Alerts)+note.More, note.Alerts[0]; total == 1 {
		subject = fmt.Sprintf("[1-SEC] %s: %s on %s", plainText(first.Severity, 10), plainText(first.Title, 120), plainText(first.Computer, 100))
	} else {
		highest := SeverityInfo
		for _, a := range note.Alerts {
			if severity, ok := mailSeverity(a.Severity); ok {
				highest = max(highest, severity)
			}
		}
		subject = fmt.Sprintf("[1-SEC] %d alerts, highest %s, on %s", total, highest, plainText(first.Computer, 100))
	}

	var out bytes.Buffer
	header := func(name, value string) { fmt.Fprintf(&out, "%s: %s\r\n", name, value) }
	header("From", s.from.String())
	to := make([]string, len(s.to))
	for i, address := range s.to {
		to[i] = address.String()
	}
	header("To", strings.Join(to, ",\r\n "))
	header("Subject", mime.QEncoding.Encode("utf-8", subject))
	header("Date", time.Now().Format(time.RFC1123Z))
	header("Message-ID", "<"+plainText(delivery.ID, 64)+"@1sec>")
	header("Auto-Submitted", "auto-generated")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	out.WriteString("\r\n")

	body := quotedprintable.NewWriter(&out)
	line := func(format string, values ...any) { fmt.Fprintf(body, format+"\n", values...) }
	if note.Report != nil {
		note.Report.write(line)
	} else {
		line("1-SEC reported the following.")
	}
	for _, a := range note.Alerts {
		line("\n----------------------------------------")
		line("Title:    %s", a.Title)
		line("Severity: %s", a.Severity)
		line("Module:   %s", a.Module)
		line("Time:     %s", a.Time)
		line("Computer: %s", a.Computer)
		line("Alert ID: %s", a.ID)
		if a.Description != "" {
			line("\nWhat happened:\n%s", a.Description)
		}
		if len(a.NextSteps) > 0 {
			line("\nWhat to do next:")
			for _, step := range a.NextSteps {
				line("- %s", step)
			}
		}
	}
	if note.More > 0 {
		line("\n%d more alerts are not listed here.", note.More)
	}
	if note.Report == nil {
		line("\nTo see an alert in full, run on the engine: 1sec alerts get ALERT_ID")
	}
	if err := body.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (s *mailSender) send(ctx context.Context, delivery *WebhookDelivery) (int, error) {
	message, err := s.message(delivery)
	if err != nil {
		return 0, err
	}
	err = s.deliver(ctx, message)
	var answer *textproto.Error
	switch {
	case err == nil:
		return 250, nil
	case !errors.As(err, &answer):
		return 0, err
	case errors.Is(err, errSignIn):
		// Tried again, so that a repaired account needs nothing else. The
		// server's words are left out: they could repeat what was sent.
		return 0, fmt.Errorf("%w (answer %d)", errSignIn, answer.Code)
	}
	refused := fmt.Errorf("the server answered %d %s", answer.Code, plainText(answer.Msg, 200))
	if answer.Code >= 500 { // do not ask again
		return 0, permanentError{refused}
	}
	return 0, refused
}

var errSignIn = errors.New("the server refused the user name or password")

func (s *mailSender) deliver(ctx context.Context, message []byte) error {
	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: outputDialTimeout}).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()
	switch s.protocol {
	case "plain":
		// "localhost" is a name, and a name can point anywhere.
		if remote, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || !remote.IP.IsLoopback() {
			return permanentError{errors.New("protocol plain is only for this computer")}
		}
	case "tls":
		conn = tls.Client(conn, s.tls)
	}
	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return err
	}
	defer client.Close()
	if s.protocol == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("the server does not offer STARTTLS; nothing was sent")
		}
		if err := client.StartTLS(s.tls); err != nil {
			return err
		}
	}
	if s.username != "" {
		_, methods := client.Extension("AUTH")
		auth := smtp.PlainAuth("", s.username, s.password, s.host)
		if !slices.Contains(strings.Fields(methods), "PLAIN") {
			auth = &loginAuth{s.username, s.password}
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("%w: %w", errSignIn, err)
		}
	}
	if err := client.Mail(s.from.Address); err != nil {
		return err
	}
	accepted := 0
	for _, to := range s.to {
		if err = client.Rcpt(to.Address); err == nil {
			accepted++
		}
	}
	if accepted == 0 {
		return err
	}
	body, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := body.Write(message); err != nil {
		return err
	}
	if err := body.Close(); err != nil {
		return err
	}
	_ = client.Quit() // the server has the message already
	return nil
}

// loginAuth is AUTH LOGIN, which some servers offer instead of PLAIN. It is
// used only after TLS, or with a server on this computer.
type loginAuth struct{ username, password string }

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !isLoopbackHost(server.Name) {
		return "", nil, errors.New("no password is sent without TLS")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(prompt []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSuffix(string(prompt), ":")) {
	case "username":
		return []byte(a.username), nil
	case "password":
		return []byte(a.password), nil
	}
	return nil, errors.New("the server asked for something else than a name and password")
}
