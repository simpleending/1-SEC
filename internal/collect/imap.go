package collect

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/mailfile"
	"github.com/rs/zerolog"
)

// IMAPCollector reads the new messages of one mailbox on a mail server. It opens
// the mailbox for reading only, so no message is changed or marked as read. With
// move: true the action move_mail can put a message aside; see imap_move.go.
//
// Config:
//
//	type: imap
//	log_path: "imaps://archive%40company.example@mail.company.example/INBOX"
//
// Environment:
//
//	IMAP_PASSWORD, and IMAP_USER if the address names nobody. For Exchange
//	Online instead ENTRA_TENANT, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET.
//
// Delivery is at least once.
type IMAPCollector struct {
	pollLoop
	target, tag       string
	address, mailbox  string
	user, password    string
	microsoft         *EntraCollector // gets the tokens for Exchange Online
	tokens            sync.Mutex      // the reader and a move can sign in at the same time
	encrypted         bool
	tls               *tls.Config // tests only
	stateFile         string
	state             imapState
	refusals          int
	stuck             uint32 // the message that could not be fetched, and how often
	stuckTries        int
	notBefore         time.Time
	now               func() time.Time
	patience, perMail time.Duration

	mayMove bool
	moves   movedMails
}

type imapState struct {
	Version  int    `json:"version"`
	Validity uint32 `json:"validity"` // changes when the server gives all messages new numbers
	Last     uint32 `json:"last"`     // every message up to this number was handled
}

const (
	imapVersion = 1
	imapRound   = 200 // messages in one look
	imapTries   = 5   // to fetch the same message
	imapLine    = 4 << 20
	imapMicro   = "outlook.office365.com"
)

func NewIMAPCollector(target, tag string) *IMAPCollector {
	return &IMAPCollector{pollLoop: pollLoop{interval: time.Minute, pause: time.Second}, target: strings.TrimSpace(target), tag: cmp.Or(tag, "mail"),
		now: time.Now, patience: 30 * time.Second, perMail: 3 * time.Minute}
}

func (c *IMAPCollector) Name() string {
	u, err := url.Parse(c.target)
	if err != nil {
		return "imap:"
	}
	u.User = nil // no password by mistake
	return "imap:" + u.String()
}

func (c *IMAPCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.target + "\x00" + c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("imap-%x.json", hash[:16]))
	}
}

func (c *IMAPCollector) prepare() error {
	u, err := url.Parse(c.target)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "imaps" && u.Scheme != "imap" {
		return errors.New("imap needs an address in log_path, such as imaps://archive%40company.example@mail.company.example/INBOX")
	}
	if _, set := u.User.Password(); set {
		return errors.New("imap takes the password from the environment variable IMAP_PASSWORD, not from log_path")
	}
	c.encrypted = u.Scheme == "imaps"
	if ip := net.ParseIP(u.Hostname()); !c.encrypted && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("imap needs imaps://, because a password is sent; imap:// works only for this computer")
	}
	c.address = net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), map[bool]string{true: "993", false: "143"}[c.encrypted]))
	c.mailbox = cmp.Or(strings.Trim(u.Path, "/"), "INBOX")
	c.user, c.password = cmp.Or(u.User.Username(), os.Getenv("IMAP_USER")), os.Getenv("IMAP_PASSWORD")
	if c.password == "" && strings.EqualFold(u.Hostname(), imapMicro) {
		entra := NewEntraCollector(os.Getenv("ENTRA_TENANT"), "")
		entra.graph = "https://" + imapMicro
		if err := entra.prepare(); err != nil {
			return errors.New("imap needs ENTRA_TENANT, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET for a mailbox of Exchange Online")
		}
		c.microsoft = entra
	}
	if c.user == "" || c.password == "" && c.microsoft == nil {
		return errors.New("imap needs the name of the mailbox user in log_path or IMAP_USER, and the password in IMAP_PASSWORD")
	}
	if strings.ContainsFunc(c.user+c.password+c.mailbox, func(r rune) bool { return r < ' ' || r == 0x7f }) || strings.ContainsFunc(c.mailbox, func(r rune) bool { return r > '~' }) {
		return errors.New("the user, the password or the mailbox for imap contains characters that cannot be sent")
	}
	if err := loadPollState(c.stateFile, &c.state); err != nil {
		return fmt.Errorf("imap: %w", err)
	}
	if c.state.Version != 0 && c.state.Version != imapVersion {
		return errors.New("the imap checkpoint comes from another version of 1-SEC; move it away to start again")
	}
	if c.mayMove {
		return c.openMoves()
	}
	return nil
}

func (c *IMAPCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.prepare(); err != nil {
		return err
	}
	if c.mayMove {
		core.RegisterMailMover(c.moves.name, c)
		context.AfterFunc(ctx, func() { core.RegisterMailMover(c.moves.name, nil) })
	}
	c.pollLoop.start(ctx, func(ctx context.Context) string { return c.poll(ctx, bus.PublishEvent, logger) })
	return nil
}

var errIMAPSignIn = errors.New("the mail server refused the sign-in")

func (c *IMAPCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) (state string) {
	if c.now().Before(c.notBefore) {
		return "fetch_failed"
	}
	logger = logger.With().Str("source", c.Name()).Logger()
	state, err := c.look(ctx, publish, logger)
	switch {
	case ctx.Err() != nil:
		return "stopped"
	case errors.Is(err, errIMAPSignIn):
		// A wrong password every minute would lock the account.
		c.refusals++
		c.notBefore = c.now().Add(min(time.Duration(c.refusals*c.refusals)*time.Minute, time.Hour))
		logger.Error().Err(err).Time("next_try", c.notBefore).Msg("the mailbox cannot be read")
		return "fetch_failed"
	case err != nil:
		logger.Error().Err(err).Msg("the mailbox cannot be read; 1-SEC tries again")
		return cmp.Or(state, "fetch_failed")
	}
	c.refusals = 0
	return state
}

func (c *IMAPCollector) save(logger zerolog.Logger) bool {
	c.state.Version = imapVersion
	err := savePollState(c.stateFile, c.state)
	if err != nil {
		logger.Error().Err(err).Msg("the place in the mailbox cannot be saved; messages may repeat after a restart")
	}
	return err == nil
}

// look signs in, reads what is new and signs out.
func (c *IMAPCollector) look(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) (string, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.close()
	defer context.AfterFunc(ctx, conn.close)()

	answer, err := conn.do("EXAMINE " + imapQuoted(c.mailbox))
	if err != nil {
		return "", fmt.Errorf("opening the mailbox: %w", err)
	}
	validity, next := imapNumber(answer, "[UIDVALIDITY "), imapNumber(answer, "[UIDNEXT ")
	if validity == 0 {
		return "", errors.New("the mail server gives its messages no lasting numbers (UIDVALIDITY), which 1-SEC needs")
	}
	if c.state.Validity != validity {
		first := c.state.Validity == 0
		if next == 0 {
			if next, err = conn.highest(); err != nil {
				return "", err
			}
			next++
		}
		c.state.Validity, c.state.Last = validity, next-1
		saved := c.save(logger)
		if !first {
			logger.Error().Msg("the mail server numbered its messages anew, for example after a restore; messages that came since the last look are not read")
			return "partial_response", nil
		}
		logger.Info().Msg("mail collection starts now; messages that are already in the mailbox are not read")
		if !saved {
			return "checkpoint_failed", nil
		}
		return "current", nil
	}

	answer, err = conn.do(fmt.Sprintf("UID SEARCH UID %d:*", uint64(c.state.Last)+1))
	if err != nil {
		return "", fmt.Errorf("looking for new messages: %w", err)
	}
	var fresh []uint32
	for _, line := range answer {
		if list, ok := imapCut(line.text, "* SEARCH"); ok {
			for number := range strings.FieldsSeq(list) {
				// A server answers n:* with its last message, also when that is an old one.
				if n, err := strconv.ParseUint(number, 10, 32); err == nil && uint32(n) > c.state.Last {
					fresh = append(fresh, uint32(n))
				}
			}
		}
	}
	slices.Sort(fresh)
	state := "current"
	if len(fresh) > imapRound {
		fresh, state = fresh[:imapRound], "catching_up"
	}
	for i, uid := range fresh {
		raw, err := conn.message(uid, c.perMail)
		if err != nil {
			if c.stuck != uid {
				c.stuck, c.stuckTries = uid, 0
			}
			// One damaged or very large message must not keep all later ones unread.
			if c.stuckTries++; c.stuckTries >= imapTries && ctx.Err() == nil {
				logger.Error().Uint32("uid", uid).Int("tries", c.stuckTries).Msg("a message could not be fetched and is left out; it was not checked")
				c.state.Last = uid
			}
			c.save(logger)
			return "", fmt.Errorf("reading a message: %w", err)
		}
		if raw != nil && !c.movedBefore(raw) { // nil: moved or deleted in the meantime
			m, err := mailfile.Parse(raw)
			if err != nil {
				logger.Warn().Str("reason", core.PlainText(err.Error(), 200)).Msg("a message could not be read")
				state = cmp.Or(map[string]string{"current": "partial_response"}[state], state)
			} else {
				m.Event.Source = "collector:" + c.tag
				if c.mayMove {
					core.MarkMail(m.Event, core.MailPlace{Mailbox: c.moves.name, Validity: validity, UID: uid, Key: mailKey(raw)})
				}
				if err := publish(m.Event); err != nil {
					c.save(logger)
					return "publish_failed", fmt.Errorf("the engine did not take the message: %w", err)
				}
				if core.IsCut(m.Event) {
					m.Gaps = append(m.Gaps, "the message is too large for the event bus and was shortened")
				}
				if len(m.Gaps) > 0 {
					logger.Warn().Str("gaps", strings.Join(m.Gaps, "; ")).Msg("a message was read only in part")
				}
			}
		}
		if c.state.Last = uid; i%50 == 49 {
			c.save(logger)
		}
	}
	if len(fresh) > 0 && !c.save(logger) {
		return "checkpoint_failed", nil
	}
	_, _ = conn.do("LOGOUT")
	return state, nil
}

func (c *IMAPCollector) connect(ctx context.Context) (*imapConn, error) {
	dialer := &net.Dialer{Timeout: c.patience}
	raw, err := dialer.DialContext(ctx, "tcp", c.address)
	if err != nil {
		return nil, fmt.Errorf("no answer: %w", err)
	}
	conn := &imapConn{Conn: raw, patience: c.patience}
	if c.encrypted {
		config := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.tls != nil {
			config = c.tls.Clone()
		}
		config.ServerName, _, _ = net.SplitHostPort(c.address)
		secure := tls.Client(raw, config)
		_ = raw.SetDeadline(time.Now().Add(c.patience))
		if err := secure.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("the encrypted connection failed: %w", err)
		}
		conn.Conn = secure
	}
	conn.in = bufio.NewReaderSize(conn.Conn, 32<<10)
	if err := c.signIn(ctx, conn); err != nil {
		conn.close()
		return nil, err
	}
	return conn, nil
}

func (c *IMAPCollector) signIn(ctx context.Context, conn *imapConn) error {
	_ = conn.SetDeadline(time.Now().Add(conn.patience))
	hello, err := conn.line(0)
	if err != nil {
		return fmt.Errorf("no greeting: %w", err)
	}
	if _, ok := imapCut(hello.text, "* PREAUTH"); ok {
		return nil
	}
	if _, ok := imapCut(hello.text, "* OK"); !ok {
		return fmt.Errorf("the mail server does not take the connection: %s", core.PlainText(hello.text, 120))
	}
	can, err := conn.do("CAPABILITY")
	if err != nil {
		return err
	}
	offers := func(what string) bool {
		return slices.ContainsFunc(can, func(l imapAnswer) bool {
			list, ok := imapCut(l.text, "* CAPABILITY")
			return ok && slices.Contains(strings.Fields(strings.ToUpper(list)), what)
		})
	}
	var refused *imapRefusal
	switch {
	case c.microsoft != nil:
		c.tokens.Lock()
		token, err := c.microsoft.currentToken(ctx)
		c.tokens.Unlock()
		if err != nil {
			return err
		}
		_, err = conn.do("AUTHENTICATE XOAUTH2", "user="+c.user+"\x01auth=Bearer "+token+"\x01\x01", "")
		if errors.As(err, &refused) {
			c.tokens.Lock()
			c.microsoft.until = time.Time{}
			c.tokens.Unlock()
			return fmt.Errorf("%w; the app needs the permission IMAP.AccessAsApp and access to this mailbox", errIMAPSignIn)
		}
		return err
	case offers("AUTH=PLAIN"):
		_, err = conn.do("AUTHENTICATE PLAIN", "\x00"+c.user+"\x00"+c.password)
	case offers("LOGINDISABLED"):
		return errors.New("the mail server takes no password on this connection")
	case strings.ContainsFunc(c.user+c.password, func(r rune) bool { return r > '~' }):
		return errors.New("the mail server takes only plain Latin letters in the user and the password")
	default:
		_, err = conn.do("LOGIN " + imapQuoted(c.user) + " " + imapQuoted(c.password))
	}
	if errors.As(err, &refused) {
		return fmt.Errorf("%w; check the user and the password. Many providers need an app password", errIMAPSignIn)
	}
	return err
}

// imapConn is one connection to a mail server (RFC 9051, and RFC 3501 before it).
type imapConn struct {
	net.Conn
	in       *bufio.Reader
	patience time.Duration
	count    int
	done     string // the last line of the last answer, which can hold COPYUID
}

type imapAnswer struct {
	text string
	data []byte // the last block of raw bytes in this answer
}

// imapRefusal is a NO or BAD. Its text comes from the server.
type imapRefusal struct{ text string }

func (e *imapRefusal) Error() string {
	return "the mail server refused: " + core.PlainText(e.text, 120)
}

func (c *imapConn) close() { _ = c.Conn.Close() }

func imapQuoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// imapCut is strings.CutPrefix for words that may be in small letters.
func imapCut(text, start string) (string, bool) {
	if len(text) < len(start) || !strings.EqualFold(text[:len(start)], start) {
		return "", false
	}
	return text[len(start):], true
}

// imapNumber finds a number such as in "* OK [UIDNEXT 4392] Predicted next UID".
func imapNumber(answer []imapAnswer, name string) uint32 {
	for _, l := range answer {
		if rest, ok := imapCut(l.text, "* OK "+name); ok {
			digits, _, _ := strings.Cut(rest, "]")
			if n, err := strconv.ParseUint(digits, 10, 32); err == nil {
				return uint32(n)
			}
		}
	}
	return 0
}

// do sends a command and returns the answers before its end. The secrets are
// sent one by one when the server asks for more.
func (c *imapConn) do(command string, secrets ...string) ([]imapAnswer, error) {
	return c.within(c.patience, command, secrets...)
}

func (c *imapConn) within(wait time.Duration, command string, secrets ...string) ([]imapAnswer, error) {
	c.count++
	tag := fmt.Sprintf("s%d ", c.count)
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := io.WriteString(c, tag+command+"\r\n"); err != nil {
		return nil, err
	}
	var all []imapAnswer
	size := 0
	for {
		l, err := c.line(size)
		if err != nil {
			return nil, err
		}
		size += len(l.text) + len(l.data) + 64
		if rest, ok := strings.CutPrefix(l.text, tag); ok {
			if _, ok := imapCut(rest, "OK"); ok {
				c.done = rest
				return all, nil
			}
			return nil, &imapRefusal{rest}
		}
		if strings.HasPrefix(l.text, "+") {
			if len(secrets) == 0 {
				return nil, errors.New("the mail server asks for more than 1-SEC can answer")
			}
			if _, err := io.WriteString(c, base64.StdEncoding.EncodeToString([]byte(secrets[0]))+"\r\n"); err != nil {
				return nil, err
			}
			secrets = secrets[1:]
			continue
		}
		if rest, ok := imapCut(l.text, "* BYE"); ok && command != "LOGOUT" {
			return nil, fmt.Errorf("the mail server ended the connection: %s", core.PlainText(rest, 120))
		}
		all = append(all, l)
	}
}

// line reads one answer. A block of raw bytes can stand in it, announced by
// its size: BODY[] {342}. Everything of one command together has a limit.
func (c *imapConn) line(used int) (a imapAnswer, err error) {
	var text []byte
	for {
		start := len(text)
		for {
			part, err := c.in.ReadSlice('\n')
			text = append(text, part...)
			if len(text)+used > imapLine+mailfile.MaxMessage {
				return a, errors.New("the answer of the mail server is too long")
			}
			if err == nil {
				break
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				return a, err
			}
			if len(text) > imapLine {
				return a, errors.New("a line of the mail server is too long")
			}
		}
		text = []byte(strings.TrimRight(string(text), "\r\n"))
		open := strings.LastIndexByte(string(text), '{')
		if open < start || !strings.HasSuffix(string(text), "}") {
			a.text = string(text)
			return a, nil
		}
		size, err := strconv.ParseUint(strings.TrimSuffix(string(text[open+1:len(text)-1]), "+"), 10, 32)
		if err != nil { // a brace in ordinary text
			a.text = string(text)
			return a, nil
		}
		if size > mailfile.MaxMessage+1 || used+len(text)+int(size) > imapLine+mailfile.MaxMessage {
			return a, errors.New("the mail server sends more than was asked for")
		}
		a.data = make([]byte, size)
		if _, err := io.ReadFull(c.in, a.data); err != nil {
			return a, err
		}
	}
}

// highest returns the number of the newest message, or 0 in an empty mailbox.
func (c *imapConn) highest() (uint32, error) {
	answer, err := c.do("UID SEARCH ALL")
	if err != nil {
		return 0, err
	}
	var most uint32
	for _, l := range answer {
		if list, ok := imapCut(l.text, "* SEARCH"); ok {
			for number := range strings.FieldsSeq(list) {
				if n, err := strconv.ParseUint(number, 10, 32); err == nil {
					most = max(most, uint32(n))
				}
			}
		}
	}
	return most, nil
}

// message reads one message without marking it as read. It returns nil when
// the message is gone.
func (c *imapConn) message(uid uint32, wait time.Duration) ([]byte, error) {
	answer, err := c.within(wait, fmt.Sprintf("UID FETCH %d (UID BODY.PEEK[]<0.%d>)", uid, mailfile.MaxMessage+1))
	if err != nil {
		return nil, err
	}
	for _, l := range answer {
		if at := strings.Index(strings.ToUpper(l.text), "BODY[]"); at >= 0 {
			if l.data == nil { // a short text in quotes, which RFC 9051 allows
				_, text, _ := strings.Cut(l.text[at:], ` "`)
				return []byte(strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(strings.TrimRight(text, `")`))), nil
			}
			return l.data, nil
		}
	}
	return nil, nil
}
