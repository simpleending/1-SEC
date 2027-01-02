package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// ActionMoveMail moves one message into another folder of the same mailbox. It
// deletes nothing, and a person can take it back.
//
// Like the actions at a sign-in service it goes only back to the place where our
// own reader found the message: events about mail start no local action.
const ActionMoveMail ActionType = "move_mail"

// MailPlace is one message in a mailbox that this engine reads.
type MailPlace struct {
	Mailbox  string // the name under which the reader registered
	Validity uint32
	UID      uint32
	Key      string // a hash of its header lines
}

// MailMover is a mailbox that may be changed.
type MailMover interface {
	Name() string
	// MoveMail puts the message aside. The ID takes it back.
	MoveMail(ctx context.Context, place MailPlace) (id, details string, err error)
	ReturnMail(ctx context.Context, id string) error
}

// ErrNoSuchMail is the answer of a mailbox that did not move this message.
var ErrNoSuchMail = errors.New("no mailbox of this engine moved a mail with this name")

var mailMovers struct {
	sync.Mutex
	boxes map[string]MailMover
}

// RegisterMailMover makes a mailbox known for the action. nil takes it away.
func RegisterMailMover(mailbox string, m MailMover) {
	mailMovers.Lock()
	defer mailMovers.Unlock()
	if mailMovers.boxes == nil {
		mailMovers.boxes = map[string]MailMover{}
	}
	if mailMovers.boxes[mailbox] = m; m == nil {
		delete(mailMovers.boxes, mailbox)
	}
}

func mailMover(mailbox string) MailMover {
	mailMovers.Lock()
	defer mailMovers.Unlock()
	return mailMovers.boxes[mailbox]
}

// MailIDPrefix starts the name of each moved mail, as in 1sec enforce undo mail-1a2b3c4d5e.
const MailIDPrefix = "mail-"

// ReturnMail puts a moved mail back.
func ReturnMail(ctx context.Context, id string) error {
	mailMovers.Lock()
	boxes := make([]MailMover, 0, len(mailMovers.boxes))
	for _, m := range mailMovers.boxes {
		boxes = append(boxes, m)
	}
	mailMovers.Unlock()
	for _, m := range boxes {
		if err := m.ReturnMail(ctx, id); !errors.Is(err, ErrNoSuchMail) {
			return err
		}
	}
	return ErrNoSuchMail
}

const mailMark = "mail_mark"

// The mark survives the event bus, and only this process can write it.
func mailSignature(p MailPlace) string {
	mac := hmac.New(sha256.New, providerMarkKey)
	fmt.Fprintf(mac, "mail %q %d %d %q", p.Mailbox, p.Validity, p.UID, p.Key)
	return hex.EncodeToString(mac.Sum(nil))
}

// MarkMail says where our own reader found the message of this event.
func MarkMail(event *SecurityEvent, p MailPlace) {
	event.Details[mailMark] = fmt.Sprintf("%s %d %d %s %s", p.Mailbox, p.Validity, p.UID, p.Key, mailSignature(p))
}

func mailPlaceOf(event *SecurityEvent) *MailPlace {
	mark, _ := event.Details[mailMark].(string)
	part := strings.Split(mark, " ")
	if len(part) != 5 {
		return nil
	}
	validity, err := strconv.ParseUint(part[1], 10, 32)
	uid, err2 := strconv.ParseUint(part[2], 10, 32)
	p := MailPlace{part[0], uint32(validity), uint32(uid), part[3]}
	if err != nil || err2 != nil || !hmac.Equal([]byte(part[4]), []byte(mailSignature(p))) {
		return nil
	}
	return &p
}

// AllowMailMove says that the message behind parent is so surely a fraud that it
// may leave the inbox. Without it no alert about a mail can move one.
func AllowMailMove(alertEvent, parent *SecurityEvent) { alertEvent.mail = mailPlaceOf(parent) }

func mailMoveAllowed(alert *Alert) bool {
	return alert.mail != nil && alert.Sensor == nil && alert.Severity >= SeverityHigh && !responseAdvisoryOnly(alert)
}

// MoveMailExecutor runs the action.
type MoveMailExecutor struct{}

func (e *MoveMailExecutor) Validate(ResponseRule) error { return nil }

func (e *MoveMailExecutor) missingTarget(alert *Alert) string {
	if mailMover(alert.mail.Mailbox) == nil {
		return "1-SEC may only read this mailbox; move: true is not set for it"
	}
	return ""
}

func (p *MailPlace) label() string {
	name := "a mailbox"
	if m := mailMover(p.Mailbox); m != nil {
		name = m.Name()
	}
	return fmt.Sprintf("message %d in %s", p.UID, name)
}

func (e *MoveMailExecutor) Execute(ctx context.Context, alert *Alert, _ ResponseRule, logger zerolog.Logger) (target, details string, err error) {
	if !mailMoveAllowed(alert) {
		return "", "", errors.New("the alert is not about a mail that may be moved")
	}
	target = alert.mail.label()
	mailbox := mailMover(alert.mail.Mailbox)
	if mailbox == nil {
		return target, "", errors.New(e.missingTarget(alert))
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	id, details, err := mailbox.MoveMail(ctx, *alert.mail)
	logger.Warn().Str("mail", id).Bool("failed", err != nil).Msg("action in the mailbox")
	return target, details, err
}

// startMove runs the action beside the alert line. The mailbox takes one at a time.
func (re *ResponseEngine) startMove(run func()) {
	re.mu.RLock()
	defer re.mu.RUnlock() // Stop cancels under the same lock, then waits
	if re.ctx.Err() != nil {
		return
	}
	re.chainRuns.Add(1)
	go func() {
		defer re.chainRuns.Done()
		run()
	}()
}

// CanMoveMail tells a module whether the message of this event could be moved,
// so that it does not stay silent about the second mail of a campaign.
func CanMoveMail(event *SecurityEvent) bool {
	p := mailPlaceOf(event)
	return p != nil && mailMover(p.Mailbox) != nil
}

// mailMoveIssues checks the settings that belong together.
func (c *Config) mailMoveIssues() (errs []string) {
	allowed := false
	for _, source := range c.Collectors.Sources {
		allowed = allowed || source.Type == "imap" && source.Move
	}
	for module, policy := range c.Enforcement.Policies {
		for i, rule := range policy.Actions {
			if ActionType(rule.Action) == ActionMoveMail && !allowed {
				errs = append(errs, fmt.Sprintf("enforcement.policies.%s.actions[%d] move_mail needs a source of the type imap with move: true", module, i))
			}
		}
	}
	return errs
}
