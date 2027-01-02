package collect

// Puts a surely forged message into another folder of the same mailbox, and
// back. Nothing is deleted: a server without MOVE (RFC 6851) gets a copy, and the
// original leaves the inbox only after the copy was seen. Each step asks again
// whether the number still belongs to the same message.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	imapAside     = "1-SEC suspicious"
	movesPerHour  = 20
	maxMoves      = 5000
	keepMoves     = 90 * 24 * time.Hour
	imapLookAside = 300 // newest messages to look through for one without a known number
)

// movedMail is one message that was put aside.
type movedMail struct {
	ID       string    `json:"id"`
	Key      string    `json:"key"`
	At       time.Time `json:"at"`
	Folder   string    `json:"folder"`
	Validity uint32    `json:"validity,omitempty"`
	UID      uint32    `json:"uid,omitempty"` // 0: the server did not say
	State    mailState `json:"state"`
	Back     bool      `json:"back,omitempty"`
	// Where the message was before. It keeps this number as long as it stays there.
	FromValidity uint32 `json:"from_validity"`
	FromUID      uint32 `json:"from_uid"`
}

// mailState says what is known about a message after an attempt to move it.
type mailState string

const (
	mailStayed    mailState = ""          // nothing changed
	mailMoved     mailState = "moved"     // it is in the new folder only
	mailCopied    mailState = "copied"    // it is still in the old folder, and a copy can be in the new one
	mailUnknown   mailState = "unknown"   // the connection ended before the answer
	mailReturning mailState = "returning" // the same, on the way back
)

type movedMails struct {
	mu   sync.Mutex // also keeps two changes of the mailbox apart
	look sync.Mutex // for the list alone, which the reader of new mail needs too
	name string
	file string
	list []movedMail
}

// mailKey names a message by its header lines. They hold the Message-ID and the
// lines of the own server with the time, so no other message has them.
func mailKey(raw []byte) string {
	head := raw
	for _, end := range []string{"\r\n\r\n", "\n\n"} {
		if at := bytes.Index(raw, []byte(end)); at >= 0 && at < len(head) {
			head = raw[:at]
		}
	}
	sum := sha256.Sum256(bytes.TrimRight(head, "\r\n"))
	return fmt.Sprintf("%x", sum[:16])
}

func (c *IMAPCollector) openMoves() error {
	if c.stateFile == "" {
		return errors.New("imap with move: true needs a data folder, where 1-SEC notes what it moved")
	}
	sum := sha256.Sum256([]byte(c.target))
	c.moves.name = fmt.Sprintf("imap-%x", sum[:8])
	c.moves.file = strings.TrimSuffix(c.stateFile, ".json") + "-moved.json"
	if err := loadPollState(c.moves.file, &c.moves.list); err != nil {
		return fmt.Errorf("the list of moved mails: %w", err)
	}
	return nil
}

// note changes the list and saves it.
func (m *movedMails) note(change func(list []movedMail) []movedMail, now time.Time) error {
	m.look.Lock()
	defer m.look.Unlock()
	list := change(slices.Clone(m.list))
	list = slices.DeleteFunc(list, func(x movedMail) bool { return now.Sub(x.At) > keepMoves })
	list = list[max(0, len(list)-maxMoves):]
	if err := savePollState(m.file, list); err != nil {
		return fmt.Errorf("the list of moved mails cannot be saved: %w", err)
	}
	m.list = list
	return nil
}

func (m *movedMails) find(is func(movedMail) bool) (movedMail, bool) {
	m.look.Lock()
	defer m.look.Unlock()
	if i := slices.IndexFunc(m.list, is); i >= 0 {
		return m.list[i], true
	}
	return movedMail{}, false
}

// movedBefore is true for a message that came back into the mailbox. Somebody
// decided so, and it is not judged again.
func (c *IMAPCollector) movedBefore(raw []byte) bool {
	if !c.mayMove {
		return false
	}
	key := mailKey(raw)
	_, found := c.moves.find(func(x movedMail) bool { return x.Key == key })
	return found
}

// MoveMail puts one message aside.
func (c *IMAPCollector) MoveMail(ctx context.Context, place core.MailPlace) (id, details string, err error) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	now := c.now()
	if before, again := c.moves.find(func(x movedMail) bool { return x.Key == place.Key }); again { // another alert about the same mail
		switch {
		case before.Back:
			return before.ID, "", errors.New("somebody put this mail back, so it stays in the mailbox")
		case before.State == mailMoved:
			return before.ID, "this mail was already moved; put it back with: 1sec enforce undo " + before.ID, nil
		}
		return before.ID, "", fmt.Errorf("1-SEC tried to move this mail before, and %s", before.doubt())
	}
	recent := 0
	c.moves.find(func(x movedMail) bool {
		if now.Sub(x.At) < time.Hour {
			recent++
		}
		return false
	})
	if recent >= movesPerHour {
		return "", "", fmt.Errorf("%d mails were moved within an hour, which is the limit; the others stay where they are", movesPerHour)
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return "", "", err
	}
	defer conn.close()
	defer context.AfterFunc(ctx, conn.close)()
	aside, err := conn.aside()
	if err != nil {
		return "", "", err
	}
	// Written down before the first change, so that no crash hides a move.
	moved := movedMail{ID: core.MailIDPrefix + place.Key[:min(10, len(place.Key))], Key: place.Key, At: now, Folder: aside,
		State: mailUnknown, FromValidity: place.Validity, FromUID: place.UID}
	if err := c.moves.note(func(list []movedMail) []movedMail { return append(list, moved) }, now); err != nil {
		return "", "", err
	}
	copied, err := conn.transfer(c.mailbox, place.Validity, place.UID, place.Key, aside)
	problem := c.moves.note(func(list []movedMail) []movedMail {
		for i := range list {
			if list[i].ID == moved.ID {
				list[i].Validity, list[i].UID, list[i].State = copied.validity, copied.uid, copied.state
			}
		}
		if copied.state == mailStayed {
			list = slices.DeleteFunc(list, func(x movedMail) bool { return x.ID == moved.ID })
		}
		return list
	}, now)
	if moved.State = copied.state; err != nil && moved.State != mailStayed {
		return moved.ID, "", errors.Join(fmt.Errorf("%w; %s", err, moved.doubt()), problem)
	}
	if err != nil {
		return "", "", errors.Join(err, problem)
	}
	_, _ = conn.do("LOGOUT")
	return moved.ID, fmt.Sprintf("moved to the folder %q; put it back with: 1sec enforce undo %s", aside, moved.ID), problem
}

// doubt tells a person where to look when the move did not end well.
func (m movedMail) doubt() string {
	if m.State == mailCopied {
		return fmt.Sprintf("the mail is still in the mailbox, and a copy can be in %q", m.Folder)
	}
	return fmt.Sprintf("it is not known whether the mail moved. Look in the mailbox and in %q. If it moved, this puts it back: 1sec enforce undo %s", m.Folder, m.ID)
}

// ReturnMail puts a message back into the mailbox.
func (c *IMAPCollector) ReturnMail(ctx context.Context, id string) error {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	moved, found := c.moves.find(func(x movedMail) bool { return x.ID == id })
	switch {
	case !found:
		return core.ErrNoSuchMail
	case moved.Back:
		return errors.New("this mail was already put back")
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer conn.close()
	defer context.AfterFunc(ctx, conn.close)()
	back := func(list []movedMail) []movedMail {
		for i := range list {
			list[i].Back = list[i].Back || list[i].ID == id
		}
		return list
	}
	if moved.State != mailMoved { // otherwise a second copy could get into the mailbox
		switch here, err := conn.stillIn(c.mailbox, moved); {
		case err != nil:
			return err
		case here && moved.State == mailReturning:
			return c.moves.note(back, c.now()) // the last attempt did it
		case here:
			return fmt.Errorf("the mail is still in the mailbox, so nothing was put back; a copy can be in %q", moved.Folder)
		}
	}
	if moved.UID == 0 {
		if moved.Validity, moved.UID, err = conn.lookFor(moved.Folder, moved.Key); err != nil {
			return err
		}
	}
	returned, err := conn.transfer(moved.Folder, moved.Validity, moved.UID, moved.Key, c.mailbox)
	if err != nil && returned.state != mailStayed {
		problem := c.moves.note(func(list []movedMail) []movedMail {
			for i := range list {
				if list[i].ID == id {
					list[i].State = mailReturning
				}
			}
			return list
		}, c.now())
		return errors.Join(fmt.Errorf("%w; it is not known whether the mail is back. Look in the mailbox, or run the same command again", err), problem)
	}
	if err != nil {
		return err
	}
	_, _ = conn.do("LOGOUT")
	return c.moves.note(back, c.now())
}

// stillIn looks for a message in the mailbox that it may never have left. A half
// move can have marked it as deleted, so this mark goes.
func (c *imapConn) stillIn(folder string, m movedMail) (bool, error) {
	answer, err := c.do("EXAMINE " + imapQuoted(folder))
	if err != nil {
		return false, fmt.Errorf("opening %q: %w", folder, err)
	}
	uid := uint32(0)
	if imapNumber(answer, "[UIDVALIDITY ") == m.FromValidity {
		have, err := c.key(m.FromUID)
		if err != nil {
			return false, err
		}
		if have == m.Key {
			uid = m.FromUID
		}
	}
	if uid == 0 {
		if _, uid, err = c.lookFor(folder, m.Key); errors.Is(err, errMailGone) {
			return false, nil
		} else if err != nil {
			return false, err
		}
	}
	if _, err := c.do("SELECT " + imapQuoted(folder)); err != nil {
		return true, fmt.Errorf("opening %q: %w", folder, err)
	}
	_, err = c.do(fmt.Sprintf(`UID STORE %d -FLAGS.SILENT (\Deleted)`, uid))
	return true, err
}

// offers asks the server what it can do. It can say more after the sign-in.
func (c *imapConn) offers(what string) (bool, error) {
	can, err := c.do("CAPABILITY")
	return slices.ContainsFunc(can, func(l imapAnswer) bool {
		list, ok := imapCut(l.text, "* CAPABILITY")
		return ok && slices.Contains(strings.Fields(strings.ToUpper(list)), what)
	}), err
}

// aside finds or makes the folder for suspicious mail. Some servers keep all
// folders below INBOX.
func (c *imapConn) aside() (string, error) {
	names := []string{imapAside}
	answer, err := c.do(`LIST "" ""`)
	if err != nil {
		return "", fmt.Errorf("asking for folders: %w", err)
	}
	for _, l := range answer {
		// * LIST (\Noselect) "." ""
		if _, rest, ok := strings.Cut(l.text, `) "`); ok && len(rest) > 1 && rest[1] == '"' {
			names = append(names, "INBOX"+rest[:1]+imapAside)
		}
	}
	for _, name := range names {
		answer, err := c.do(`LIST "" ` + imapQuoted(name))
		if err != nil {
			return "", fmt.Errorf("asking for folders: %w", err)
		}
		if slices.ContainsFunc(answer, func(l imapAnswer) bool {
			_, ok := imapCut(l.text, "* LIST")
			upper := strings.ToUpper(l.text)
			return ok && !strings.Contains(upper, `\NOSELECT`) && !strings.Contains(upper, `\NONEXISTENT`)
		}) {
			return name, nil
		}
	}
	for _, name := range names {
		if _, err = c.do("CREATE " + imapQuoted(name)); err == nil {
			_, _ = c.do("SUBSCRIBE " + imapQuoted(name)) // so that mail programs show it
			return name, nil
		}
	}
	return "", fmt.Errorf("the folder %q cannot be made: %w", imapAside, err)
}

// key asks for the header lines of one message. It is empty when the message is gone.
func (c *imapConn) key(uid uint32) (string, error) {
	answer, err := c.do(fmt.Sprintf("UID FETCH %d (UID BODY.PEEK[HEADER])", uid))
	if err != nil {
		return "", err
	}
	for _, l := range answer {
		if strings.Contains(strings.ToUpper(l.text), "BODY[HEADER]") {
			if l.data == nil {
				return "", errors.New("the mail server sent the header in a form that 1-SEC does not read")
			}
			return mailKey(l.data), nil
		}
	}
	return "", nil
}

// size asks for the length of one message, 0 when it is gone.
func (c *imapConn) size(uid uint32) (uint64, error) {
	answer, err := c.do(fmt.Sprintf("UID FETCH %d (UID RFC822.SIZE)", uid))
	for _, l := range answer {
		fields := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(strings.ToUpper(l.text)))
		if i := slices.Index(fields, "RFC822.SIZE"); i >= 0 && i+1 < len(fields) {
			return strconv.ParseUint(fields[i+1], 10, 64)
		}
	}
	return 0, err
}

var errMailGone = errors.New("the mail is not there any more; somebody moved or deleted it")

// openFor opens a folder and checks that the number still means this message.
func (c *imapConn) openFor(command, folder string, validity, uid uint32, key string) error {
	answer, err := c.do(command + " " + imapQuoted(folder))
	if err != nil {
		return fmt.Errorf("opening %q: %w", folder, err)
	}
	if command == "SELECT" && strings.Contains(strings.ToUpper(c.done), "[READ-ONLY]") {
		return fmt.Errorf("the mail server allows only reading in %q", folder)
	}
	if imapNumber(answer, "[UIDVALIDITY ") != validity {
		return fmt.Errorf("the mail server numbered the messages in %q anew, so nothing was moved", folder)
	}
	switch have, err := c.key(uid); {
	case err != nil:
		return err
	case have == "":
		return errMailGone
	case have != key:
		return errors.New("the number now belongs to another mail, so nothing was moved")
	}
	return nil
}

type imapCopy struct {
	validity, uid uint32
	state         mailState
}

// afterFailure tells what a failed command did. Only a clear no of the server
// proves that nothing happened; the connection can also end after the work.
func afterFailure(err error, refused mailState) mailState {
	if no := (*imapRefusal)(nil); errors.As(err, &no) {
		return refused
	}
	return mailUnknown
}

// transfer moves one message. It changes nothing unless the server can do it
// without touching any other message. The state is right also with an error.
func (c *imapConn) transfer(from string, validity, uid uint32, key, to string) (place imapCopy, err error) {
	move, err := c.offers("MOVE")
	if err != nil {
		return place, err
	}
	single, err := c.offers("UIDPLUS")
	if err != nil {
		return place, err
	}
	if !move && !single {
		return place, errors.New("the mail server offers neither MOVE nor UIDPLUS, so 1-SEC cannot move a single mail safely")
	}
	if err := c.openFor("SELECT", from, validity, uid, key); err != nil {
		return place, err
	}
	if move {
		answer, err := c.do(fmt.Sprintf("UID MOVE %d %s", uid, imapQuoted(to)))
		if err != nil {
			place.state = afterFailure(err, mailStayed)
			return place, fmt.Errorf("moving: %w", err)
		}
		place = copyPlace(append(answer, imapAnswer{text: c.done}))
		place.state = mailUnknown
		switch have, err := c.key(uid); {
		case err != nil:
			return place, fmt.Errorf("the mail server said that it moved the mail, but this could not be checked: %w", err)
		case have != "":
			place.state = mailCopied
			return place, errors.New("the mail server said that it moved the mail, but it is still there")
		}
		place.state = mailMoved
		return place, nil
	}

	size, err := c.size(uid)
	if err != nil {
		return place, err
	}
	answer, err := c.do(fmt.Sprintf("UID COPY %d %s", uid, imapQuoted(to)))
	if err != nil {
		if afterFailure(err, mailStayed) != mailStayed {
			place.state = mailCopied // perhaps; the original was not touched
		}
		return place, fmt.Errorf("copying: %w", err)
	}
	place = copyPlace(append(answer, imapAnswer{text: c.done}))
	place.state = mailCopied
	if place.uid == 0 {
		return place, fmt.Errorf("the mail server did not say where the copy in %q is; the mail stayed where it was", to)
	}
	if err := c.openFor("EXAMINE", to, place.validity, place.uid, key); err != nil {
		return place, fmt.Errorf("the copy could not be checked; the mail stayed where it was: %w", err)
	}
	if copied, err := c.size(place.uid); err != nil || copied != size {
		return place, errors.Join(errors.New("the copy is not complete; the mail stayed where it was"), err)
	}
	if err := c.openFor("SELECT", from, validity, uid, key); err != nil {
		return place, err
	}
	if _, err := c.do(fmt.Sprintf(`UID STORE %d +FLAGS.SILENT (\Deleted)`, uid)); err != nil {
		return place, fmt.Errorf("there is a copy in %q, but the mail could not be taken out of %q: %w", to, from, err)
	}
	if _, err := c.do(fmt.Sprintf("UID EXPUNGE %d", uid)); err != nil {
		place.state = afterFailure(err, mailCopied)
		_, _ = c.do(fmt.Sprintf(`UID STORE %d -FLAGS.SILENT (\Deleted)`, uid))
		return place, fmt.Errorf("there is a copy in %q, but the mail could not be taken out of %q: %w", to, from, err)
	}
	place.state = mailMoved
	return place, nil
}

// copyPlace reads [COPYUID 1754900000 42 7]: the validity of the new folder, the
// old number and the new one.
func copyPlace(answer []imapAnswer) (place imapCopy) {
	for _, l := range answer {
		at := strings.Index(strings.ToUpper(l.text), "[COPYUID ")
		if at < 0 {
			continue
		}
		inside, _, _ := strings.Cut(l.text[at+len("[COPYUID "):], "]")
		part := strings.Fields(inside)
		if len(part) != 3 {
			continue
		}
		validity, err := strconv.ParseUint(part[0], 10, 32)
		uid, err2 := strconv.ParseUint(part[2], 10, 32)
		if err == nil && err2 == nil {
			place.validity, place.uid = uint32(validity), uint32(uid)
		}
	}
	return place
}

// lookFor finds a message among the newest of a folder by its header lines.
func (c *imapConn) lookFor(folder, key string) (validity, uid uint32, err error) {
	answer, err := c.do("EXAMINE " + imapQuoted(folder))
	if err != nil {
		return 0, 0, fmt.Errorf("opening %q: %w", folder, err)
	}
	validity = imapNumber(answer, "[UIDVALIDITY ")
	if answer, err = c.do("UID SEARCH ALL"); err != nil {
		return 0, 0, err
	}
	var all []uint32
	for _, l := range answer {
		if list, ok := imapCut(l.text, "* SEARCH"); ok {
			for number := range strings.FieldsSeq(list) {
				if n, err := strconv.ParseUint(number, 10, 32); err == nil {
					all = append(all, uint32(n))
				}
			}
		}
	}
	slices.Sort(all)
	for _, n := range slices.Backward(all[max(0, len(all)-imapLookAside):]) {
		if have, err := c.key(n); err != nil {
			return 0, 0, err
		} else if have == key {
			return validity, n, nil
		}
	}
	return 0, 0, errMailGone
}
