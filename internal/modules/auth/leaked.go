package auth

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// LeakedPasswords tells whether a password is in a public leak. It takes only
// the SHA-1 or NTLM hash of a password, and never logs or keeps it.
//
// The list is a local file in the form of Pwned Passwords: one "HASH:count" in
// each line, sorted. The online check is off by default. It sends the first 5 of
// the 40 or 32 characters, which fit about a thousand other passwords too.
type LeakedPasswords struct {
	file   string
	kind   int // length of the hashes in the file
	online bool
	ranges string // address of the online list
	client *http.Client
	slots  chan struct{}

	found, notFound, unknown atomic.Int64
}

// LeakAnswer is found, not_found or unknown.
type LeakAnswer struct {
	Answer string `json:"answer"`
	Seen   int    `json:"seen,omitempty"` // how often it is in the leaks
	Source string `json:"source,omitempty"`
	Reason string `json:"reason,omitempty"` // for unknown
}

// LeakedPasswordsStatus counts the answers.
type LeakedPasswordsStatus struct {
	Enabled, Online          bool
	Found, NotFound, Unknown int64
}

const (
	leakLine    = 128 // no line of the file is longer
	leakTimeout = 5 * time.Second
	sha1Length  = 40
	ntlmLength  = 32
)

var (
	passwordHash = regexp.MustCompile(`^(?:[0-9A-F]{40}|[0-9A-F]{32})$`)

	// ErrNotAHash is for text that is no SHA-1 or NTLM hash. It does not repeat
	// the text, which could be a password.
	ErrNotAHash = errors.New("send the SHA-1 or NTLM hash of the password as 40 or 32 hexadecimal characters, never the password")
)

// NewLeakedPasswords reads leaked_passwords from the settings of the module.
// It returns nil when neither a file nor the online check is set.
func NewLeakedPasswords(settings map[string]any) (*LeakedPasswords, error) {
	raw, set := settings["leaked_passwords"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("leaked_passwords must be a settings block")
	}
	l := &LeakedPasswords{ranges: "https://api.pwnedpasswords.com/range/", client: core.NewAuthenticatedHTTPClient(leakTimeout), slots: make(chan struct{}, 4)}
	for key, value := range block {
		switch key {
		case "hash_file":
			if l.file, ok = value.(string); !ok || strings.TrimSpace(l.file) == "" {
				return nil, errors.New("leaked_passwords.hash_file must be a file path")
			}
		case "online":
			if l.online, ok = value.(bool); !ok {
				return nil, errors.New("leaked_passwords.online must be true or false")
			}
		default:
			return nil, fmt.Errorf("leaked_passwords has no setting %q", key)
		}
	}
	if l.file != "" {
		if err := l.inspect(); err != nil {
			return nil, fmt.Errorf("leaked_passwords.hash_file: %w", err)
		}
	}
	if l.file == "" && !l.online {
		return nil, nil
	}
	return l, nil
}

// inspect looks at some lines over the whole file. An unsorted file would
// answer "not found" for passwords that it holds.
func (l *LeakedPasswords) inspect() error {
	f, err := os.Open(l.file)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	const samples = 200
	last := ""
	for i := range int64(samples) {
		hash, _, start, _, err := leakLineAt(f, (info.Size()-1)*i/(samples-1), info.Size())
		if err != nil {
			return err
		}
		if start == 0 {
			l.kind = len(hash)
		}
		if len(hash) != l.kind {
			return errors.New("it mixes hashes of two kinds")
		}
		if hash < last {
			return errors.New("it is not sorted by hash; use the list ordered by hash")
		}
		last = hash
	}
	return nil
}

// leakLineAt returns the line around a position.
func leakLineAt(f io.ReaderAt, at, size int64) (hash string, count int, start, end int64, err error) {
	from := max(0, at-leakLine)
	window := make([]byte, 2*leakLine)
	n, err := f.ReadAt(window, from)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, 0, 0, err
	}
	window = window[:n]
	here := int(at - from)
	bad := errors.New("it is not a list of HASH:count lines")
	if here >= n {
		return "", 0, 0, 0, bad
	}
	begin := bytes.LastIndexByte(window[:here], '\n') + 1
	if begin == 0 && from > 0 {
		return "", 0, 0, 0, bad
	}
	stop := n
	if i := bytes.IndexByte(window[here:], '\n'); i >= 0 {
		stop = here + i
	} else if from+int64(n) < size {
		return "", 0, 0, 0, bad
	}
	text, number, _ := strings.Cut(strings.TrimSpace(string(window[begin:stop])), ":")
	hash = strings.ToUpper(text)
	count, err = strconv.Atoi(cmp.Or(number, "1"))
	if err != nil || !passwordHash.MatchString(hash) {
		return "", 0, 0, 0, bad
	}
	return hash, count, from + int64(begin), from + int64(stop) + 1, nil
}

// Check answers for one hash. The only error is ErrNotAHash.
func (l *LeakedPasswords) Check(ctx context.Context, hash string) (answer LeakAnswer, err error) {
	hash = strings.ToUpper(strings.TrimSpace(hash))
	if !passwordHash.MatchString(hash) {
		return answer, ErrNotAHash
	}
	defer func() {
		switch answer.Answer {
		case "found":
			l.found.Add(1)
		case "not_found":
			l.notFound.Add(1)
		default:
			l.unknown.Add(1)
		}
	}()
	answer = LeakAnswer{Answer: "unknown", Reason: "the local file holds hashes of another kind"}
	if l.file == "" || len(hash) != l.kind {
		if l.file == "" {
			answer.Reason = ""
		}
	} else if seen, err := l.inFile(hash); err != nil {
		answer.Reason = "the local file cannot be read"
	} else {
		return leakAnswer(seen, "file"), nil
	}
	if !l.online {
		return answer, nil
	}
	seen, err := l.inRange(ctx, hash)
	if err != nil {
		return LeakAnswer{Answer: "unknown", Reason: "the online list did not answer"}, nil
	}
	return leakAnswer(seen, "online"), nil
}

func leakAnswer(seen int, source string) LeakAnswer {
	if seen > 0 {
		return LeakAnswer{Answer: "found", Seen: seen, Source: source}
	}
	return LeakAnswer{Answer: "not_found", Source: source}
}

func (l *LeakedPasswords) inFile(hash string) (seen int, err error) {
	f, err := os.Open(l.file) // opened each time, so that the file can be replaced
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	low, high := int64(0), info.Size()
	for low < high {
		here, count, start, end, err := leakLineAt(f, low+(high-low)/2, info.Size())
		switch {
		case err != nil:
			return 0, err
		case here == hash:
			return max(count, 1), nil
		case here < hash:
			low = end
		default:
			high = start
		}
	}
	return 0, nil
}

func (l *LeakedPasswords) inRange(ctx context.Context, hash string) (seen int, err error) {
	ctx, cancel := context.WithTimeout(ctx, leakTimeout)
	defer cancel()
	select {
	case l.slots <- struct{}{}:
		defer func() { <-l.slots }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	address := l.ranges + hash[:5]
	if len(hash) == ntlmLength {
		address += "?mode=ntlm"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Add-Padding", "true") // the size of the answer then tells nothing
	req.Header.Set("User-Agent", "1-SEC")
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the online list answered %d", resp.StatusCode)
	}
	body, err := core.ReadBoundedResponse(resp.Body, 1<<20)
	if err != nil {
		return 0, err
	}
	lines := 0
	for line := range strings.Lines(string(body)) {
		rest, number, ok := strings.Cut(strings.TrimSpace(line), ":")
		count, err := strconv.Atoi(number)
		if !ok || err != nil || len(rest) != len(hash)-5 {
			return 0, errors.New("the online list gave another kind of answer")
		}
		lines++
		if strings.EqualFold(rest, hash[5:]) {
			return count, nil // 0 is padding
		}
	}
	if lines == 0 {
		return 0, errors.New("the online list gave an empty answer")
	}
	return 0, nil
}

func (l *LeakedPasswords) status() LeakedPasswordsStatus {
	if l == nil {
		return LeakedPasswordsStatus{}
	}
	return LeakedPasswordsStatus{true, l.online, l.found.Load(), l.notFound.Load(), l.unknown.Load()}
}

// LeakedPassword answers for one hash. ok is false when the check is off.
func (f *Fortress) LeakedPassword(ctx context.Context, hash string) (answer LeakAnswer, ok bool, err error) {
	if f.leaked == nil {
		return LeakAnswer{}, false, nil
	}
	answer, err = f.leaked.Check(ctx, hash)
	return answer, true, err
}
