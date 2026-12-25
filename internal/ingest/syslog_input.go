package ingest

import (
	"bufio"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

const (
	maxSyslogRecord = 64 << 10
	maxQueuedBytes  = 16 << 20
)

type syslogPacket struct{ text, sender string }

// readUDP only receives. The system drops datagrams while nobody does, so
// parsing and storing happen in another goroutine. When the server stops, it
// still takes what the system had already received, for at most a second.
func (s *SyslogServer) readUDP() {
	defer close(s.queue)
	defer s.udpConn.Close()
	buf := make([]byte, 65536)
	var end time.Time
	for {
		wait := time.Second
		if s.ctx.Err() != nil {
			if end.IsZero() {
				end = time.Now().Add(time.Second)
			}
			if wait = 20 * time.Millisecond; time.Now().After(end) {
				return
			}
		}
		began := time.Now()
		_ = s.udpConn.SetReadDeadline(began.Add(wait))
		n, remote, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				// Stop also ends a read, before it looked at what is waiting.
				if !end.IsZero() && time.Since(began) >= wait {
					return // nothing is waiting any more
				}
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.notes.add(s.logger, "UDP read error", err.Error())
			time.Sleep(10 * time.Millisecond)
			continue
		}
		packet := syslogPacket{strings.TrimSpace(string(buf[:n])), remoteIP(remote)}
		if packet.text == "" {
			continue
		}
		waiting := s.queued.Add(int64(len(packet.text)))
		// The last quarter is kept for short records, so a stream of huge ones
		// cannot push out everybody else's.
		room := int64(maxQueuedBytes)
		if len(packet.text) > 4<<10 {
			room = room / 4 * 3
		}
		if waiting <= room {
			select {
			case s.queue <- packet:
				continue
			default:
			}
		}
		s.queued.Add(-int64(len(packet.text)))
		s.notes.add(s.logger, "syslog records dropped: they arrive faster than they can be stored", packet.sender)
	}
}

func remoteIP(addr net.Addr) string {
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a != nil {
			return a.IP.String()
		}
	case *net.TCPAddr:
		if a != nil {
			return a.IP.String()
		}
	}
	return ""
}

// readSyslogRecord returns the next record: a line, or a length and that many
// bytes ("57 <34>1 ...", RFC 6587). A longer one is cut and the rest skipped, so
// the records behind it still arrive.
func readSyslogRecord(r *bufio.Reader) (text string, cut bool, err error) {
	var first byte
	for { // empty lines are not records
		if first, err = r.ReadByte(); err != nil {
			return "", false, err
		}
		if first > ' ' {
			break
		}
	}
	line := []byte{first}
	if first >= '1' && first <= '9' {
		for len(line) < 8 {
			b, err := r.ReadByte()
			if err != nil {
				return string(line), false, err
			}
			if b == '\n' {
				return string(line), false, nil
			}
			if line = append(line, b); b < '0' || b > '9' {
				break
			}
		}
		if size, err := strconv.Atoi(string(line[:len(line)-1])); err == nil && line[len(line)-1] == ' ' {
			if next, err := r.Peek(1); err == nil && next[0] == '<' {
				return readCounted(r, size)
			}
		}
	}
	for {
		part, err := r.ReadSlice('\n')
		room := maxSyslogRecord - len(line)
		cut = cut || len(part) > room
		line = append(line, part[:min(len(part), room)]...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return strings.TrimSpace(string(line)), cut, err
	}
}

func readCounted(r *bufio.Reader, size int) (string, bool, error) {
	kept := make([]byte, 0, min(size, 4<<10))
	for left := size; left > 0; {
		part, err := r.Peek(min(left, r.Size()))
		if len(part) == 0 {
			return string(kept), true, err
		}
		kept = append(kept, part[:min(len(part), maxSyslogRecord-len(kept))]...)
		left -= len(part)
		_, _ = r.Discard(len(part))
	}
	return strings.TrimSpace(string(kept)), size > maxSyslogRecord, nil
}

// rateNotes logs a repeated problem at once and then at most twice a minute,
// with how often it happened.
type rateNotes struct {
	mu    sync.Mutex
	last  map[string]time.Time
	count map[string]int
	total map[string]int
}

func (n *rateNotes) add(logger zerolog.Logger, what, example string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.last == nil {
		n.last, n.count, n.total = map[string]time.Time{}, map[string]int{}, map[string]int{}
	}
	n.count[what]++
	n.total[what]++
	if time.Since(n.last[what]) < 30*time.Second {
		return
	}
	logger.Warn().Int("times", n.count[what]).Int("times_since_start", n.total[what]).Str("last", example).Msg(what)
	n.last[what], n.count[what] = time.Now(), 0
}
