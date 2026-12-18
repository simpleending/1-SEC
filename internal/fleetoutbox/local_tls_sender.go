package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	localFleetAddress      = "127.0.0.1:4226"
	localFleetOrigin       = "https://" + localFleetAddress
	localFleetBatchPath    = "/local/v1/fleet/batches"
	localFleetReceiptPath  = "/local/v1/fleet/receipt"
	localFleetReceiptLimit = 2048
	localFleetTimeout      = 2 * time.Second
	localFleetCertLifetime = 24 * time.Hour
)

var errLocalFleetTrust = errors.New("local Fleet receiver trust not established")

type localFleetDisposition string

const (
	localFleetIdle        localFleetDisposition = "no_pending_frame"
	localFleetUnavailable localFleetDisposition = "unavailable"
	localFleetWriterLost  localFleetDisposition = "writer_not_current"
	localFleetRefused     localFleetDisposition = "request_unauthenticated"
	localFleetScopeLost   localFleetDisposition = "scope_denied"
	localFleetUnknown     localFleetDisposition = "receipt_unknown"
	localFleetConflict    localFleetDisposition = "binding_conflict"
	localFleetInvalid     localFleetDisposition = "invalid_reply_or_frame"
	localFleetUnconfirmed localFleetDisposition = "checkpoint_unconfirmed"
	localFleetReceiptOK   localFleetDisposition = "signed_checkpoint"
)

// Public verifier material is delivered through protected enrollment, never
// discovered at the loopback port. sign must ask only the enrolled native
// writer; it must honor the context and never log or export key material.
type localFleetWriter struct {
	public ed25519.PublicKey
	sign   func(context.Context, []byte) ([]byte, bool)
}

type localFleetRequest struct {
	first, last uint64
	digest      string
}

func (b localFleetRequest) valid() bool {
	return b.first > 0 && b.last >= b.first && b.last <= maxSequence && validLocalFleetDigest(b.digest)
}

func validLocalFleetDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// The receipt signing key is independent from this TLS leaf and its root.
// Standard chain/hostname verification runs before our additional pin check.
func localFleetTLS(rootDER []byte, leafPin [sha256.Size]byte, now func() time.Time, otherKeys ...string) (*tls.Config, error) {
	if now == nil || len(rootDER) == 0 || len(rootDER) > 8192 || leafPin == ([sha256.Size]byte{}) {
		return nil, errLocalFleetTrust
	}
	root, err := x509.ParseCertificate(append([]byte(nil), rootDER...))
	if err != nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		root.CheckSignatureFrom(root) != nil || sha256.Sum256(root.RawSubjectPublicKeyInfo) == leafPin {
		return nil, errLocalFleetTrust
	}
	rootID := digestHex(root.RawSubjectPublicKeyInfo)
	for _, id := range otherKeys {
		if rootID == id {
			return nil, errLocalFleetTrust
		}
	}
	at := now()
	if at.Before(root.NotBefore) || !at.Before(root.NotAfter) {
		return nil, errLocalFleetTrust
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &tls.Config{
		ServerName: "127.0.0.1", RootCAs: roots, Time: now, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || state.DidResume {
				return errLocalFleetTrust
			}
			leaf := state.PeerCertificates[0]
			at := now()
			if leaf.IsCA || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != leafPin ||
				at.Before(leaf.NotBefore) || !at.Before(leaf.NotAfter) ||
				leaf.NotAfter.Sub(leaf.NotBefore) > localFleetCertLifetime ||
				len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) ||
				len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 ||
				len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				return errLocalFleetTrust
			}
			return nil
		},
	}, nil
}

type localFleetClient struct {
	link     *engineFleetLink
	writer   localFleetWriter
	writerID string
	http     *http.Client
}

// No installed caller, endpoint option, default trust pool, key lookup, or
// live startup work. Construction never opens a socket. A private owner
// must separately exercise a send/recovery under current writer authority.
func newLocalFleetClient(link *engineFleetLink, writer localFleetWriter, tlsRootDER []byte, tlsLeafPin [sha256.Size]byte) *localFleetClient {
	if link == nil || !link.currentWriter() || writer.sign == nil ||
		len(writer.public) != ed25519.PublicKeySize || hex.EncodeToString(tlsLeafPin[:]) == link.spool.keyID {
		return nil
	}
	writer.public = append(ed25519.PublicKey(nil), writer.public...)
	key, err := x509.MarshalPKIXPublicKey(writer.public)
	if err != nil {
		return nil
	}
	id := digestHex(key)
	if id == link.spool.keyID || id == hex.EncodeToString(tlsLeafPin[:]) {
		return nil
	}
	cfg, err := localFleetTLS(tlsRootDER, tlsLeafPin, link.spool.now, id, link.spool.keyID)
	if err != nil {
		return nil
	}
	dialer := net.Dialer{Timeout: time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != localFleetAddress {
				return nil, errLocalFleetTrust
			}
			return dialer.DialContext(ctx, "tcp4", localFleetAddress)
		},
		TLSClientConfig: cfg, TLSHandshakeTimeout: time.Second, ResponseHeaderTimeout: time.Second,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: 4096,
	}
	return &localFleetClient{link: link, writer: writer, writerID: id, http: &http.Client{
		Transport: transport, Timeout: localFleetTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func localFleetPreimage(path, writer, binding string, epoch uint64, second int64, bodySHA string) []byte {
	raw, _ := json.Marshal([]any{"1sec-local-fleet-request-v1", "POST", path, writer, binding, epoch, second, bodySHA})
	return raw
}

func localFleetResponseType(contentType string) bool {
	media, params, err := mime.ParseMediaType(contentType)
	return err == nil && media == "application/json" &&
		(len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))
}

// Parse the exact case-sensitive receipt keys without accepting duplicates or
// a trailing object. The existing Ed25519 verifier still has final authority.
func localFleetDecodeReceipt(raw []byte) (receipt, bool) {
	var r receipt
	d := json.NewDecoder(strings.NewReader(string(raw)))
	begin, err := d.Token()
	if err != nil || begin != json.Delim('{') {
		return r, false
	}
	fields := map[string]any{
		"keyId": &r.KeyID, "binding": &r.Binding, "epoch": &r.Epoch, "first": &r.First,
		"last": &r.Last, "digest": &r.Digest, "watermark": &r.Watermark, "signature": &r.Signature,
	}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		ptr := fields[name]
		var field json.RawMessage
		if err != nil || !ok || ptr == nil || d.Decode(&field) != nil ||
			string(field) == "null" || json.Unmarshal(field, ptr) != nil {
			return receipt{}, false
		}
		delete(fields, name)
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(fields) != 0 || d.Decode(new(any)) != io.EOF {
		return receipt{}, false
	}
	return r, true
}

func localFleetRecoveryBody(b localFleetRequest) string {
	raw, _ := json.Marshal([]any{b.first, b.last, b.digest})
	return string(raw)
}

func (c *localFleetClient) exchange(ctx context.Context, path, body string, bind localFleetRequest, begin func(context.Context) bool) (receipt, localFleetDisposition) {
	if ctx == nil || ctx.Err() != nil || !c.link.currentWriter() {
		return receipt{}, localFleetWriterLost
	}
	if (path != localFleetBatchPath && path != localFleetReceiptPath) || !bind.valid() ||
		(path == localFleetBatchPath) != (begin != nil) || len(body) == 0 || len(body) > batchBytes ||
		(path == localFleetBatchPath && digestHex([]byte(body)) != bind.digest) ||
		(path == localFleetReceiptPath && body != localFleetRecoveryBody(bind)) {
		return receipt{}, localFleetInvalid
	}
	ctx, stop := context.WithTimeout(ctx, localFleetTimeout)
	defer stop()
	s := c.link.spool
	second := s.now().UTC().Unix()
	payload := localFleetPreimage(path, c.writerID, s.binding, s.grant.scope.epoch, second, digestHex([]byte(body)))
	signature, ok := c.writer.sign(ctx, payload)
	if !ok || !ed25519.Verify(c.writer.public, payload, signature) || ctx.Err() != nil || !c.link.currentWriter() {
		return receipt{}, localFleetWriterLost
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, localFleetOrigin+path, strings.NewReader(body))
	if err != nil {
		return receipt{}, localFleetInvalid
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-1SEC-Writer", c.writerID)
	req.Header.Set("X-1SEC-Time", strconv.FormatInt(second, 10))
	req.Header.Set("X-1SEC-Signature", base64.RawURLEncoding.EncodeToString(signature))
	if begin != nil && !begin(ctx) {
		if ctx.Err() != nil || !c.link.currentWriter() {
			return receipt{}, localFleetWriterLost
		}
		return receipt{}, localFleetUnavailable
	}
	resp, err := c.http.Do(req)
	if err != nil || resp == nil || resp.Body == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return receipt{}, localFleetUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return receipt{}, localFleetRefused
	case http.StatusForbidden:
		return receipt{}, localFleetScopeLost
	case http.StatusNotFound:
		if path == localFleetReceiptPath {
			return receipt{}, localFleetUnknown
		}
		return receipt{}, localFleetInvalid
	case http.StatusConflict:
		return receipt{}, localFleetConflict
	case http.StatusServiceUnavailable:
		return receipt{}, localFleetUnavailable
	default:
		return receipt{}, localFleetInvalid
	}
	if !localFleetResponseType(resp.Header.Get("Content-Type")) || resp.ContentLength > localFleetReceiptLimit {
		return receipt{}, localFleetInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, localFleetReceiptLimit+1))
	if err != nil || len(raw) > localFleetReceiptLimit {
		return receipt{}, localFleetInvalid
	}
	r, ok := localFleetDecodeReceipt(raw)
	if !ok || r.KeyID != s.keyID || r.Binding != s.binding || r.Epoch != s.grant.scope.epoch ||
		r.First != bind.first || r.Last != bind.last || r.Digest != bind.digest || !validSignature(s.key, r) {
		return receipt{}, localFleetInvalid
	}
	return r, localFleetReceiptOK
}

func (c *localFleetClient) sendOne(ctx context.Context) localFleetDisposition {
	if c == nil || ctx == nil || ctx.Err() != nil || !c.link.currentWriter() {
		return localFleetWriterLost
	}
	if c.link.checkpoint != nil && c.link.checkpoint.recoveryOnly {
		return localFleetUnavailable
	}
	// Busy, absent and unreconciled state are not a confirmed empty feed.
	disposition := localFleetUnavailable
	if c.link.drainAdmitted(ctx, func(b batch, begin func(context.Context) bool) (receipt, bool) {
		r, result := c.exchange(ctx, localFleetBatchPath, b.body, localFleetRequest{b.first, b.last, b.digest}, begin)
		disposition = result
		return r, result == localFleetReceiptOK
	}) {
		return localFleetReceiptOK
	}
	if !c.link.currentWriter() || ctx.Err() != nil || disposition == localFleetReceiptOK {
		return localFleetUnconfirmed
	}
	return disposition
}

// Recovery is a distinct explicit call after local submission admission. It
// can settle a lost reply during the original short consent window, even if
// the body has not expired. Only the exact parked range and digest leave here.
func (c *localFleetClient) recoverOne(ctx context.Context) localFleetDisposition {
	if c == nil || ctx == nil || ctx.Err() != nil || !c.link.currentWriter() {
		return localFleetWriterLost
	}
	if !c.link.drainMu.TryLock() {
		return localFleetUnavailable
	}
	defer c.link.drainMu.Unlock()
	s := c.link.spool
	now := s.now().UTC()
	var bind localFleetRequest
	var ticket senderCheckpoint
	if c.link.checkpoint != nil {
		var exists, ok bool
		ticket, exists, ok = c.link.durableLookup(ctx)
		if !ok {
			return localFleetUnavailable
		}
		if !exists {
			return localFleetIdle
		}
		bind = ticket.request()
	} else if !s.transact(now, func(j *journal) bool {
		if _, ok := j.pendingFrame(now); !ok {
			return false
		}
		p := j.pending
		if p.submissionAdmitted && ((!p.expired && p.count > 0) || (p.expired && p.count == 0)) {
			bind = localFleetRequest{p.first, p.last, p.digest}
		}
		return true
	}) {
		return localFleetUnavailable
	}
	if !bind.valid() {
		return localFleetIdle
	}
	r, result := c.exchange(ctx, localFleetReceiptPath, localFleetRecoveryBody(bind), bind, nil)
	if result == localFleetReceiptOK {
		if c.link.checkpoint != nil {
			if !c.link.settleSenderReceipt(ctx, ticket, r) {
				return localFleetUnconfirmed
			}
		} else if !c.link.ackReceipt(ctx, r) {
			return localFleetUnconfirmed
		}
	}
	return result
}
