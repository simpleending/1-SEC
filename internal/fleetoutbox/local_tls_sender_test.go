package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func fleetTLSFixture(t *testing.T, now time.Time, ip net.IP, rootSeed byte, before, after time.Time) ([]byte, tls.Certificate, [sha256.Size]byte) {
	t.Helper()
	rseed, lseed := [32]byte{rootSeed}, [32]byte{11}
	root := ed25519.NewKeyFromSeed(rseed[:])
	leaf := ed25519.NewKeyFromSeed(lseed[:])
	ca := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fictional isolated local CA"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, &ca, &ca, root.Public(), root)
	if err != nil {
		t.Fatal(err)
	}
	l := x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: before, NotAfter: after,
		BasicConstraintsValid: true, IPAddresses: []net.IP{ip}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, &l, &ca, leaf.Public(), root)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return rootDER, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leaf},
		sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

func tlsFleetApplicationBytes(t *testing.T, cfg *tls.Config, cert tls.Certificate) (int, bool) {
	t.Helper()
	a, b := net.Pipe() // actual TLS; no OS socket or listener
	deadline := time.Now().Add(2 * time.Second)
	_ = a.SetDeadline(deadline)
	_ = b.SetDeadline(deadline)
	defer a.Close()
	defer b.Close()
	received := make(chan int, 1)
	go func() {
		peer := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert},
			MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}})
		if peer.Handshake() != nil {
			received <- 0
			return
		}
		var one [1]byte
		n, _ := peer.Read(one[:])
		received <- n
	}()
	cl := tls.Client(a, cfg)
	ok := cl.Handshake() == nil
	if ok {
		if n, err := cl.Write([]byte{'x'}); err != nil || n != 1 {
			t.Fatal("test TLS app byte did not reach the validated peer")
		}
	}
	_ = a.Close()
	return <-received, ok
}

func TestFleetLocalTLSReceiverIdentityBeforeApplicationBytes(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 30, 0, 0, time.UTC)
	ip := net.IPv4(127, 0, 0, 1)
	root, good, pin := fleetTLSFixture(t, now, ip, 6, now.Add(-time.Hour), now.Add(time.Hour))
	_, wrongSAN, _ := fleetTLSFixture(t, now, net.IPv4(127, 0, 0, 2), 6, now.Add(-time.Hour), now.Add(time.Hour))
	_, expired, _ := fleetTLSFixture(t, now, ip, 6, now.Add(-time.Hour), now.Add(-time.Second))
	_, long, _ := fleetTLSFixture(t, now, ip, 6, now.Add(-time.Hour), now.Add(25*time.Hour))
	otherRoot, _, _ := fleetTLSFixture(t, now, ip, 7, now.Add(-time.Hour), now.Add(time.Hour))
	wrongPin := pin
	wrongPin[0] ^= 1
	for _, tc := range []struct {
		name string
		root []byte
		pin  [sha256.Size]byte
		cert tls.Certificate
		n    int
	}{
		{"expected", root, pin, good, 1},
		{"wrong_pin", root, wrongPin, good, 0},
		{"wrong_san", root, pin, wrongSAN, 0},
		{"expired", root, pin, expired, 0},
		{"not_short_lived", root, pin, long, 0},
		{"foreign_root", otherRoot, pin, good, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := localFleetTLS(tc.root, tc.pin, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			if n, ok := tlsFleetApplicationBytes(t, c, tc.cert); n != tc.n || ok != (tc.n == 1) {
				t.Fatalf("receiver at TLS admission got %d app bytes with handshake=%t, expected %d", n, ok, tc.n)
			}
		})
	}
	if c, err := localFleetTLS(root, [sha256.Size]byte{}, func() time.Time { return now }); c != nil || err == nil {
		t.Fatal("missing pin established transport trust")
	}
	ca, err := x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := localFleetTLS(root, pin, func() time.Time { return now }, digestHex(ca.RawSubjectPublicKeyInfo)); c != nil || err == nil {
		t.Fatal("TLS root was reused as a writer or receipt signing key")
	}
}

type localFleetFakeHTTP func(*http.Request) (*http.Response, error)

func (f localFleetFakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func localFleetReply(r receipt) *http.Response {
	body, _ := json.Marshal(map[string]any{"keyId": r.KeyID, "binding": r.Binding, "epoch": r.Epoch,
		"first": r.First, "last": r.Last, "digest": r.Digest, "watermark": r.Watermark, "signature": r.Signature})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(string(body)))}
}

func TestFleetLocalTLSRequestAndExplicitReceiptOnlyRecovery(t *testing.T) {
	engine, actor := fleetIsolatedEngine(t)
	f := fixture(t)
	producer, account := make(chan struct{}), make(chan struct{})
	link := attachEngineFleet(engine, actor, f.grant, producer, account, [32]byte{51},
		f.signer.Public().(ed25519.PublicKey), func() time.Time { return f.now })
	if link == nil {
		t.Fatal("could not install isolated Fleet writer")
	}
	root, _, pin := fleetTLSFixture(t, f.now, net.IPv4(127, 0, 0, 1), 9, f.now.Add(-time.Hour), f.now.Add(time.Hour))
	seed := [32]byte{13}
	key := ed25519.NewKeyFromSeed(seed[:])
	writer := localFleetWriter{key.Public().(ed25519.PublicKey), func(_ context.Context, p []byte) ([]byte, bool) {
		return ed25519.Sign(key, p), true
	}}
	sender := newLocalFleetClient(link, writer, root, pin)
	if sender == nil {
		t.Fatal("independently pinned primitives did not compose")
	}
	engine.Pipeline.Process(benignPipelineAlert(f.now))
	calls := 0
	var processed receipt
	sender.http.Transport = localFleetFakeHTTP(func(req *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil || req.Method != http.MethodPost || req.URL.Scheme != "https" ||
			req.URL.Host != "127.0.0.1:4226" || req.URL.RawQuery != "" || req.GetBody != nil ||
			req.Header.Get("Cookie") != "" || req.Header.Get("Origin") != "" ||
			req.Header.Get("X-1SEC-Writer") != sender.writerID || req.Header.Get("Content-Type") != "application/json" ||
			req.Header.Get("X-1SEC-Time") != strconv.FormatInt(f.now.Unix(), 10) {
			t.Fatal("unexpected source-bound transport request")
		}
		sig, err := base64.RawURLEncoding.DecodeString(req.Header.Get("X-1SEC-Signature"))
		if err != nil || !ed25519.Verify(writer.public, localFleetPreimage(req.URL.Path, sender.writerID, link.spool.binding,
			f.grant.scope.epoch, f.now.Unix(), digestHex(body)), sig) {
			t.Fatal("request did not sign exact path, epoch, time and bytes")
		}
		switch calls {
		case 1:
			if req.URL.Path != localFleetBatchPath || !strings.Contains(string(body), "\"kind\":\"alert\"") {
				t.Fatal("initial batch did not carry the sanitized engine record")
			}
			processed = f.sign(batch{first: 1, last: 1, digest: digestHex(body)})
			return nil, errors.New("fixture receipt lost")
		case 2:
			query, _ := json.Marshal([]any{uint64(1), uint64(1), processed.Digest})
			if req.URL.Path != localFleetReceiptPath || string(body) != string(query) || strings.Contains(string(body), "alert") {
				t.Fatal("expired recovery disclosed old bytes or allowed a different cursor")
			}
			return localFleetReply(processed), nil
		default:
			t.Fatal("unexpected retry or fallback")
			return nil, errors.New("unexpected fixture request")
		}
	})
	if v := sender.sendOne(context.Background()); v != localFleetUnavailable || calls != 1 {
		t.Fatal("lost receipt changed outcome or retried")
	}
	f.now = f.now.Add(retention)
	if v := sender.recoverOne(context.Background()); v != localFleetReceiptOK || calls != 2 {
		t.Fatal("exact parked checkpoint recovery did not settle at eligibility boundary")
	}
	if j := link.spool.store.(*engineFleetJournal).state; j.acked != 1 || j.pending != (pendingBatch{}) {
		t.Fatal("recovery did not advance only the authorized exact digest")
	}
	close(account)
	if v := sender.sendOne(context.Background()); v != localFleetWriterLost || calls != 2 {
		t.Fatal("retired account authority sent another request")
	}
}

func TestFleetLocalTLSReceiptCaseAndFraming(t *testing.T) {
	base := `{"keyId":"k","binding":"b","epoch":1,"first":1,"last":1,"digest":"d","watermark":1,"signature":"s"}`
	if _, ok := localFleetDecodeReceipt([]byte(base)); !ok {
		t.Fatal("exact bounded receipt fields failed to decode")
	}
	for _, bad := range []string{
		strings.Replace(base, "\"keyId\"", "\"KeyId\"", 1),
		strings.Replace(base, "\"epoch\":1", "\"epoch\":1,\"epoch\":1", 1),
		strings.Replace(base, "\"last\":1", "\"last\":1.0", 1),
		strings.Replace(base, "\"last\":1", "\"last\":null", 1),
		strings.Replace(base, "\"epoch\":1", "\"epoch\":1,\"experimental\":0", 1),
		base + " {}",
	} {
		if _, ok := localFleetDecodeReceipt([]byte(bad)); ok {
			t.Fatal("ambiguous or unrecognized receipt framing accepted")
		}
	}
}

func TestFleetLocalTLSAckRejectsActualLocalRotationBeforeCommit(t *testing.T) {
	engine, actor := fleetIsolatedEngine(t)
	f := fixture(t)
	producer, account := make(chan struct{}), make(chan struct{})
	ctx := context.Background()
	link := attachEngineFleet(engine, actor, f.grant, producer, account, [32]byte{77},
		f.signer.Public().(ed25519.PublicKey), func() time.Time { return f.now })
	if link == nil {
		t.Fatal("could not install current native test writer")
	}
	engine.Pipeline.Process(benignPipelineAlert(f.now))
	var pending batch
	link.drain(ctx, func(b batch) (receipt, bool) {
		pending = b
		return receipt{}, false
	})
	r := f.sign(pending)
	if pending.first != 1 || !validSignature(link.spool.key, r) {
		t.Fatal("fixture did not bind a legitimate historical acknowledgement")
	}
	if _, _, err := engine.Operators.Rotate(actor.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if link.ackReceipt(ctx, r) {
		t.Fatal("retired registry credential committed a valid prior receipt")
	}
	if j := link.spool.store.(*engineFleetJournal).state; j.acked != 0 || j.pending.digest != pending.digest {
		t.Fatal("retired local actor lost or overwrote the pending binding")
	}
}

func TestFleetLocalTLSShortLeaseDigestOnlyRecovery(t *testing.T) {
	for _, mode := range []string{"same-lease", "expired-lease"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			engine, actor := fleetIsolatedEngine(t)
			f := fixture(t)
			f.grant.expiresAt = f.now.Add(45 * time.Second)
			link := attachEngineFleet(engine, actor, f.grant, make(chan struct{}), make(chan struct{}), [32]byte{62},
				f.signer.Public().(ed25519.PublicKey), func() time.Time { return f.now })
			if link == nil {
				t.Fatal("short private writer did not attach")
			}
			root, _, tlsPin := fleetTLSFixture(t, f.now, net.IPv4(127, 0, 0, 1), 10, f.now.Add(-time.Minute), f.now.Add(time.Minute))
			seed := [32]byte{31}
			key := ed25519.NewKeyFromSeed(seed[:])
			sender := newLocalFleetClient(link, localFleetWriter{key.Public().(ed25519.PublicKey),
				func(_ context.Context, preimage []byte) ([]byte, bool) {
					return ed25519.Sign(key, preimage), true
				}}, root, tlsPin)
			if sender == nil {
				t.Fatal("short private sender was not constructed")
			}
			a := benignPipelineAlert(f.now)
			row, projected := link.spool.projectAlert(a)
			if !projected || link.spool.append(a.Timestamp, row) != offerQueued {
				t.Fatal("fictional alert was not queued")
			}
			pending, ok := link.spool.prepare()
			if !ok || pending.first != 1 || pending.last != 1 {
				t.Fatal("exact pending range missing")
			}
			journal := link.spool.store.(*engineFleetJournal)
			batchCalls, lookups := 0, 0
			var stored receipt
			query := localFleetRecoveryBody(localFleetRequest{pending.first, pending.last, pending.digest})
			sender.http.Transport = localFleetFakeHTTP(func(req *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(io.LimitReader(req.Body, batchBytes+1))
				_ = req.Body.Close()
				sig, sigErr := base64.RawURLEncoding.DecodeString(req.Header.Get("X-1SEC-Signature"))
				if err != nil || sigErr != nil || req.Method != http.MethodPost ||
					req.Header.Get("X-1SEC-Writer") != sender.writerID ||
					req.Header.Get("X-1SEC-Time") != strconv.FormatInt(f.now.Unix(), 10) ||
					!ed25519.Verify(sender.writer.public, localFleetPreimage(req.URL.Path, sender.writerID,
						link.spool.binding, f.grant.scope.epoch, f.now.Unix(), digestHex(body)), sig) {
					t.Fatal("recovery harness got an unbound request")
				}
				switch req.URL.Path {
				case localFleetBatchPath:
					batchCalls++
					if batchCalls != 1 || string(body) != pending.body {
						t.Fatal("explicit lookup reposted or changed the original frame")
					}
					stored = f.sign(pending)
					return nil, errors.New("fixture lost the first signed receipt")
				case localFleetReceiptPath:
					lookups++
					if batchCalls != 1 || string(body) != query || req.GetBody != nil {
						t.Fatal("lookup did not use only the exact admitted range and digest")
					}
					switch lookups {
					case 1:
						return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
					case 2:
						wrong := pending
						wrong.digest = digestHex([]byte("another fictional frame"))
						return localFleetReply(f.sign(wrong)), nil
					case 3:
						return localFleetReply(stored), nil
					}
				}
				t.Fatal("extra request or unapproved path")
				return nil, errors.New("unexpected fixture request")
			})
			if got := sender.recoverOne(ctx); got != localFleetIdle || batchCalls+lookups != 0 || journal.state.acked != 0 {
				t.Fatal("preparation without a submission admitted a lookup")
			}
			if got := sender.sendOne(ctx); got != localFleetUnavailable || batchCalls != 1 || lookups != 0 || journal.state.acked != 0 {
				t.Fatal("one lost reply appeared delivered or triggered a retry")
			}
			if mode == "expired-lease" {
				f.now = f.grant.expiresAt
				if got := sender.recoverOne(ctx); got != localFleetWriterLost || lookups != 0 ||
					journal.state.acked != 0 || journal.state.pending.digest != pending.digest {
					t.Fatal("an expired named grant queried or changed the parked range")
				}
				return
			}
			f.now = f.now.Add(time.Second) // Inside original lease and far before ten-minute body retention.
			for i, want := range []localFleetDisposition{localFleetUnknown, localFleetInvalid, localFleetReceiptOK} {
				if got := sender.recoverOne(ctx); got != want || lookups != i+1 || batchCalls != 1 {
					t.Fatalf("exact short-lease lookup %d: got %s, want %s", i+1, got, want)
				}
				if i < 2 && (journal.state.acked != 0 || journal.state.pending.digest != pending.digest) {
					t.Fatal("unknown or differently signed reply advanced the local watermark")
				}
			}
			if journal.state.acked != 1 || journal.state.pending != (pendingBatch{}) ||
				sender.recoverOne(ctx) != localFleetIdle || batchCalls != 1 || lookups != 3 {
				t.Fatal("only the exact independently signed receipt may settle the pending frame once")
			}
		})
	}
}
