package xhttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type dialer = func(ctx context.Context, network, address string) (net.Conn, error)

// presenter makes the TLS connections of a transport that has an Identity
// or an Authority, each under a tls.Config of its own.
//
// net/http would make them from one tls.Config, whose GetClientCertificate
// and VerifyConnection are not told which connection they are asked for,
// and a connection must end with the certificates it was authenticated with
// and with no other's. A connection is tied to its handshake here, where
// both are made. What net/http does for a connection it makes itself is
// done here for it: the name the server is held to, the protocols offered,
// the ten seconds a handshake is given, and the trace of one that fails.
type presenter struct {
	// Nil for a transport that presents nothing.
	identity func() (*tls.Certificate, error)
	// The zero one for a transport whose servers crypto/tls verifies.
	authority Authority
	dial      dialer
	shared    *tls.Config
	// dated is unset under a Pin, where no date is consulted, the server's
	// or the client's: a pinned server is known by its key, by a client
	// whose clock may be wrong.
	dated bool
}

// presenting is the Transport.DialTLSContext of a transport under config,
// which has an Identity or an Authority.
func presenting(config Config, dial dialer) dialer {
	shared := tlsConfig(config)
	// Offered by net/http on the tls.Config it is given, which this one is
	// not.
	shared.NextProtos = []string{"h2", "http/1.1"}
	// A session that is resumed presents no certificate: its connection
	// would be bound by none, and by one that has been renewed since.
	shared.SessionTicketsDisabled = true

	return (&presenter{
		identity:  config.Identity,
		authority: config.Authority,
		dial:      dial,
		shared:    shared,
		dated:     !config.Pin.set,
	}).connect
}

func (p *presenter) connect(ctx context.Context, network, address string) (net.Conn, error) {
	raw, err := p.dial(ctx, network, address)
	if err != nil {
		return nil, err
	}

	conn, own := &bounded{Conn: raw}, p.shared.Clone()

	if host, _, split := net.SplitHostPort(address); split == nil {
		own.ServerName = host
	}

	if alone(ctx) {
		own.NextProtos = nil
	}

	if p.identity != nil {
		own.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return present(p.identity, conn, p.dated)
		}
	}

	if p.authority.roots != nil {
		// The two together and nowhere else: the authority is what verifies,
		// in place of crypto/tls, which calls VerifyConnection whatever the
		// other is set to. The tls.Config they are not set on verifies as
		// any does.
		own.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection holds every handshake to the authority
		own.VerifyConnection = func(state tls.ConnectionState) error {
			refusal := p.authority.verify(state)
			if refusal == nil {
				conn.until(state.PeerCertificates[0].NotAfter)
			}

			return refusal
		}
	}

	secured := tls.Client(conn, own)

	within, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	defer cancel()

	if err = secured.HandshakeContext(within); err != nil {
		_ = raw.Close()

		failed(ctx, err)

		return nil, err //nolint:wrapcheck // crypto/tls's error, or this package's own
	}

	return secured, nil
}

// failed tells the trace of ctx of a handshake that ended in err. net/http
// traces the handshake of a connection it is handed, once it has it: one
// that failed it is never handed, and RoundTrip reads what a handshake
// ended in from the trace.
func failed(ctx context.Context, err error) {
	trace := httptrace.ContextClientTrace(ctx)
	if trace == nil {
		return
	}

	if trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}

	if trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(tls.ConnectionState{}, err)
	}
}

// present asks identity for the certificate of one handshake, and has conn
// end when that certificate does.
func present(identity func() (*tls.Certificate, error), conn *bounded, dated bool) (*tls.Certificate, error) {
	certificate, err := identity()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentity, err)
	}

	if certificate == nil || len(certificate.Certificate) == 0 {
		return nil, fmt.Errorf("%w: Config.Identity gave none", ErrIdentity)
	}

	if !dated {
		return certificate, nil
	}

	leaf := certificate.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(certificate.Certificate[0]); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrIdentity, err)
		}
	}

	conn.until(leaf.NotAfter)

	return certificate, nil
}

// bounded is a connection under TLS that ends no later than a time it is
// given once it is known: the end of a certificate it was authenticated
// with. net/http has no greatest age for a connection; a deadline on the
// connection under it is one, and ends a read that waits as it ends an
// exchange that is under way.
type bounded struct {
	net.Conn

	// Nil while nothing bounds the connection.
	end atomic.Pointer[time.Time]
	// reads and writes are set while the deadline a read, or a write, is
	// under is that end, and no sooner one that someone set.
	reads, writes atomic.Bool
}

func (b *bounded) Read(into []byte) (int, error) {
	read, err := b.Conn.Read(into)

	return read, b.ended(err, &b.reads)
}

func (b *bounded) Write(from []byte) (int, error) {
	written, err := b.Conn.Write(from)

	return written, b.ended(err, &b.writes)
}

func (b *bounded) SetDeadline(deadline time.Time) error {
	within, last := b.within(deadline)

	b.reads.Store(last)
	b.writes.Store(last)

	return b.Conn.SetDeadline(within) //nolint:wrapcheck // the connection's own error, unchanged
}

func (b *bounded) SetReadDeadline(deadline time.Time) error {
	within, last := b.within(deadline)

	b.reads.Store(last)

	return b.Conn.SetReadDeadline(within) //nolint:wrapcheck // the connection's own error, unchanged
}

func (b *bounded) SetWriteDeadline(deadline time.Time) error {
	within, last := b.within(deadline)

	b.writes.Store(last)

	return b.Conn.SetWriteDeadline(within) //nolint:wrapcheck // the connection's own error, unchanged
}

// until has the connection end at end, unless it ends sooner already.
func (b *bounded) until(end time.Time) {
	for {
		was := b.end.Load()
		if was != nil && !end.Before(*was) {
			return
		}

		if b.end.CompareAndSwap(was, &end) {
			b.reads.Store(true)
			b.writes.Store(true)

			_ = b.Conn.SetDeadline(end)

			return
		}
	}
}

// within is a deadline someone sets, and never one past the connection's
// end: crypto/tls sets its own when it closes. It reports whether what it
// returns is that end.
func (b *bounded) within(deadline time.Time) (time.Time, bool) {
	if end := b.end.Load(); end != nil && (deadline.IsZero() || !deadline.Before(*end)) {
		return *end, true
	}

	return deadline, false
}

// ended is err, or ErrExpired when err is the connection's end having come:
// a deadline that passed while the one in force, which last tells, was that
// end. Not by the clock: a deadline is kept on another clock than the one
// time.Now reads, and passes a moment before that one says so.
func (b *bounded) ended(err error, last *atomic.Bool) error {
	if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) || !last.Load() {
		return err
	}

	// No timeout to a caller, who would wait and ask again of a connection
	// that has gone: crypto/tls keeps an error that is none as the
	// connection's last.
	return fmt.Errorf("%w: at %s", ErrExpired, b.end.Load().UTC().Format(time.RFC3339))
}

// hint is the key of what RoundTrip tells a presenter of a request: net/http
// keeps a request's values for the dialing it begins.
type hint struct{}

// hinting marks ctx for a request that asks for a websocket. net/http
// offers such a request's connection HTTP/1.1 alone, and tells no dialer of
// TLS which requests those are. It asks for more than this does, an
// "upgrade" among the Connection header's as well: a request this takes for
// one and net/http does not is made over HTTP/1.1 where it could have been
// over HTTP/2, which is no fault; the other way round would be one.
func hinting(ctx context.Context, req *http.Request) context.Context {
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return context.WithValue(ctx, hint{}, true)
	}

	return ctx
}

// alone reports whether the connection dialed under ctx is to be offered
// HTTP/1.1 alone.
func alone(ctx context.Context) bool {
	return ctx.Value(hint{}) != nil
}
