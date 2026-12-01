package trust

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// ErrExpired is xhttp.ErrExpired: where its documentation is.
var ErrExpired = errors.New("the connection's certificate has expired")

// Bounded is a connection under TLS that ends no later than a time it is
// given once it is known: the end of a certificate it was authenticated
// with. net/http has no greatest age for a connection; a deadline on the
// connection under it is one, and ends a read that waits as it ends an
// exchange that is under way.
type Bounded struct {
	net.Conn

	// over is set once the end has ended a read or a write, and from then
	// on neither is made: the end is one event. The two directions have a
	// deadline each, set at two moments, and the one that passes first
	// would otherwise leave the other a last read, or a last write.
	over atomic.Bool

	mu sync.Mutex
	// The zero time while nothing bounds the connection: an end at the
	// zero time is kept as the instant after it.
	end time.Time
	// What someone last asked of each direction, the zero time for no
	// deadline: kept, since the end may become known, or come sooner, after.
	reads, writes time.Time
}

// Bound is conn, to be bounded.
func Bound(conn net.Conn) *Bounded {
	return &Bounded{Conn: conn}
}

func (b *Bounded) Read(into []byte) (int, error) {
	if b.over.Load() {
		return 0, b.expired()
	}

	read, err := b.Conn.Read(into)

	return read, b.ended(err, &b.reads)
}

func (b *Bounded) Write(from []byte) (int, error) {
	if b.over.Load() {
		return 0, b.expired()
	}

	written, err := b.Conn.Write(from)

	return written, b.ended(err, &b.writes)
}

// SetDeadline is net.Conn's, and never sets one past the connection's end.
func (b *Bounded) SetDeadline(deadline time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.reads, b.writes = deadline, deadline

	within, _ := b.within(deadline)

	return b.Conn.SetDeadline(within) //nolint:wrapcheck // the connection's own error, unchanged
}

// SetReadDeadline is net.Conn's, and never sets one past the connection's
// end.
func (b *Bounded) SetReadDeadline(deadline time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.reads = deadline

	within, _ := b.within(deadline)

	return b.Conn.SetReadDeadline(within) //nolint:wrapcheck // the connection's own error, unchanged
}

// SetWriteDeadline is net.Conn's, and never sets one past the connection's
// end.
func (b *Bounded) SetWriteDeadline(deadline time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.writes = deadline

	within, _ := b.within(deadline)

	return b.Conn.SetWriteDeadline(within) //nolint:wrapcheck // the connection's own error, unchanged
}

// Until has the connection end at end, unless it ends sooner already. A
// deadline someone set that comes sooner stays the one in force: a server
// gives a handshake so long, and learns the end in the middle of it.
func (b *Bounded) Until(end time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// The zero time is no deadline to a connection, and no end here: an
	// end there is the instant after it, which is as long past.
	if end.IsZero() {
		end = end.Add(time.Nanosecond)
	}

	if !b.end.IsZero() && !end.Before(b.end) {
		return
	}

	b.end = end

	reads, _ := b.within(b.reads)
	writes, _ := b.within(b.writes)

	_ = b.Conn.SetReadDeadline(reads)
	_ = b.Conn.SetWriteDeadline(writes)
}

// within is a deadline someone asked for, and never one past the
// connection's end: crypto/tls sets its own when it closes. It reports
// whether what it returns is that end. The caller holds mu.
func (b *Bounded) within(asked time.Time) (time.Time, bool) {
	if !b.end.IsZero() && (asked.IsZero() || !asked.Before(b.end)) {
		return b.end, true
	}

	return asked, false
}

// ended is err, or ErrExpired when err is the connection's end having come:
// a deadline that passed while the one in force, under what was asked of
// that direction, was that end. Not by the clock: a deadline is kept on
// another clock than the one time.Now reads, and can pass before that one
// says so, or after.
func (b *Bounded) ended(err error, asked *time.Time) error {
	if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}

	b.mu.Lock()
	_, last := b.within(*asked)
	b.mu.Unlock()

	if !last {
		return err
	}

	b.over.Store(true)

	return b.expired()
}

// expired is the error of a connection that has ended.
func (b *Bounded) expired() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	// No timeout to a caller, who would wait and ask again of a connection
	// that has gone: crypto/tls keeps an error that is none as the
	// connection's last.
	return fmt.Errorf("%w: at %s", ErrExpired, b.end.UTC().Format(time.RFC3339))
}
