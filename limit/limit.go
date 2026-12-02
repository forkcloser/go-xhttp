package limit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// Spaced returns a transport that gives base the requests an interval apart
// at least, as the package doc says. Its CloseIdleConnections forwards to
// base. An interval of zero is no limit, and Spaced returns base itself. It
// panics on a nil base, and on a negative interval, which has no meaning to
// give.
func Spaced(base http.RoundTripper, interval time.Duration) http.RoundTripper {
	if base == nil {
		panic("limit: Spaced needs a transport to carry the requests")
	}

	if interval < 0 {
		panic(fmt.Sprintf("limit: Spaced needs an interval that is not negative, and was given %s", interval))
	}

	if interval == 0 {
		return base
	}

	return &spaced{base: base, interval: interval, turn: make(chan struct{}, 1)}
}

// Parallel returns a transport that carries count requests at once through
// base at most, each until its response's body is done, as the package doc
// says. Its CloseIdleConnections forwards to base. A count of zero is no
// limit, and Parallel returns base itself. It panics on a nil base, and on a
// negative count, which has no meaning to give.
func Parallel(base http.RoundTripper, count int) http.RoundTripper {
	if base == nil {
		panic("limit: Parallel needs a transport to carry the requests")
	}

	if count < 0 {
		panic(fmt.Sprintf("limit: Parallel needs a count that is not negative, and was given %d", count))
	}

	if count == 0 {
		return base
	}

	return &parallel{base: base, places: make(chan struct{}, count)}
}

// spaced gives base the requests an interval apart at least. The earliest
// the next may go is computed from the clock when one goes: nothing runs
// between two requests, so there is nothing to start, and nothing a
// CloseIdleConnections could stop.
type spaced struct {
	base     http.RoundTripper
	interval time.Duration

	// turn is held by the one request that is waiting for next, or taking
	// it. The others wait for the turn, and cost no timer.
	turn chan struct{}
	// next is the earliest the next request may go. It is the turn's
	// holder's to read and to write.
	next time.Time
}

// RoundTrip implements http.RoundTripper.
func (s *spaced) RoundTrip(req *http.Request) (*http.Response, error) {
	const turn = "before the request's turn came"

	ctx := req.Context()

	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, unsent(req, turn)
	}

	for wait := time.Until(s.next); wait > 0; wait = time.Until(s.next) {
		timer := time.NewTimer(wait)

		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			<-s.turn

			return nil, unsent(req, turn)
		}
	}

	// A context that ended as the time came, or had ended before the turn
	// was free: the time is the next request's.
	if ctx.Err() != nil {
		<-s.turn

		return nil, unsent(req, turn)
	}

	// From now, not from the time that had come: a request that goes late
	// would bring the next one closer than the interval.
	s.next = time.Now().Add(s.interval)
	<-s.turn

	return s.base.RoundTrip(req) //nolint:wrapcheck // the base's own error, unchanged
}

// CloseIdleConnections forwards to base.
func (s *spaced) CloseIdleConnections() {
	closeIdleConnections(s.base)
}

// parallel carries cap(places) requests at once through base at most.
type parallel struct {
	base   http.RoundTripper
	places chan struct{}
}

// RoundTrip implements http.RoundTripper.
func (p *parallel) RoundTrip(req *http.Request) (*http.Response, error) {
	const place = "before the request had a place"

	ctx := req.Context()

	select {
	case p.places <- struct{}{}:
	case <-ctx.Done():
		return nil, unsent(req, place)
	}

	// The place is given back here unless a body takes it: when the base
	// fails, when it panics, and when there is no body to wait for.
	kept := false

	defer func() {
		if !kept {
			<-p.places
		}
	}()

	// A context that ended as a place came free, or had ended before.
	if ctx.Err() != nil {
		return nil, unsent(req, place)
	}

	resp, err := p.base.RoundTrip(req)
	if err != nil || resp == nil || !awaited(req, resp) {
		return resp, err //nolint:wrapcheck // the base's own error, unchanged
	}

	body := &held{ReadCloser: resp.Body, places: p.places}
	// Set before the body is the caller's, and never read by free: a context
	// that is done already calls free at once, from a goroutine of its own.
	body.stop = context.AfterFunc(ctx, body.free)
	resp.Body = body
	kept = true

	return resp, nil
}

// CloseIdleConnections forwards to base.
func (p *parallel) CloseIdleConnections() {
	closeIdleConnections(p.base)
}

// awaited is whether resp has a body whose end is to be waited for. One to a
// HEAD has none, nor one of length zero: net/http's transport has given
// their connection back already, and a caller that closes neither is not
// held to it. A base that is not net/http's may give no body at all.
func awaited(req *http.Request, resp *http.Response) bool {
	if resp.Body == nil || resp.Body == http.NoBody || req.Method == http.MethodHead || resp.ContentLength == 0 {
		return false
	}

	// A body that is written to as well is the connection, which the server
	// switched to another protocol (net/http, Response.Body: "the Body will
	// also implement io.Writer on a successful 101 Switching Protocols
	// response"). It is to come back as it is, an io.Writer still.
	_, switched := resp.Body.(io.Writer)

	return !switched
}

// held is a response's body that gives its request's place back at its end:
// a read that fails, the end of the body included, its Close, or the end of
// the request's context, whichever is first.
type held struct {
	io.ReadCloser

	places chan struct{}
	freed  atomic.Bool
	// stop takes the body off the request's context, which may outlive it
	// by long.
	stop func() bool
}

func (h *held) Read(into []byte) (int, error) {
	read, err := h.ReadCloser.Read(into)
	if err != nil {
		h.end()
	}

	return read, err //nolint:wrapcheck // the body's own error, unchanged
}

func (h *held) Close() error {
	// Closed first: the place is free once the body has let go of what it
	// holds, and no sooner.
	err := h.ReadCloser.Close()

	h.end()

	return err //nolint:wrapcheck // the body's own error, unchanged
}

// end is the body read to its end, failed, or closed.
func (h *held) end() {
	h.stop()
	h.free()
}

func (h *held) free() {
	if h.freed.CompareAndSwap(false, true) {
		<-h.places
	}
}

// unsentError is the error of a request whose context was done before base
// was given it: the context's cause, and what the request had yet to be
// given.
type unsentError struct {
	cause  error
	before string
	// timeout is whether a deadline ended the wait, whatever cause the
	// context was given for it.
	timeout bool
}

func (e *unsentError) Error() string {
	return e.cause.Error() + ", " + e.before
}

func (e *unsentError) Unwrap() error {
	return e.cause
}

// Timeout is what net/http's client and the os package read of an error, of
// the one in hand and not of the ones it wraps.
func (e *unsentError) Timeout() bool {
	return e.timeout
}

// unsent closes the body of a request whose context was done before base
// was given it, and returns its error. An http.RoundTripper closes the body
// of every request it is given, the ones it fails included, and base never
// saw this one.
func unsent(req *http.Request, before string) error {
	if req.Body != nil {
		_ = req.Body.Close()
	}

	ctx := req.Context()

	return &unsentError{
		cause:   context.Cause(ctx),
		before:  before,
		timeout: errors.Is(ctx.Err(), context.DeadlineExceeded),
	}
}

func closeIdleConnections(base http.RoundTripper) {
	if closer, ok := base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
