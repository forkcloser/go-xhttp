// Package limit holds a client to a pace, and to a number of requests at
// once. Each limit is a function that wraps any http.RoundTripper, one from
// xhttp or not, and a client has the ones it asks for:
//
//	client := xhttp.NewClient(xhttp.Config{})
//	transport := limit.Spaced(client.Transport, time.Minute/100)
//	transport = retry.NewTransport(transport, retry.Options{Retries: 3})
//	client.Transport = limit.Parallel(transport, 8)
//
// In that order each counts what it should. Under the retries every attempt
// is spaced, a retry as a first attempt, so that a server that is failing is
// asked no faster than one that is not. Around them a request keeps its
// place through every attempt and every wait between two.
//
// A limit is its transport's: every request through it counts, whatever its
// host. A program with a limit for each server makes a transport for each.
// The transports are safe for concurrent use, as the http.RoundTripper under
// them must be. Nothing of theirs runs between two requests: [Spaced] starts
// no goroutine and keeps no timer, and [Parallel] keeps only, for each body
// that holds a place, a watch on its request's context (context.AfterFunc),
// which is taken off when the body is done.
//
// # Spaced
//
// [Spaced] gives its base the requests an interval apart at least, counted
// from the moment the one before was given. An idle stretch buys no burst,
// and a request that goes late does not bring the next one closer. A server
// that allows 100 requests a minute is asked with an interval of
// time.Minute/100.
//
// Of the requests that wait, one goes at each interval; which one is not
// promised.
//
// The interval is between two requests as the base is given them. When each
// is written is the base's affair: one that needs a connection made first
// leaves later than one that does not, and the two may reach the server
// closer than the interval. Their number holds all the same: the base is
// given no more than one request and one for each interval gone by.
//
// # Parallel
//
// [Parallel] carries a count of requests at once at most. A request has its
// place from before the base is given it until its response's body is read
// to its end, fails a read, or is closed, or until the request's context is
// done: the rule by which net/http gives a connection back. So a download
// holds its place for as long as it lasts. A response with no body to read,
// one to a HEAD or one of length zero, gives its place back as it is
// returned; so does a request that failed.
//
// A body that is neither read to its end nor closed keeps its place for as
// long as it keeps its connection: until its request's context is done, and
// for ever when that context has no end. With as many of those as there are
// places, no further request is carried. And a program that makes a request
// while it reads the body of another needs a place for each.
//
// A connection the server switched to another protocol, by a 101, is the
// caller's from then on and holds no place: it is a request no longer, and
// net/http counts it no longer among a host's connections either.
//
// # Waiting
//
// A request that waits, for its turn or for a place, gives up when its
// context is done, and one whose context is done already does not wait. The
// error is the context's, context.Cause's, and says what the request had yet
// to be given. When a deadline ended the wait it is a timeout, to net/http's
// client and to os.IsTimeout, as the errors of net/http's own waits are. The
// base was not given the request, whose body is closed, as an
// http.RoundTripper owes; and it leaves nothing behind for the others to
// wait on: no turn is kept for a request that waits.
//
// The Timeout of an http.Client is such a context, and the wait counts
// against it.
package limit
