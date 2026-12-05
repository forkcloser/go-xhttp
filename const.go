package xhttp

// TLSLevel is what a transport's connections accept of TLS: which versions,
// and which key exchanges. The zero value is the strictest, and each one
// after it gives something up.
type TLSLevel int

const (
	// HybridP384 is TLS 1.3 with one key exchange and no other: the curve
	// P-384 together with ML-KEM-1024. A session it agreed is read only by
	// what breaks both, and it is the one exchange Go offers of which that
	// is said of two things that stand.
	HybridP384 TLSLevel = iota
	// AnyHybrid is TLS 1.3 with any post-quantum hybrid key exchange Go
	// offers, for a server that has no other: ML-KEM-768 together with
	// X25519 or with the curve P-256 as well, which is ML-KEM-768 and what
	// a curve of 256 bits is still worth. Go picks among them in an order
	// of its own, and X25519 comes first in it.
	AnyHybrid
	// Classical is TLS 1.3 with, as well, an exchange on the curve P-384 or
	// P-521 alone, for a server that has no hybrid: what is agreed so is
	// read by a quantum computer, whenever there is one. No exchange on a
	// curve of 256 bits alone is in it.
	Classical
	// Legacy is TLS as Go defaults it, 1.2 and every key exchange Go has
	// included, for a server that has nothing better.
	Legacy
)
