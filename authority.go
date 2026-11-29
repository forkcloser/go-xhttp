package xhttp

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/url"
)

// Authority is the servers an authority of the program's own vouches for,
// each known by the URI its certificate bears and by no host name, made by
// [NewAuthority]. A transport that has one ([Config.Authority]) completes a
// TLS handshake only with a server whose certificate chains to the roots the
// authority has at that moment, is within its dates, is one for
// authenticating a server, and bears exactly one URI among its names, which
// the program accepts. The host of a request says where the server is and
// nothing of who it is: no name in the certificate is held to it.
// The zero Authority is none.
type Authority struct {
	roots   func() *x509.CertPool
	accepts func(identity *url.URL) error
}

// NewAuthority returns the authority whose roots are what roots returns, and
// whose servers are the ones accepts returns no error for.
//
// roots is called at every TLS handshake, so roots that are replaced while
// the program runs are the ones consulted from then on. A nil pool vouches
// for no server: it is never the system's roots.
//
// accepts is called with the one URI of a certificate that has been
// verified, and can only refuse: a server it is not asked about was refused
// already. Its error is in the chain of [ErrAuthorityMismatch]. The URI is
// its own to keep. It is to compare the whole of it, as [url.URL.String]
// writes it: Path is the path once decoded, which URIs that differ in their
// escaping share, as they may a host and a path under another scheme, user
// or query. And it is asked before the server has shown that it holds the
// certificate's key, which the handshake has it do next: a function that
// keeps whom it was asked about keeps servers that proved nothing.
//
// Both are called by several goroutines at once, one for each connection
// being made, and are to be safe for that. NewAuthority panics when either
// is nil: an authority that accepts any of its servers says so, with a
// function that returns nil.
func NewAuthority(roots func() *x509.CertPool, accepts func(identity *url.URL) error) Authority {
	if roots == nil || accepts == nil {
		panic("xhttp: an Authority has roots and says which servers it accepts: neither function may be nil")
	}

	return Authority{roots: roots, accepts: accepts}
}

// verify is what an authority's transport holds a handshake to, in the
// tls.Config.VerifyConnection of each of its connections, where crypto/tls
// itself verifies nothing (presenter.connect). On the client's side the
// peer's certificates are never empty, and the first is the server's own.
func (a Authority) verify(state tls.ConnectionState) error {
	roots := a.roots()
	// To x509, no pool is the system's.
	if roots == nil {
		return fmt.Errorf("%w: the authority has no roots", ErrAuthorityMismatch)
	}

	leaf, between := state.PeerCertificates[0], x509.NewCertPool()

	for _, certificate := range state.PeerCertificates[1:] {
		between.AddCert(certificate)
	}

	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: between,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityMismatch, err)
	}

	if len(leaf.URIs) != 1 {
		return fmt.Errorf("%w: the server's certificate bears %d URIs, and is known by exactly one",
			ErrAuthorityMismatch, len(leaf.URIs))
	}

	// A copy: the certificate's own is what Response.TLS shows.
	identity := *leaf.URIs[0]

	if err = a.accepts(&identity); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrAuthorityMismatch, leaf.URIs[0], err)
	}

	return nil
}
