package xhttp

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net/url"
)

// Authority is the servers an authority of the program's own vouches for,
// each known by the URI its certificate bears and by no host name, made by
// [NewAuthority]. A transport that has one ([Config.Authority]) completes a
// TLS handshake only with a server whose certificate chains to the roots the
// authority has at that moment, is within its dates, is one for
// authenticating a server, and bears exactly one URI among its names, which
// the program accepts. That URI is one that reads back as the certificate
// writes it: a spelling that [url.URL] does not keep, an upper-case scheme,
// a "#" with nothing after it, a character it would escape, is refused, so
// that the program is never asked about a URI that is not, to the byte, the
// certificate's. The host of a request says where the server is and nothing
// of who it is: no name in the certificate is held to it.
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

// uniformResourceIdentifier is the tag of a URI among the names of a
// certificate (RFC 5280, 4.2.1.6).
const uniformResourceIdentifier = 6

// spelled is the URIs among a certificate's names as the certificate writes
// them, which x509 keeps only as it read them. x509 has read the extension
// already: one this could not read gives none, and is refused.
func spelled(leaf *x509.Certificate) []string {
	// The extension that holds those names.
	subjectAltName := asn1.ObjectIdentifier{2, 5, 29, 17}

	var written []string

	for _, extension := range leaf.Extensions {
		if !extension.Id.Equal(subjectAltName) {
			continue
		}

		var names asn1.RawValue

		if _, err := asn1.Unmarshal(extension.Value, &names); err != nil {
			return nil
		}

		for rest := names.Bytes; len(rest) != 0; {
			var (
				name asn1.RawValue
				err  error
			)

			if rest, err = asn1.Unmarshal(rest, &name); err != nil {
				return nil
			}

			if name.Class == asn1.ClassContextSpecific && name.Tag == uniformResourceIdentifier {
				written = append(written, string(name.Bytes))
			}
		}
	}

	return written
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

	// What the program is asked about is what x509 read, and two spellings
	// may read alike.
	if written := spelled(leaf); len(written) != 1 || written[0] != leaf.URIs[0].String() {
		return fmt.Errorf(
			"%w: the server's certificate writes its URI as %q, which does not read back as it is written",
			ErrAuthorityMismatch,
			written,
		)
	}

	// A copy: the certificate's own is what Response.TLS shows.
	identity := *leaf.URIs[0]

	if err = a.accepts(&identity); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrAuthorityMismatch, leaf.URIs[0], err)
	}

	return nil
}
