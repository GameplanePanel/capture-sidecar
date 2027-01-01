package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Gameplane gives each of its parts a certificate that names the part in one
// URI, spiffe://gameplane.internal/ns/<namespace>/[server/<name>/]part/<role>.
// This is the reading half of Gameplane's pki module, which this repository
// does not import.
const (
	identityScheme = "spiffe"
	identityHost   = "gameplane.internal"
)

// callerRoles are the parts that may control captures.
var callerRoles = []string{"api", "gateway", "operator"}

var errNoIdentity = errors.New("certificate carries no Gameplane identity")

// roleOf returns the role a certificate names.
func roleOf(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.URIs) != 1 {
		return "", errNoIdentity
	}
	uri := cert.URIs[0]
	if uri.Scheme != identityScheme || uri.Host != identityHost || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" {
		return "", errNoIdentity
	}
	path := strings.Split(uri.Path, "/")
	switch {
	case len(path) == 5 && path[1] == "ns" && path[3] == "part":
	case len(path) == 7 && path[1] == "ns" && path[3] == "server" && path[5] == "part" && path[4] != "":
	default:
		return "", errNoIdentity
	}
	if role := path[len(path)-1]; path[2] != "" && role != "" {
		return role, nil
	}
	return "", errNoIdentity
}

// guard adds the check of the caller's role once the sidecar itself holds a
// certificate that names its part. A certificate without an identity comes
// from the agent CA of an older Gameplane release, whose client certificates
// name no part either: there every certificate of that CA is accepted.
func guard(config *tls.Config) {
	if _, err := roleOf(config.Certificates[0].Leaf); err != nil {
		return
	}
	config.MinVersion = tls.VersionTLS13
	// The certificate chain is already verified at this point.
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("client certificate required")
		}
		role, err := roleOf(state.PeerCertificates[0])
		if err != nil {
			return fmt.Errorf("client certificate %q: %w", state.PeerCertificates[0].Subject.CommonName, err)
		}
		if !slices.Contains(callerRoles, role) {
			return fmt.Errorf("the part %q may not control captures", role)
		}
		return nil
	}
}
