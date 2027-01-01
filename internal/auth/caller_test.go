package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

// issueIdentity issues a certificate that names one part, for both directions.
func (ca rotationCA) issueIdentity(t *testing.T, serial int64, identities ...string) ([]byte, []byte, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	for _, identity := range identities {
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, uri)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, cert
}

const captureIdentity = "spiffe://gameplane.internal/ns/games/server/mc/part/capture"

func TestServerTLS_ChecksTheCallersRole(t *testing.T) {
	ca := newRotationCA(t, 1)
	dir := t.TempDir()
	cert, key, _ := ca.issueIdentity(t, 2, captureIdentity)
	writeRotationBundle(t, dir, cert, key, ca.pem)
	config, err := ServerTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	srv := rotationServer(t, config)

	system := "spiffe://gameplane.internal/ns/gameplane-system/part/"
	for _, tc := range []struct {
		name       string
		identities []string
		want       bool
	}{
		{"api", []string{system + "api"}, true},
		{"operator", []string{system + "operator"}, true},
		{"gateway", []string{system + "gateway"}, true},
		{"web", []string{system + "web"}, false},
		{"agent of the same server", []string{"spiffe://gameplane.internal/ns/games/server/mc/part/agent"}, false},
		{"no identity", nil, false},
		{"two identities", []string{system + "api", system + "web"}, false},
		{"another trust domain", []string{"spiffe://example.com/ns/gameplane-system/part/api"}, false},
		{"another scheme", []string{"https://gameplane.internal/ns/gameplane-system/part/api"}, false},
		{"longer path", []string{system + "api/part/api"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, client := ca.issueIdentity(t, 3, tc.identities...)
			_, err := rotationRequest(t, rotationClient(client, ca.pem, tls.VersionTLS13), srv)
			if (err == nil) != tc.want {
				t.Fatalf("accepted = %t, want %t (%v)", err == nil, tc.want, err)
			}
		})
	}
	t.Run("the right role from another CA", func(t *testing.T) {
		_, _, client := newRotationCA(t, 9).issueIdentity(t, 3, system+"api")
		if _, err := rotationRequest(t, rotationClient(client, ca.pem, tls.VersionTLS13), srv); err == nil {
			t.Fatal("a certificate of another CA was accepted")
		}
	})
}

// A Pod of an older release shares the agent's Secret, which changes from the
// old agent CA to the install CA while the sidecar runs.
func TestServerTLS_ChecksRolesFromTheMoveToTheInstallCA(t *testing.T) {
	old, install := newRotationCA(t, 1), newRotationCA(t, 2)
	dir := t.TempDir()
	cert, key, _ := old.issue(t, 3, x509.ExtKeyUsageServerAuth)
	writeRotationBundle(t, dir, cert, key, old.pem)
	config, err := ServerTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	srv := rotationServer(t, config)

	_, _, oldClient := old.issue(t, 4, x509.ExtKeyUsageClientAuth)
	if _, err := rotationRequest(t, rotationClient(oldClient, old.pem, tls.VersionTLS13), srv); err != nil {
		t.Fatalf("before the move the old client certificate must work: %v", err)
	}

	cert, key, _ = install.issueIdentity(t, 5, captureIdentity)
	writeRotationBundle(t, dir, cert, key, install.pem)
	if _, err := rotationRequest(t, rotationClient(oldClient, install.pem, tls.VersionTLS13), srv); err == nil {
		t.Fatal("the old client certificate still works after the move")
	}
	_, _, web := install.issueIdentity(t, 6, "spiffe://gameplane.internal/ns/gameplane-system/part/web")
	if _, err := rotationRequest(t, rotationClient(web, install.pem, tls.VersionTLS13), srv); err == nil {
		t.Fatal("a part that may not control captures was accepted after the move")
	}
	_, _, api := install.issueIdentity(t, 7, "spiffe://gameplane.internal/ns/gameplane-system/part/api")
	if _, err := rotationRequest(t, rotationClient(api, install.pem, tls.VersionTLS13), srv); err != nil {
		t.Fatalf("after the move the API must be accepted: %v", err)
	}
}
