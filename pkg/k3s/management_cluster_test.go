package k3s

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func TestVerifyEtcdServerCertificate(t *testing.T) {
	newCA := func(t *testing.T, cn string) (*x509.Certificate, *rsa.PrivateKey) {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}

	// The serving certificate names do not include the etcd-proxy pod name that is dialed.
	newServerCert := func(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey) *x509.Certificate {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "etcd-server"},
			DNSNames:     []string{"kine.sock"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	g := NewWithT(t)

	etcdCA, etcdCAKey := newCA(t, "etcd-ca")
	otherCA, otherCAKey := newCA(t, "other-ca")

	roots := x509.NewCertPool()
	roots.AddCert(etcdCA)
	verify := verifyEtcdServerCertificate(roots)

	trusted := newServerCert(t, etcdCA, etcdCAKey)
	g.Expect(verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{trusted}})).To(Succeed())

	impostor := newServerCert(t, otherCA, otherCAKey)
	g.Expect(verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{impostor}})).ToNot(Succeed())

	g.Expect(verify(tls.ConnectionState{})).ToNot(Succeed())
}
