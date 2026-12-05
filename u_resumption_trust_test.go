package tls

// A uTLS client resumes a session only while a full handshake under the same
// verification options would accept the chain stored in it (GO-2026-4337).
// InsecureServerNameToVerify "*" skips the host name and still checks the
// roots; InsecureSkipTimeVerify takes the time from the leaf, as the full
// handshake does.

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestUTLSResumptionChecksRootsWithoutHostName(t *testing.T) {
	t.Run("TLS1.2", func(t *testing.T) { testUTLSResumptionChecksRootsWithoutHostName(t, VersionTLS12) })
	t.Run("TLS1.3", func(t *testing.T) { testUTLSResumptionChecksRootsWithoutHostName(t, VersionTLS13) })
}

func testUTLSResumptionChecksRootsWithoutHostName(t *testing.T, version uint16) {
	now := time.Now()
	rootA := utlsResumptionRoot(t, now, testECDSAPrivateKey)
	rootB := utlsResumptionRoot(t, now, testRSA2048PrivateKey)
	leafA := utlsResumptionLeaf(t, rootA, testECDSAPrivateKey, now.Add(-24*time.Hour), now.Add(24*time.Hour))
	server, client := utlsResumptionConfigs(version, now, leafA, rootA)
	client.InsecureServerNameToVerify = "*"

	if utlsResumed(t, server, client) {
		t.Fatal("the first handshake resumed")
	}
	if !utlsResumed(t, server, client) {
		t.Fatal("the session did not resume under the roots it was verified with")
	}

	// The client stops trusting rootA: a full handshake would refuse the chain
	// the session holds, so the session must not resume either.
	client = client.Clone()
	client.RootCAs = x509.NewCertPool()
	client.RootCAs.AddCert(rootB)
	server.Certificates[0].Certificate = [][]byte{utlsResumptionLeaf(t, rootB, testRSA2048PrivateKey, now.Add(-24*time.Hour), now.Add(24*time.Hour))}
	if utlsResumed(t, server, client) {
		t.Fatal("a session verified under rootA resumed after RootCAs became {rootB}")
	}
}

func TestUTLSResumptionSkipTimeVerify(t *testing.T) {
	t.Run("TLS1.2", func(t *testing.T) { testUTLSResumptionSkipTimeVerify(t, VersionTLS12) })
	t.Run("TLS1.3", func(t *testing.T) { testUTLSResumptionSkipTimeVerify(t, VersionTLS13) })
}

func testUTLSResumptionSkipTimeVerify(t *testing.T, version uint16) {
	now := time.Now()
	root := utlsResumptionRoot(t, now, testECDSAPrivateKey)
	expired := utlsResumptionLeaf(t, root, testECDSAPrivateKey, now.Add(-3*time.Hour), now.Add(-time.Hour))
	server, client := utlsResumptionConfigs(version, now, expired, root)
	client.InsecureSkipTimeVerify = true

	if utlsResumed(t, server, client) {
		t.Fatal("the first handshake resumed")
	}
	// The full handshake accepted the expired chain at the leaf's NotAfter:
	// its session resumes under the same rule.
	if !utlsResumed(t, server, client) {
		t.Fatal("the session of an expired chain accepted with InsecureSkipTimeVerify did not resume")
	}
}

// utlsResumptionRoot returns a self-signed CA valid for a day on each side of now.
func utlsResumptionRoot(t *testing.T, now time.Time, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return mustParseCert(t, der)
}

// utlsResumptionLeaf returns an example.com certificate for testECDSAPrivateKey
// issued by root.
func utlsResumptionLeaf(t *testing.T, root *x509.Certificate, rootKey crypto.Signer, notBefore, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &testECDSAPrivateKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// utlsResumptionConfigs returns a server presenting leaf and a client with a
// session cache that trusts root, both at the time now.
func utlsResumptionConfigs(version uint16, now time.Time, leaf []byte, root *x509.Certificate) (server, client *Config) {
	clock := func() time.Time { return now }

	server = testConfig.Clone()
	server.MaxVersion = version
	server.Certificates = []Certificate{{Certificate: [][]byte{leaf}, PrivateKey: testECDSAPrivateKey}}
	server.Time = clock

	client = testConfig.Clone()
	client.MaxVersion = version
	client.ClientSessionCache = NewLRUClientSessionCache(32)
	client.RootCAs = x509.NewCertPool()
	client.RootCAs.AddCert(root)
	client.Time = clock
	client.InsecureSkipVerify = false
	client.ServerName = "example.com"
	return server, client
}

func utlsResumed(t *testing.T, server, client *Config) bool {
	t.Helper()
	_, state, err := testHandshake(t, client, server)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return state.DidResume
}
