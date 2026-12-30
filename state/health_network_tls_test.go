package state

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type healthTestIdentity struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func issueHealthIdentity(t *testing.T, issuer *healthTestIdentity, name string) *healthTestIdentity {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(pub[:16]), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if issuer == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		issuer = &healthTestIdentity{cert: template, key: key}
	} else if name == "service.test" {
		template.DNSNames = []string{name}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, pub, issuer.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &healthTestIdentity{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (id *healthTestIdentity) write(t *testing.T, dir string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(id.key)
	require.NoError(t, err)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "client.key"), key, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "client.crt"), id.pem, 0o600))
}

func healthTLSServer(t *testing.T, ca *healthTestIdentity, mutual bool) *httptest.Server {
	t.Helper()
	server := issueHealthIdentity(t, ca, "service.test")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mutual {
			_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{server.cert.Raw}, PrivateKey: server.key}}}
	if mutual {
		srv.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		srv.TLS.ClientCAs = x509.NewCertPool()
		srv.TLS.ClientCAs.AddCert(ca.cert)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestNetworkVerifiedTLS(t *testing.T) {
	ca := issueHealthIdentity(t, nil, "trusted")
	otherCA := issueHealthIdentity(t, nil, "unrelated")
	srv := healthTLSServer(t, ca, false)
	for _, kind := range []string{"tcp", "http"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ca.pem")
			spec := networkHTTPSpec(srv.URL)
			spec.Type, spec.Address = kind, strings.TrimPrefix(srv.URL, "https://")
			spec.TLS = &HealthTLS{CAFile: path, ServerName: "service.test"}
			p := newNetworkProbe(spec, nil)
			defer p.close()
			checkNetwork(t, p, "tls_error")
			for _, tc := range []struct {
				pem    []byte
				reason string
			}{
				{ca.pem, ""}, {otherCA.pem, "tls_error"},
				{[]byte("malformed"), "tls_error"}, {ca.pem, ""},
			} {
				require.NoError(t, os.WriteFile(path+".next", tc.pem, 0o600))
				require.NoError(t, os.Rename(path+".next", path))
				checkNetwork(t, p, tc.reason)
			}
			spec.TLS = &HealthTLS{CAFile: path, ServerName: "wrong.test"}
			wrong := newNetworkProbe(spec, nil)
			defer wrong.close()
			checkNetwork(t, wrong, "tls_error")
		})
	}
}

func TestNetworkMutualTLSRotation(t *testing.T) {
	ca := issueHealthIdentity(t, nil, "trusted")
	srv := healthTLSServer(t, ca, true)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caFile, ca.pem, 0o600))
	first := issueHealthIdentity(t, ca, "first")
	second := issueHealthIdentity(t, ca, "second")
	first.write(t, dir)
	spec := networkHTTPSpec(srv.URL)
	spec.TLS = &HealthTLS{CAFile: caFile, ServerName: "service.test"}
	anonymous := newNetworkProbe(spec, nil)
	defer anonymous.close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	metric, reason := anonymous.check(ctx)
	require.Equal(t, uint32(INF), metric)
	require.NotEmpty(t, reason)
	require.NoError(t, ctx.Err())

	spec.TLS = &HealthTLS{
		CAFile: caFile, ServerName: "service.test",
		CertFile: filepath.Join(dir, "client.crt"), KeyFile: filepath.Join(dir, "client.key"),
	}
	spec.ExpectedBody = new("first")
	p := newNetworkProbe(spec, nil)
	defer p.close()
	checkNetwork(t, p, "")
	checkNetwork(t, p, "")
	// Atomic replacement with the wrong key must fail even with a warm pool.
	require.NoError(t, os.WriteFile(spec.TLS.CertFile+".next", second.pem, 0o600))
	require.NoError(t, os.Rename(spec.TLS.CertFile+".next", spec.TLS.CertFile))
	checkNetwork(t, p, "tls_error")
	first.write(t, dir)
	checkNetwork(t, p, "")
	if runtime.GOOS == "windows" {
		return // Directory symlinks require privileges on Windows.
	}
	// Switch a projected directory while a valid identity is still pooled.
	link := filepath.Join(dir, "current")
	require.NoError(t, os.Symlink(dir, link))
	spec.TLS = &HealthTLS{CAFile: caFile, ServerName: "service.test",
		CertFile: filepath.Join(link, "client.crt"), KeyFile: filepath.Join(link, "client.key")}
	projected := newNetworkProbe(spec, nil)
	defer projected.close()
	checkNetwork(t, projected, "")
	next := t.TempDir()
	second.write(t, next)
	require.NoError(t, os.Symlink(next, link+".next"))
	require.NoError(t, os.Rename(link+".next", link))
	checkNetwork(t, projected, "body_mismatch")
	spec.ExpectedBody = new("second")
	fresh := newNetworkProbe(spec, nil)
	defer fresh.close()
	checkNetwork(t, fresh, "")
}
