package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// EnsureSelfSignedCert loads an existing valid TLS cert/key in <dataDir>/tls/ or generates
// a new ECDSA P-256 self-signed certificate valid for 10 years with local hostname & IP SANs.
func EnsureSelfSignedCert(dataDir string) (certPath, keyPath string, generated bool, err error) {
	tlsDir := filepath.Join(dataDir, "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return "", "", false, fmt.Errorf("create tls dir: %w", err)
	}
	certPath = filepath.Join(tlsDir, "server.crt")
	keyPath = filepath.Join(tlsDir, "server.key")

	if isCertValid(certPath, keyPath) {
		return certPath, keyPath, false, nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", false, fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", false, fmt.Errorf("generate serial: %w", err)
	}

	dnsNames := []string{"localhost"}
	if host, herr := os.Hostname(); herr == nil && host != "" && host != "localhost" {
		dnsNames = append(dnsNames, host)
	}

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seenIP := map[string]struct{}{
		"127.0.0.1": {},
		"::1":       {},
	}
	if addrs, aerr := net.InterfaceAddrs(); aerr == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				ipStr := ipNet.IP.String()
				if _, dup := seenIP[ipStr]; !dup {
					seenIP[ipStr] = struct{}{}
					ips = append(ips, ipNet.IP)
				}
			}
		}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"WebOps"},
			CommonName:   "WebOps Control Plane",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		// 397 days complies with modern Apple/Chrome max trusted leaf certificate lifetime (auto-renews 7 days prior)
		NotAfter:              now.Add(397 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", false, fmt.Errorf("create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", false, fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", "", false, fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", false, fmt.Errorf("write key: %w", err)
	}
	return certPath, keyPath, true, nil
}

func isCertValid(certPath, keyPath string) bool {
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	block, _ := pem.Decode(certBytes)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	// Regenerate if expiring within 7 days
	return time.Now().UTC().Add(7 * 24 * time.Hour).Before(cert.NotAfter)
}
