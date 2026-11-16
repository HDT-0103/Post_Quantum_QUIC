// Package certgen builds a 3-level ECDSA P-256 PKI (root -> intermediate -> leaf)
// whose leaf certificate carries a non-critical extension filled with N padding
// bytes. Varying N lets the experiment sweep the size of the Certificate message
// the server must send, independent of the signature algorithm (the same idea
// Cloudflare used to size post-quantum signatures on TLS/TCP).
package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// PaddingOID lives under PEN 32473, which RFC 5612 reserves for documentation
// and examples, so it can never collide with a real extension.
var PaddingOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1, 1}

// ServerName is the SAN the client verifies against.
const ServerName = "server.pqquic.test"

// Sizes reports the DER sizes of the generated certificates and the size of the
// TLS 1.3 Certificate handshake message carrying leaf + intermediate.
type Sizes struct {
	PadBytes          int `json:"pad_bytes"`
	RootDER           int `json:"root_der"`
	IntermediateDER   int `json:"intermediate_der"`
	LeafDER           int `json:"leaf_der"`
	ChainDER          int `json:"chain_der"`            // leaf + intermediate
	CertificateMsg    int `json:"certificate_msg"`      // TLS 1.3 Certificate message incl. 4-byte header
	CertVerifyMsgEst  int `json:"cert_verify_msg_est"`  // ECDSA P-256 CertificateVerify, approx.
	AuthBytesEst      int `json:"auth_bytes_est"`       // Certificate + CertificateVerify
}

// CertificateMsgSize returns the size of a TLS 1.3 Certificate message
// (RFC 8446 §4.4.2) with an empty request context and no per-entry extensions.
func CertificateMsgSize(ders ...int) int {
	n := 4 + 1 + 3 // handshake header, context length, certificate_list length
	for _, d := range ders {
		n += 3 + d + 2 // cert_data length, cert_data, extensions length
	}
	return n
}

type node struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func newKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
}

func issue(tmpl *x509.Certificate, parent *node) (*node, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber = sn
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &node{cert: cert, der: der, key: key}, nil
}

// Generate writes root.pem, chain.pem (leaf then intermediate), leaf.key and
// sizes.json into dir, with padBytes of padding in the leaf.
func Generate(dir string, padBytes int) (*Sizes, error) {
	if padBytes < 0 {
		return nil, fmt.Errorf("padBytes must be >= 0")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	now := time.Now().Add(-time.Hour)
	notAfter := now.Add(365 * 24 * time.Hour)

	root, err := issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "PQQUIC Test Root"},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("root: %w", err)
	}
	inter, err := issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "PQQUIC Test Intermediate"},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}, root)
	if err != nil {
		return nil, fmt.Errorf("intermediate: %w", err)
	}
	leafTmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: ServerName},
		NotBefore:   now,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{ServerName, "localhost"},
		IPAddresses: []net.IP{net.ParseIP("10.10.0.2"), net.ParseIP("127.0.0.1")},
	}
	if padBytes > 0 {
		val, err := asn1.Marshal(make([]byte, padBytes)) // OCTET STRING of zeros
		if err != nil {
			return nil, err
		}
		leafTmpl.ExtraExtensions = []pkix.Extension{{Id: PaddingOID, Critical: false, Value: val}}
	}
	leaf, err := issue(leafTmpl, inter)
	if err != nil {
		return nil, fmt.Errorf("leaf: %w", err)
	}

	// Sanity check: the chain must verify with the padding extension present.
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.cert)
	inters.AddCert(inter.cert)
	if _, err := leaf.cert.Verify(x509.VerifyOptions{DNSName: ServerName, Roots: roots, Intermediates: inters}); err != nil {
		return nil, fmt.Errorf("generated chain does not verify: %w", err)
	}

	if err := writePEM(filepath.Join(dir, "root.pem"), "CERTIFICATE", root.der); err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(dir, "chain.pem"), "CERTIFICATE", leaf.der, inter.der); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf.key)
	if err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(dir, "leaf.key"), "PRIVATE KEY", keyDER); err != nil {
		return nil, err
	}

	// CertificateVerify: 4 header + 2 scheme + 2 length + DER ECDSA sig (~70-72).
	const cvEst = 4 + 2 + 2 + 71
	certMsg := CertificateMsgSize(len(leaf.der), len(inter.der))
	return &Sizes{
		PadBytes:         padBytes,
		RootDER:          len(root.der),
		IntermediateDER:  len(inter.der),
		LeafDER:          len(leaf.der),
		ChainDER:         len(leaf.der) + len(inter.der),
		CertificateMsg:   certMsg,
		CertVerifyMsgEst: cvEst,
		AuthBytesEst:     certMsg + cvEst,
	}, nil
}

func writePEM(path, typ string, blocks ...[]byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, b := range blocks {
		if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: b}); err != nil {
			return err
		}
	}
	return nil
}
