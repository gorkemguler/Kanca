package cert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLeafForDNSName(t *testing.T) {
	a, err := NewEphemeralAuthority()
	if err != nil {
		t.Fatalf("authority: %v", err)
	}
	leaf, err := a.CertForName("example.com:443")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if leaf.Leaf.Subject.CommonName != "example.com" {
		t.Fatalf("cn = %q", leaf.Leaf.Subject.CommonName)
	}
	if err := leaf.Leaf.VerifyHostname("example.com"); err != nil {
		t.Fatalf("verify hostname: %v", err)
	}

	// Leaf must chain to the root.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(a.RootCertPEM()) {
		t.Fatal("append root")
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "example.com"}); err != nil {
		t.Fatalf("chain verify: %v", err)
	}
}

func TestLeafForIP(t *testing.T) {
	a, _ := NewEphemeralAuthority()
	leaf, err := a.CertForName("10.0.0.5")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if len(leaf.Leaf.IPAddresses) != 1 || !leaf.Leaf.IPAddresses[0].Equal(net.ParseIP("10.0.0.5")) {
		t.Fatalf("ip SAN = %v", leaf.Leaf.IPAddresses)
	}
}

func TestLeafCaching(t *testing.T) {
	a, _ := NewEphemeralAuthority()
	c1, _ := a.CertForName("cache.test")
	c2, _ := a.CertForName("cache.test")
	if c1 != c2 {
		t.Fatal("expected cached leaf to be reused")
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	a1, err := NewAuthority(dir)
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	a2, err := NewAuthority(dir)
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if string(a1.RootCertPEM()) != string(a2.RootCertPEM()) {
		t.Fatal("root cert not persisted across loads")
	}
	info, err := os.Stat(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("others may read the key: %v", info.Mode())
	}
}

// A process can outlive the certificates it made.
func TestLeavesAreRenewedBeforeTheyExpire(t *testing.T) {
	a, _ := NewEphemeralAuthority()
	old, _ := a.CertForName("shop.test")
	old.Leaf.NotAfter = time.Now().Add(time.Hour)
	leaf, err := a.CertForName("shop.test")
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(leaf.Leaf.NotAfter); left < 80*24*time.Hour {
		t.Fatalf("the certificate has %v left", left)
	}
	if again, _ := a.CertForName("shop.test"); again != leaf {
		t.Fatal("the new one isn't kept")
	}
}

func TestLeavesTakeUpLimitedRoom(t *testing.T) {
	a, _ := NewEphemeralAuthority()
	for i := range maxLeaves + 10 {
		if _, err := a.CertForName(fmt.Sprintf("h%d.test", i)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(a.cache); n > maxLeaves {
		t.Fatalf("%d certificates are kept", n)
	}
}

func TestUnusableCAIsReplacedButKept(t *testing.T) {
	read := func(path string) string {
		b, _ := os.ReadFile(path)
		return string(b)
	}
	for name, spoil := range map[string]func(cert, key string) error{
		"key of another CA": func(_, key string) error {
			other := t.TempDir()
			if _, err := NewAuthority(other); err != nil {
				return err
			}
			return os.WriteFile(key, []byte(read(filepath.Join(other, "ca-key.pem"))), 0o600)
		},
		"broken certificate": func(cert, _ string) error { return os.WriteFile(cert, []byte("-----BEGIN"), 0o644) },
		"missing key":        func(_, key string) error { return os.Remove(key) },
		"missing cert":       func(cert, _ string) error { return os.Remove(cert) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "ca-cert.pem"), filepath.Join(dir, "ca-key.pem")
			if _, err := NewAuthority(dir); err != nil {
				t.Fatal(err)
			}
			if err := spoil(certPath, keyPath); err != nil {
				t.Fatal(err)
			}
			cert, key := read(certPath), read(keyPath)
			a, err := NewAuthority(dir)
			if err != nil {
				t.Fatal(err)
			}
			verifies(t, a)
			if read(certPath+".old") != cert || read(keyPath+".old") != key {
				t.Fatal("the files that were there are gone")
			}
			if again, err := NewAuthority(dir); err != nil || string(again.RootCertPEM()) != string(a.RootCertPEM()) {
				t.Fatalf("the new CA isn't used the next time: %v", err)
			}
		})
	}
}

func TestUnreadableCAIsLeftAlone(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("nothing is unreadable here")
	}
	dir := t.TempDir()
	if _, err := NewAuthority(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "ca-key.pem")
	if err := os.Chmod(key, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuthority(dir); err == nil {
		t.Fatal("the CA was replaced")
	}
	if _, err := os.Stat(key + ".old"); err == nil {
		t.Fatal("the CA was set aside")
	}
}

// A CA of the user's own is mostly RSA, its key in PKCS #8.
func TestOwnCA(t *testing.T) {
	dir := t.TempDir()
	put := func(notAfter time.Time) string {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Own CA"},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		_ = os.WriteFile(filepath.Join(dir, "ca-cert.pem"), cert, 0o644)
		_ = os.WriteFile(filepath.Join(dir, "ca-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600)
		return string(cert)
	}

	own := put(time.Now().Add(24 * time.Hour))
	a, err := NewAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.RootCertPEM()) != own {
		t.Fatal("the user's own CA isn't used")
	}
	verifies(t, a)

	expired := put(time.Now().Add(-time.Hour))
	if a, err = NewAuthority(dir); err != nil || string(a.RootCertPEM()) == expired {
		t.Fatalf("an expired CA is used: %v", err)
	}
	verifies(t, a)
}

// verifies checks that a's root vouches for the certificates it makes.
func verifies(t *testing.T, a *Authority) {
	t.Helper()
	leaf, err := a.CertForName("shop.test")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.RootCertPEM())
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "shop.test"}); err != nil {
		t.Fatal(err)
	}
}
