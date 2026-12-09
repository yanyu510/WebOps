package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestVaultRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	v, err := NewVault(key)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	secret := "super-secret-ssh-password-!@#"
	enc, err := v.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if enc == secret || enc == "" {
		t.Fatalf("expected encrypted ciphertext, got %q", enc)
	}

	dec, err := v.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec != secret {
		t.Fatalf("expected %q, got %q", secret, dec)
	}

	// Wrong key must fail decryption
	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	v2, _ := NewVault(wrongKey)
	if _, err := v2.Decrypt(enc); err == nil {
		t.Fatalf("expected error decrypting with wrong key")
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("myPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !CheckPassword(h, "myPass123") {
		t.Fatal("expected CheckPassword to succeed")
	}
	if CheckPassword(h, "wrongPass") {
		t.Fatal("expected CheckPassword to fail for wrong password")
	}
}

func TestGenerateAndParseSSHKeyPair(t *testing.T) {
	kp, err := GenerateSSHKeyPair("ed25519", "test@webops")
	if err != nil {
		t.Fatalf("GenerateSSHKeyPair ed25519: %v", err)
	}
	if !strings.HasPrefix(kp.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected public key format: %s", kp.PublicKey)
	}
	if !strings.HasPrefix(kp.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected fingerprint: %s", kp.Fingerprint)
	}

	kt, pub, fp, err := ParsePrivateKeyInfo(kp.PrivateKey, "")
	if err != nil {
		t.Fatalf("ParsePrivateKeyInfo: %v", err)
	}
	if kt != "ed25519" {
		t.Fatalf("expected ed25519, got %s", kt)
	}
	if fp != kp.Fingerprint {
		t.Fatalf("fingerprint mismatch: %s vs %s", fp, kp.Fingerprint)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("unexpected parsed pubkey: %s", pub)
	}
}

func TestEnsureSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, generated, err := EnsureSelfSignedCert(dir)
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}
	if !generated {
		t.Fatal("expected generated=true on first call")
	}
	if certPath == "" || keyPath == "" {
		t.Fatalf("expected non-empty cert/key paths")
	}
	if !isCertValid(certPath, keyPath) {
		t.Fatal("expected newly generated cert to be valid")
	}

	// Second call must reuse existing valid cert
	_, _, generated2, err := EnsureSelfSignedCert(dir)
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert second call: %v", err)
	}
	if generated2 {
		t.Fatal("expected generated=false on second call")
	}
}
