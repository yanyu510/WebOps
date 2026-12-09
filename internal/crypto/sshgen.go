package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

type GeneratedKeyPair struct {
	KeyType     string
	PrivateKey  string
	PublicKey   string
	Fingerprint string
}

func GenerateSSHKeyPair(keyType, comment string) (*GeneratedKeyPair, error) {
	keyType = strings.ToLower(strings.TrimSpace(keyType))
	if keyType == "" {
		keyType = "ed25519"
	}
	if comment == "" {
		comment = "webops"
	}

	var (
		privPEMBlock *pem.Block
		sshPub       ssh.PublicKey
		err          error
	)

	switch keyType {
	case "ed25519":
		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", genErr)
		}
		privPEMBlock, err = ssh.MarshalPrivateKey(priv, comment)
		if err != nil {
			return nil, fmt.Errorf("marshal ed25519 key: %w", err)
		}
		sshPub, err = ssh.NewPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("derive ed25519 public key: %w", err)
		}
	case "rsa":
		priv, genErr := rsa.GenerateKey(rand.Reader, 4096)
		if genErr != nil {
			return nil, fmt.Errorf("generate rsa key: %w", genErr)
		}
		privPEMBlock, err = ssh.MarshalPrivateKey(priv, comment)
		if err != nil {
			return nil, fmt.Errorf("marshal rsa key: %w", err)
		}
		sshPub, err = ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("derive rsa public key: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported key type: %s (expected ed25519 or rsa)", keyType)
	}

	privPEM := string(pem.EncodeToMemory(privPEMBlock))
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment

	return &GeneratedKeyPair{
		KeyType:     keyType,
		PrivateKey:  privPEM,
		PublicKey:   pubAuth,
		Fingerprint: ssh.FingerprintSHA256(sshPub),
	}, nil
}

func ParsePrivateKeyInfo(privateKeyPEM, passphrase string) (keyType, publicKey, fingerprint string, err error) {
	var signer ssh.Signer
	if passphrase != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKeyPEM), []byte(passphrase))
	} else {
		signer, err = ssh.ParsePrivateKey([]byte(privateKeyPEM))
	}
	if err != nil {
		return "", "", "", fmt.Errorf("invalid SSH private key: %w", err)
	}
	pub := signer.PublicKey()
	kt := pub.Type()
	switch {
	case strings.Contains(kt, "ed25519"):
		keyType = "ed25519"
	case strings.Contains(kt, "rsa"):
		keyType = "rsa"
	case strings.Contains(kt, "ecdsa"):
		keyType = "ecdsa"
	default:
		keyType = kt
	}
	publicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	fingerprint = ssh.FingerprintSHA256(pub)
	return keyType, publicKey, fingerprint, nil
}
