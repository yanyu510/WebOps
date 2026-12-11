package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	TOTPPeriodSeconds = 30
	TOTPDigits        = 6
	TOTPSecretBytes   = 20
	RecoveryCodeCount = 8
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret returns a cryptographically random 160-bit Base32 secret (no padding).
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32NoPad.EncodeToString(buf), nil
}

// BuildOTPAuthURI builds a standard RFC 6238 otpauth:// URI for authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = "WebOps"
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(strings.TrimSpace(account))
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateTOTPCode computes the 6-digit RFC 6238 TOTP code for a given time.
func GenerateTOTPCode(secret string, t time.Time) (string, error) {
	return generateTOTPForStep(secret, t.UTC().Unix()/TOTPPeriodSeconds)
}

func generateTOTPForStep(secret string, step int64) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	clean = strings.TrimRight(clean, "=")
	key, err := base32NoPad.DecodeString(clean)
	if err != nil || len(key) < 10 {
		return "", fmt.Errorf("invalid TOTP secret")
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := binCode % 1000000
	return fmt.Sprintf("%06d", otp), nil
}

// NormalizeTOTPInput strips spaces and dashes from a user-supplied code.
func NormalizeTOTPInput(code string) string {
	code = strings.TrimSpace(code)
	code = strings.ReplaceAll(code, " ", "")
	code = strings.ReplaceAll(code, "-", "")
	return code
}

// VerifyTOTPCode verifies a 6-digit TOTP code allowing ±1 time step (±30s) for clock skew.
// Returns the matched step number so callers can reject replayed codes on the same or older step.
func VerifyTOTPCode(secret, code string, now time.Time) (int64, bool) {
	clean := NormalizeTOTPInput(code)
	if len(clean) != TOTPDigits {
		return 0, false
	}
	for _, r := range clean {
		if r < '0' || r > '9' {
			return 0, false
		}
	}

	baseStep := now.UTC().Unix() / TOTPPeriodSeconds
	for _, delta := range []int64{0, -1, 1} {
		step := baseStep + delta
		expected, err := generateTOTPForStep(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(clean), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// unambiguous alphabet (no 0/O/1/I/L) for human-readable recovery codes
const recoveryAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// GenerateRecoveryCodes generates count human-friendly single-use recovery codes (XXXX-XXXX)
// and their SHA-256 hex hashes for safe storage.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	buf := make([]byte, 8)
	for i := 0; i < count; i++ {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		chars := make([]byte, 8)
		for j := 0; j < 8; j++ {
			chars[j] = recoveryAlphabet[int(buf[j])%len(recoveryAlphabet)]
		}
		code := string(chars[:4]) + "-" + string(chars[4:])
		plain = append(plain, code)
		hashes = append(hashes, hashRecoveryCode(code))
	}
	return plain, hashes, nil
}

func hashRecoveryCode(code string) string {
	norm := strings.ToUpper(NormalizeTOTPInput(code))
	sum := sha256.Sum256([]byte("webops-recovery:" + norm))
	return hex.EncodeToString(sum[:])
}

// ConsumeRecoveryCode checks input against stored recovery code hashes in constant time.
// If matched, it returns the remaining hashes (with the matched one removed) and ok=true.
func ConsumeRecoveryCode(input string, storedHashes []string) ([]string, bool) {
	norm := strings.ToUpper(NormalizeTOTPInput(input))
	if len(norm) < 6 || len(storedHashes) == 0 {
		return storedHashes, false
	}
	target := []byte(hashRecoveryCode(norm))
	matchIdx := -1
	for i, h := range storedHashes {
		if len(h) == len(target) && subtle.ConstantTimeCompare([]byte(h), target) == 1 {
			matchIdx = i
		}
	}
	if matchIdx < 0 {
		return storedHashes, false
	}
	remaining := make([]string, 0, len(storedHashes)-1)
	remaining = append(remaining, storedHashes[:matchIdx]...)
	remaining = append(remaining, storedHashes[matchIdx+1:]...)
	return remaining, true
}
