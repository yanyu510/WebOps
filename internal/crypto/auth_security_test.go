package crypto

import (
	"strings"
	"testing"
	"time"
)

func TestValidatePasswordStrength(t *testing.T) {
	cases := []struct {
		pass string
		user string
		want PasswordIssue
	}{
		{"Ab1!short", "admin", PasswordTooShort},
		{"abcdefghij", "admin", PasswordTooWeak},
		{"ABCDEFGHIJ", "admin", PasswordTooWeak},
		{"1234567890", "admin", PasswordTooWeak},
		{"Abcdefghij", "admin", PasswordTooWeak}, // only 2 classes
		{"AdminPass99!", "admin", PasswordContainsUser},
		{"Password123", "ops", PasswordCommonWeak},
		{"WebOps@2026!", "alice", PasswordOK},
		{"Str0ngPass!", "ops", PasswordOK},      // 4 classes, 11 chars
		{"MyCluster2026", "admin", PasswordOK},  // 3 classes (upper, lower, digit), 13 chars
		{"my_cluster!2", "admin", PasswordOK},   // 3 classes (lower, symbol, digit), 12 chars
		{strings.Repeat("Aa1!", 19), "admin", PasswordTooLong}, // 76 bytes > 72-byte bcrypt limit
	}
	for _, tc := range cases {
		if got := ValidatePasswordStrength(tc.pass, tc.user); got != tc.want {
			t.Errorf("ValidatePasswordStrength(%q, %q) = %q, want %q", tc.pass, tc.user, got, tc.want)
		}
	}
}

func TestTOTPRFC6238AndRecoveryCodes(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 secret = "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code59, err := GenerateTOTPCode(secret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if code59 != "287082" {
		t.Fatalf("RFC 6238 t=59 expected 287082, got %s", code59)
	}
	code111, err := GenerateTOTPCode(secret, time.Unix(1111111109, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if code111 != "081804" {
		t.Fatalf("RFC 6238 t=1111111109 expected 081804, got %s", code111)
	}

	// Skew tolerance ±30s
	step, ok := VerifyTOTPCode(secret, "287082", time.Unix(70, 0).UTC())
	if !ok || step != 1 {
		t.Fatalf("expected valid TOTP at +11s skew with step=1, got ok=%v step=%d", ok, step)
	}
	if _, ok := VerifyTOTPCode(secret, "287082", time.Unix(120, 0).UTC()); ok {
		t.Fatal("expected expired TOTP outside ±1 step to fail")
	}

	// Random secret + otpauth URI + QR SVG
	randSec, err := GenerateTOTPSecret()
	if err != nil || len(randSec) != 32 {
		t.Fatalf("GenerateTOTPSecret failed: len=%d err=%v", len(randSec), err)
	}
	uri := BuildOTPAuthURI("WebOps", "alice", randSec)
	if !strings.HasPrefix(uri, "otpauth://totp/WebOps:alice?") || !strings.Contains(uri, "secret="+randSec) {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}

	// Recovery codes
	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	rem, ok := ConsumeRecoveryCode(strings.ToLower(strings.ReplaceAll(plain[2], "-", " ")), hashes)
	if !ok || len(rem) != 7 {
		t.Fatalf("expected recovery code consumption to succeed with 7 remaining, got ok=%v len=%d", ok, len(rem))
	}
	if _, ok := ConsumeRecoveryCode(plain[2], rem); ok {
		t.Fatal("reusing consumed recovery code must fail")
	}
}

func TestQRCodeEncoderAndSVG(t *testing.T) {
	// Test V1 (short), V6 (typical otpauth URI), and V7+ (long URI with version info bits)
	inputs := []string{
		"HELLO",
		BuildOTPAuthURI("WebOps", "admin", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
		BuildOTPAuthURI("WebOps-Cluster-Production", "administrator.very.long.account@example.com", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
	}
	for _, txt := range inputs {
		m, err := EncodeQRMatrix(txt)
		if err != nil {
			t.Fatalf("EncodeQRMatrix(%q): %v", txt, err)
		}
		n := len(m)
		if n < 21 || (n-21)%4 != 0 {
			t.Fatalf("unexpected QR matrix size %d", n)
		}
		// Verify finder centers and dark module
		if !m[3][3] || !m[3][n-4] || !m[n-4][3] || !m[n-8][8] {
			t.Fatalf("missing finder/dark module in QR size %d", n)
		}
		svg, err := RenderQRSVG(txt)
		if err != nil {
			t.Fatalf("RenderQRSVG: %v", err)
		}
		if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
			t.Fatalf("invalid SVG output for %q", txt)
		}
	}
}
