package crypto

import (
	"strings"
	"unicode"
)

const (
	MinPasswordLength = 10
	MaxPasswordBytes  = 72 // bcrypt hard byte limit
)

// PasswordIssue identifies why a password failed policy validation.
type PasswordIssue string

const (
	PasswordOK            PasswordIssue = ""
	PasswordTooShort      PasswordIssue = "too_short"
	PasswordTooLong       PasswordIssue = "too_long"
	PasswordTooWeak       PasswordIssue = "too_weak"
	PasswordContainsUser  PasswordIssue = "contains_username"
	PasswordCommonWeak    PasswordIssue = "common_weak"
)

var commonWeakPasswords = map[string]struct{}{
	"password123":  {},
	"password1234": {},
	"password!23":  {},
	"p@ssw0rd123":  {},
	"p@ssword123":  {},
	"admin12345":   {},
	"admin123456":  {},
	"admin@1234":   {},
	"admin!1234":   {},
	"root123456":   {},
	"webops1234":   {},
	"webops@123":   {},
	"1234567890":   {},
	"1234567890a":  {},
	"qwerty1234":   {},
	"qwerty12345":  {},
	"abc1234567":   {},
	"letmein123":   {},
	"welcome123":   {},
	"changeme12":   {},
	"changeme123":  {},
}

// ValidatePasswordStrength enforces the WebOps strong password policy:
//   - At least 10 characters (and at most 128)
//   - At least 3 of 4 character classes: uppercase, lowercase, digit, symbol
//   - Must not contain the username (case-insensitive, when username len >= 3)
//   - Must not match common breached/weak passwords
func ValidatePasswordStrength(password, username string) PasswordIssue {
	runes := []rune(password)
	if len(runes) < MinPasswordLength {
		return PasswordTooShort
	}
	if len(password) > MaxPasswordBytes {
		return PasswordTooLong
	}

	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range runes {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}
	if classes < 3 {
		return PasswordTooWeak
	}

	lowerPass := strings.ToLower(password)
	lowerUser := strings.ToLower(strings.TrimSpace(username))
	if len(lowerUser) >= 3 && strings.Contains(lowerPass, lowerUser) {
		return PasswordContainsUser
	}

	if _, bad := commonWeakPasswords[lowerPass]; bad {
		return PasswordCommonWeak
	}
	return PasswordOK
}
