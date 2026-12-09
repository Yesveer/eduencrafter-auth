// Package security provides password hashing, random tokens, OTP hashing and secret encryption.
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12

func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	return string(b), err
}

func CheckPassword(hash, pw string) bool {
	return hash != "" && bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// ValidatePassword enforces 8+ chars with at least 3 of: upper, lower, digit, symbol.
func ValidatePassword(pw string) error { return ValidatePasswordMin(pw, 8) }

// ValidatePasswordMin is ValidatePassword with a configurable minimum length.
func ValidatePasswordMin(pw string, minLen int) error {
	if minLen < 8 {
		minLen = 8
	}
	if len(pw) < minLen {
		return fmt.Errorf("Password must be at least %d characters", minLen)
	}
	if len(pw) > 128 {
		return errors.New("Password is too long")
	}
	var up, lo, di, sy bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			lo = true
		case unicode.IsDigit(r):
			di = true
		default:
			sy = true
		}
	}
	n := 0
	for _, ok := range []bool{up, lo, di, sy} {
		if ok {
			n++
		}
	}
	if n < 3 {
		return errors.New("Use a mix of uppercase, lowercase, numbers and symbols")
	}
	return nil
}

// RandomToken returns a URL-safe random token with n bytes of entropy.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken hashes session/action tokens before storage.
func HashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

// OTPCode returns a 6-digit numeric code.
func OTPCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// HashOTP binds the code to the identifier and purpose with a server key.
func HashOTP(key []byte, identifier, purpose, code string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(identifier + "|" + purpose + "|" + code))
	return hex.EncodeToString(m.Sum(nil))
}

func EqualHash(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

// TempPassword generates a readable temporary password that satisfies ValidatePassword.
func TempPassword() string {
	const (
		up  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lo  = "abcdefghijkmnpqrstuvwxyz"
		dig = "23456789"
		sym = "@#$%&*!"
	)
	pick := func(set string) byte {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		return set[n.Int64()]
	}
	var sb strings.Builder
	for i := 0; i < 4; i++ {
		sb.WriteByte(pick(up))
		sb.WriteByte(pick(lo))
	}
	sb.WriteByte(pick(sym))
	sb.WriteByte(pick(dig))
	sb.WriteByte(pick(dig))
	return sb.String()
}

// Encrypt seals plaintext with AES-256-GCM; output is base64(nonce|ciphertext).
func Encrypt(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plaintext), nil)), nil
}

func Decrypt(key []byte, enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	return string(pt), err
}
