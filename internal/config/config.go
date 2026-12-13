// Package config loads service configuration from environment variables (and an optional .env file).
package config

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Env       string // development | production (informational, shown at startup)
	LogFormat string // text (default) | json
	LogLevel  string // debug | info | warn | error

	Port     string
	AppURL   string // portal frontend URL, used in email links
	MongoURI string
	MongoDB  string

	AllowedOrigins []string
	CookieName     string
	CookieDomain   string
	CookieSecure   bool
	SessionTTL     time.Duration

	SuperAdminEmail    string
	SuperAdminPassword string
	SuperAdminName     string

	// 32-byte key for encrypting stored secrets (SMTP password) and hashing OTPs.
	EncryptionKey []byte

	OTPTTL    time.Duration
	DevLogOTP bool // log OTP codes when no SMTP is configured (development only)

	// Optional SMTP fallback used until SMTP is configured from Global Settings → Email (SMTP).
	SMTPHost   string
	SMTPPort   int
	SMTPSecure bool
	SMTPUser   string
	SMTPPass   string
	SMTPFrom   string

	// Optional: send activity and security events to the log-manager.
	LogManagerURL string
	LogIngestKey  string
}

// LoadDotEnv reads KEY=VALUE lines from path into the process environment without overriding existing variables.
func LoadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, exists := os.LookupEnv(k); !exists {
			os.Setenv(k, v)
		}
	}
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v := strings.ToLower(env(k, ""))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes"
}

func envDur(k string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(env(k, "")); err == nil {
		return d
	}
	return def
}

func decodeKey(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("ENCRYPTION_KEY must be 32 bytes, hex (64 chars) or base64 encoded")
}

func Load() (*Config, error) {
	c := &Config{
		Env:                env("APP_ENV", "development"),
		LogFormat:          env("LOG_FORMAT", "text"),
		LogLevel:           env("LOG_LEVEL", "info"),
		Port:               env("PORT", "8080"),
		AppURL:             strings.TrimRight(env("APP_URL", "http://localhost:3002"), "/"),
		MongoURI:           env("MONGO_URI", ""),
		MongoDB:            env("MONGO_DB", "lms-portal"),
		CookieName:         env("COOKIE_NAME", "ee_session"),
		CookieDomain:       env("COOKIE_DOMAIN", ""),
		CookieSecure:       envBool("COOKIE_SECURE", false),
		SessionTTL:         envDur("SESSION_TTL", 7*24*time.Hour),
		SuperAdminEmail:    strings.ToLower(env("SUPERADMIN_EMAIL", "")),
		SuperAdminPassword: env("SUPERADMIN_PASSWORD", ""),
		SuperAdminName:     env("SUPERADMIN_NAME", "Super Administrator"),
		OTPTTL:             envDur("OTP_TTL", 10*time.Minute),
		DevLogOTP:          envBool("DEV_LOG_OTP", false),
		SMTPHost:           env("SMTP_HOST", ""),
		SMTPUser:           env("SMTP_USER", ""),
		SMTPPass:           env("SMTP_PASS", ""),
		SMTPFrom:           env("SMTP_FROM", ""),
	}
	c.SMTPPort, _ = strconv.Atoi(env("SMTP_PORT", "587"))
	c.SMTPSecure = envBool("SMTP_SECURE", c.SMTPPort == 465)
	for _, o := range strings.Split(env("ALLOWED_ORIGINS", "http://localhost:3002,http://localhost:3001"), ",") {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			c.AllowedOrigins = append(c.AllowedOrigins, o)
		}
	}

	if c.MongoURI == "" {
		return nil, errors.New("MONGO_URI is required")
	}
	if c.SuperAdminEmail == "" || len(c.SuperAdminPassword) < 8 {
		return nil, errors.New("SUPERADMIN_EMAIL and SUPERADMIN_PASSWORD (8+ chars) are required")
	}
	key, err := decodeKey(env("ENCRYPTION_KEY", ""))
	if err != nil {
		return nil, fmt.Errorf("%w (generate one with: openssl rand -hex 32)", err)
	}
	c.EncryptionKey = key

	c.LogManagerURL = strings.TrimRight(env("LOG_MANAGER_URL", ""), "/")
	c.LogIngestKey = env("LOG_INGEST_KEY", "")
	if c.LogManagerURL != "" {
		if !strings.HasPrefix(c.LogManagerURL, "http://") && !strings.HasPrefix(c.LogManagerURL, "https://") {
			return nil, fmt.Errorf("LOG_MANAGER_URL must be an http(s) URL, got %q", c.LogManagerURL)
		}
		if len(c.LogIngestKey) < 32 {
			return nil, errors.New("LOG_INGEST_KEY must be set (at least 32 characters, the log-manager's INGEST_KEY) when LOG_MANAGER_URL is set")
		}
	}
	return c, nil
}
