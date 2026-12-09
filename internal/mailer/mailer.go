// Package mailer sends transactional email over SMTP.
// SMTP settings come from the database (Global Settings → Email) and fall back to environment variables.
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/webxterm/eduencrafters-lms/auth/internal/config"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

var ErrNotConfigured = errors.New("email is not configured: add SMTP details in Global Settings")

type SMTPConfig struct {
	Host     string
	Port     int
	Secure   bool
	Username string
	Password string
	From     string
	Source   string // db | env
}

type Mailer struct {
	st  *store.Store
	cfg *config.Config
}

func New(st *store.Store, cfg *config.Config) *Mailer { return &Mailer{st: st, cfg: cfg} }

// Resolve returns the active SMTP configuration, or nil when none is set.
func (m *Mailer) Resolve(ctx context.Context) (*SMTPConfig, error) {
	s, err := store.FindOne[store.SMTPSettings](ctx, m.st.Settings, map[string]any{"_id": "smtp"})
	if err == nil && s.Host != "" {
		pw := ""
		if s.PasswordEncrypted != "" {
			if pw, err = security.Decrypt(m.cfg.EncryptionKey, s.PasswordEncrypted); err != nil {
				return nil, fmt.Errorf("decrypt smtp password: %w", err)
			}
		}
		return &SMTPConfig{s.Host, s.Port, s.Secure, s.Username, pw, s.From, "db"}, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if m.cfg.SMTPHost != "" {
		from := m.cfg.SMTPFrom
		if from == "" {
			from = m.cfg.SMTPUser
		}
		return &SMTPConfig{m.cfg.SMTPHost, m.cfg.SMTPPort, m.cfg.SMTPSecure, m.cfg.SMTPUser, m.cfg.SMTPPass, from, "env"}, nil
	}
	return nil, nil
}

type Message struct {
	To      string
	ToName  string
	Subject string
	HTML    string
	Text    string
}

// Send delivers a message. With no SMTP configured and DEV_LOG_OTP=true it logs the message instead.
func (m *Mailer) Send(ctx context.Context, msg Message) error {
	sc, err := m.Resolve(ctx)
	if err != nil {
		return err
	}
	if sc == nil {
		if m.cfg.DevLogOTP {
			slog.Warn("Dev mode: email not sent, SMTP is off", "to", msg.To, "subject", msg.Subject, "body", msg.Text)
			return nil
		}
		return ErrNotConfigured
	}
	return SendWith(sc, msg)
}

// SendWith delivers a message using explicit settings (also used by the "send test email" action).
func SendWith(sc *SMTPConfig, msg Message) error {
	from, err := mail.ParseAddress(sc.From)
	if err != nil {
		from = &mail.Address{Address: sc.From}
	}
	to := mail.Address{Name: msg.ToName, Address: msg.To}
	boundary := "ee-" + security.RandomToken(12)
	var b strings.Builder
	hdr := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	hdr("From", from.String())
	hdr("To", to.String())
	hdr("Subject", mime.QEncoding.Encode("utf-8", msg.Subject))
	hdr("Date", time.Now().Format(time.RFC1123Z))
	hdr("Message-ID", fmt.Sprintf("<%s@eduencrafters>", security.RandomToken(16)))
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n--" + boundary + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + msg.Text + "\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + msg.HTML + "\r\n")
	b.WriteString("--" + boundary + "--\r\n")

	addr := net.JoinHostPort(sc.Host, fmt.Sprint(sc.Port))
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if sc.Secure {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: sc.Host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect to %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, sc.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	if !sc.Secure {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: sc.Host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("starttls: %w", err)
			}
		}
	}
	if sc.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", sc.Username, sc.Password, sc.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(msg.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(b.String())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

/* ---------------- templates ---------------- */

func layout(title, bodyHTML string) string {
	return `<!doctype html><html><body style="margin:0;background:#f5f8fd;font-family:Arial,Helvetica,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:24px 12px"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;background:#fff;border-radius:16px;overflow:hidden;border:1px solid #e6ebf3">
<tr><td style="background:linear-gradient(110deg,#0a63d4,#0ea5e9);padding:20px 24px;color:#fff">
<div style="font-size:20px;font-weight:800">Edu<span style="color:#ffd3b3">Encrafters</span> Portal</div>
<div style="font-size:14px;margin-top:4px;opacity:.95">` + html.EscapeString(title) + `</div></td></tr>
<tr><td style="padding:24px;color:#0b1730;font-size:14px;line-height:1.6">` + bodyHTML + `</td></tr>
<tr><td style="padding:0 24px 22px;color:#55627a;font-size:12px">This is an automated message from EduEncrafters. If you didn't expect it, you can ignore it.</td></tr>
</table></td></tr></table></body></html>`
}

func button(href, label string) string {
	return `<p style="margin:22px 0"><a href="` + html.EscapeString(href) + `" style="background:#ea580c;color:#fff;text-decoration:none;font-weight:700;padding:12px 22px;border-radius:999px;display:inline-block">` + html.EscapeString(label) + `</a></p>`
}

var purposeText = map[string]string{
	"login":  "sign in to your account",
	"signup": "verify your email and activate your account",
	"reset":  "reset your password",
}

func OTPEmail(to, name, purpose, code string, ttl time.Duration) Message {
	why := purposeText[purpose]
	body := `<p>Hi ` + html.EscapeString(name) + `,</p><p>Use this code to ` + why + `:</p>
<p style="font-size:32px;font-weight:800;letter-spacing:8px;color:#0a63d4;margin:18px 0">` + code + `</p>
<p>The code expires in ` + fmt.Sprint(int(ttl.Minutes())) + ` minutes. Never share it with anyone.</p>`
	return Message{
		To: to, ToName: name,
		Subject: fmt.Sprintf("%s is your EduEncrafters code", code),
		HTML:    layout("Your verification code", body),
		Text:    fmt.Sprintf("Hi %s,\n\nUse this code to %s: %s\nIt expires in %d minutes.\n", name, why, code, int(ttl.Minutes())),
	}
}

func WelcomeEmail(to, name, orgName, tempPassword, loginURL string) Message {
	body := `<p>Hi ` + html.EscapeString(name) + `,</p><p>An account has been created for you in <b>` + html.EscapeString(orgName) + `</b> on the EduEncrafters Portal.</p>
<table style="border:1px solid #e6ebf3;border-radius:12px;padding:12px 16px;margin:12px 0"><tr><td style="color:#55627a;padding:4px 16px 4px 0">Email</td><td><b>` + html.EscapeString(to) + `</b></td></tr>
<tr><td style="color:#55627a;padding:4px 16px 4px 0">Temporary password</td><td><b style="font-family:monospace;font-size:15px">` + html.EscapeString(tempPassword) + `</b></td></tr></table>
<p>You'll be asked to verify a one-time code and set your own password the first time you log in.</p>` + button(loginURL, "Log in to the portal")
	return Message{
		To: to, ToName: name,
		Subject: "Your EduEncrafters Portal account",
		HTML:    layout("Welcome to "+orgName, body),
		Text:    fmt.Sprintf("Hi %s,\n\nAn account has been created for you in %s.\nEmail: %s\nTemporary password: %s\n\nLog in at %s — you'll set your own password on first login.\n", name, orgName, to, tempPassword, loginURL),
	}
}

func AddedToOrgEmail(to, name, orgName, roleNames, loginURL string) Message {
	body := `<p>Hi ` + html.EscapeString(name) + `,</p><p>You've been added to <b>` + html.EscapeString(orgName) + `</b> as <b>` + html.EscapeString(roleNames) + `</b>.</p>
<p>Log in with your existing account and choose <b>` + html.EscapeString(orgName) + `</b> from the organization switcher.</p>` + button(loginURL, "Open the portal")
	return Message{
		To: to, ToName: name,
		Subject: "You've been added to " + orgName,
		HTML:    layout("New organization access", body),
		Text:    fmt.Sprintf("Hi %s,\n\nYou've been added to %s as %s. Log in at %s and switch to this organization.\n", name, orgName, roleNames, loginURL),
	}
}

func PasswordResetByAdminEmail(to, name, tempPassword, loginURL string) Message {
	body := `<p>Hi ` + html.EscapeString(name) + `,</p><p>An administrator has reset your password. Your new temporary password is:</p>
<p style="font-family:monospace;font-size:18px;font-weight:700">` + html.EscapeString(tempPassword) + `</p><p>You'll be asked to set a new password when you log in.</p>` + button(loginURL, "Log in")
	return Message{
		To: to, ToName: name,
		Subject: "Your EduEncrafters password was reset",
		HTML:    layout("Password reset", body),
		Text:    fmt.Sprintf("Hi %s,\n\nAn administrator reset your password. Temporary password: %s\nLog in at %s and set a new password.\n", name, tempPassword, loginURL),
	}
}

func TestEmail(to string) Message {
	return Message{
		To:      to,
		Subject: "EduEncrafters Portal: SMTP test",
		HTML:    layout("SMTP is working", "<p>Your SMTP settings are working. Emails such as OTP codes and welcome messages will be delivered from this account.</p>"),
		Text:    "Your SMTP settings are working.",
	}
}
