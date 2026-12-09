package server

import (
	"net/http"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/mailer"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
)

// GET /admin/settings/smtp — never returns the password.
func (s *Server) handleGetSMTP(w http.ResponseWriter, r *http.Request, p *principal) {
	sc, err := s.mail.Resolve(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	if sc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false, "source": "none", "devLogOtp": s.cfg.DevLogOTP})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": true, "source": sc.Source, "host": sc.Host, "port": sc.Port, "secure": sc.Secure,
		"username": sc.Username, "from": sc.From, "passwordSet": sc.Password != "", "devLogOtp": s.cfg.DevLogOTP,
	})
}

type smtpInput struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Secure   bool   `json:"secure"`
	Username string `json:"username"`
	Password string `json:"password"` // empty = keep the saved password
	From     string `json:"from"`
}

func (in *smtpInput) validate() (string, string) {
	in.Host = strings.TrimSpace(in.Host)
	in.Username = strings.TrimSpace(in.Username)
	in.From = strings.TrimSpace(in.From)
	switch {
	case in.Host == "":
		return "host", "Enter the SMTP host"
	case in.Port <= 0 || in.Port > 65535:
		return "port", "Enter a valid port (465 or 587)"
	case in.From == "":
		return "from", "Enter the sender address"
	}
	return "", ""
}

// PUT /admin/settings/smtp
func (s *Server) handlePutSMTP(w http.ResponseWriter, r *http.Request, p *principal) {
	var in smtpInput
	if !decode(w, r, &in) {
		return
	}
	if f, m := in.validate(); f != "" {
		writeFieldErr(w, http.StatusBadRequest, f, m)
		return
	}
	ctx := r.Context()
	set := bson.M{"host": in.Host, "port": in.Port, "secure": in.Secure, "username": in.Username, "from": in.From, "updatedBy": p.User.ID, "updatedAt": time.Now().UTC()}
	if in.Password != "" {
		enc, err := security.Encrypt(s.cfg.EncryptionKey, in.Password)
		if err != nil {
			s.internal(w, err)
			return
		}
		set["passwordEncrypted"] = enc
	}
	if _, err := s.st.Settings.UpdateOne(ctx, bson.M{"_id": "smtp"}, bson.M{"$set": set}, options.UpdateOne().SetUpsert(true)); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, nil, "settings.smtp_update", in.Host, in.Username)
	s.handleGetSMTP(w, r, p)
}

// POST /admin/settings/smtp/test { to, settings? } — tests saved settings, or unsaved ones if provided.
func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request, p *principal) {
	var in struct {
		To       string     `json:"to"`
		Settings *smtpInput `json:"settings"`
	}
	if !decode(w, r, &in) {
		return
	}
	to := normalizeIdentifier(in.To)
	if to == "" {
		to = p.User.Email
	}
	if !emailRe.MatchString(to) {
		writeFieldErr(w, http.StatusBadRequest, "to", "Enter a valid email address")
		return
	}
	ctx := r.Context()
	saved, err := s.mail.Resolve(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	var sc *mailer.SMTPConfig
	if in.Settings != nil {
		if f, m := in.Settings.validate(); f != "" {
			writeFieldErr(w, http.StatusBadRequest, f, m)
			return
		}
		pw := in.Settings.Password
		if pw == "" && saved != nil {
			pw = saved.Password
		}
		sc = &mailer.SMTPConfig{Host: in.Settings.Host, Port: in.Settings.Port, Secure: in.Settings.Secure, Username: in.Settings.Username, Password: pw, From: in.Settings.From}
	} else {
		sc = saved
	}
	if sc == nil {
		writeErr(w, http.StatusBadRequest, "Save SMTP settings first")
		return
	}
	if err := mailer.SendWith(sc, mailer.TestEmail(to)); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "Test failed: " + err.Error()})
		return
	}
	s.audit(r, p, nil, "settings.smtp_test", to, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sentTo": to})
}
