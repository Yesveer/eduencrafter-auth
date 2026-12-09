package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/rbac"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

var signupTypes = []string{"student", "college", "corporate"}

/* ---------------- security policy (Global Settings → Security) ---------------- */

func (s *Server) defaultPolicy() store.SecurityPolicy {
	return store.SecurityPolicy{
		SessionHours:      max(1, int(s.cfg.SessionTTL.Hours())),
		OTPMinutes:        max(1, int(s.cfg.OTPTTL.Minutes())),
		MaxFailedLogins:   5,
		LockoutMinutes:    15,
		MinPasswordLength: 8,
		LoginOTP:          true,
	}
}

// policy returns the saved security policy, falling back to defaults from the environment.
func (s *Server) policy(ctx context.Context) store.SecurityPolicy {
	p := s.defaultPolicy()
	if saved, err := store.FindOne[store.SecurityPolicy](ctx, s.st.Settings, bson.M{"_id": "security"}); err == nil {
		p = *saved
	}
	return p
}

func (s *Server) validatePassword(ctx context.Context, pw string) error {
	return security.ValidatePasswordMin(pw, s.policy(ctx).MinPasswordLength)
}

func (s *Server) handleGetSecurity(w http.ResponseWriter, r *http.Request, p *principal) {
	writeJSON(w, http.StatusOK, map[string]any{"policy": s.policy(r.Context()), "defaults": s.defaultPolicy()})
}

func (s *Server) handlePutSecurity(w http.ResponseWriter, r *http.Request, p *principal) {
	var in store.SecurityPolicy
	if !decode(w, r, &in) {
		return
	}
	checks := []struct {
		field    string
		v, lo, hi int
		msg      string
	}{
		{"sessionHours", in.SessionHours, 1, 720, "Session length must be 1–720 hours"},
		{"otpMinutes", in.OTPMinutes, 2, 30, "Code validity must be 2–30 minutes"},
		{"maxFailedLogins", in.MaxFailedLogins, 3, 20, "Allow 3–20 failed attempts"},
		{"lockoutMinutes", in.LockoutMinutes, 1, 1440, "Lockout must be 1–1440 minutes"},
		{"minPasswordLength", in.MinPasswordLength, 8, 64, "Minimum password length must be 8–64"},
	}
	for _, c := range checks {
		if c.v < c.lo || c.v > c.hi {
			writeFieldErr(w, http.StatusBadRequest, c.field, c.msg)
			return
		}
	}
	ctx := r.Context()
	if _, err := s.st.Settings.ReplaceOne(ctx, bson.M{"_id": "security"}, bson.M{
		"_id": "security", "sessionHours": in.SessionHours, "otpMinutes": in.OTPMinutes, "maxFailedLogins": in.MaxFailedLogins,
		"lockoutMinutes": in.LockoutMinutes, "minPasswordLength": in.MinPasswordLength, "loginOtp": in.LoginOTP,
		"updatedBy": p.User.ID, "updatedAt": time.Now().UTC(),
	}, options.Replace().SetUpsert(true)); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, nil, "settings.security_update", "", "")
	s.handleGetSecurity(w, r, p)
}

/* ---------------- public portal (Portal Settings) ---------------- */

func defaultPortal() store.PortalSettings {
	return store.PortalSettings{AllowSignup: true, SignupTypes: slices.Clone(signupTypes), SignupRole: rbac.RoleLearner}
}

func (s *Server) portal(ctx context.Context) store.PortalSettings {
	p := defaultPortal()
	if saved, err := store.FindOne[store.PortalSettings](ctx, s.st.Settings, bson.M{"_id": "portal"}); err == nil {
		p = *saved
		if p.SignupTypes == nil {
			p.SignupTypes = []string{}
		}
	}
	return p
}

func (s *Server) handleGetPortal(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	pub, err := s.publicOrg(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	members, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"orgId": pub.ID})
	writeJSON(w, http.StatusOK, map[string]any{"portal": s.portal(ctx), "publicOrg": map[string]any{"id": pub.ID.Hex(), "name": pub.Name, "slug": pub.Slug, "members": members}})
}

func (s *Server) handlePutPortal(w http.ResponseWriter, r *http.Request, p *principal) {
	var in store.PortalSettings
	if !decode(w, r, &in) {
		return
	}
	types := []string{}
	for _, t := range in.SignupTypes {
		if slices.Contains(signupTypes, t) && !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	if in.AllowSignup && len(types) == 0 {
		writeFieldErr(w, http.StatusBadRequest, "signupTypes", "Pick at least one account type people can sign up as")
		return
	}
	if in.SignupRole != rbac.RoleLearner && in.SignupRole != rbac.RoleTutor {
		writeFieldErr(w, http.StatusBadRequest, "signupRole", "New sign-ups can join as Learner or Tutor")
		return
	}
	in.SupportEmail = strings.ToLower(strings.TrimSpace(in.SupportEmail))
	if in.SupportEmail != "" && !emailRe.MatchString(in.SupportEmail) {
		writeFieldErr(w, http.StatusBadRequest, "supportEmail", "Enter a valid email address")
		return
	}
	in.SupportPhone = strings.TrimSpace(in.SupportPhone)
	if len(in.SupportPhone) > 20 {
		writeFieldErr(w, http.StatusBadRequest, "supportPhone", "Phone number is too long")
		return
	}
	in.Announcement = strings.TrimSpace(in.Announcement)
	if len(in.Announcement) > 280 {
		writeFieldErr(w, http.StatusBadRequest, "announcement", "Keep the announcement under 280 characters")
		return
	}
	ctx := r.Context()
	if _, err := s.st.Settings.ReplaceOne(ctx, bson.M{"_id": "portal"}, bson.M{
		"_id": "portal", "allowSignup": in.AllowSignup, "signupTypes": types, "signupRole": in.SignupRole,
		"supportEmail": in.SupportEmail, "supportPhone": in.SupportPhone, "announcement": in.Announcement,
		"updatedBy": p.User.ID, "updatedAt": time.Now().UTC(),
	}, options.Replace().SetUpsert(true)); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, nil, "settings.portal_update", "", "")
	s.handleGetPortal(w, r, p)
}

// GET /public/portal — what the sign-in and sign-up screens need. No sign-in required.
func (s *Server) handlePublicPortal(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pt := s.portal(ctx)
	b, err := s.brandingForSlug(ctx, r.URL.Query().Get("org"))
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allowSignup": pt.AllowSignup, "signupTypes": pt.SignupTypes, "supportEmail": pt.SupportEmail,
		"supportPhone": pt.SupportPhone, "announcement": pt.Announcement, "branding": b, "loginOtp": s.policy(ctx).LoginOTP,
	})
}

func (s *Server) publicOrg(ctx context.Context) (*store.Organization, error) {
	o, err := store.FindOne[store.Organization](ctx, s.st.Orgs, bson.M{"type": store.OrgPublic})
	if errors.Is(err, store.ErrNotFound) {
		return nil, errors.New("public organization missing")
	}
	return o, err
}
