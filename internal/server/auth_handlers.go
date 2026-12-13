package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/bootstrap"
	"github.com/webxterm/eduencrafters-lms/auth/internal/logship"
	"github.com/webxterm/eduencrafters-lms/auth/internal/mailer"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

const (
	otpMaxAttempts  = 5
	otpResendAfter  = 30 * time.Second
	actionTokenTTL  = 15 * time.Minute
)

var (
	emailRe = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	phoneRe = regexp.MustCompile(`^[6-9]\d{9}$`)
)

// normalizeIdentifier lower-cases emails and reduces phone numbers to 10 digits.
func normalizeIdentifier(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "@") {
		return strings.ToLower(s)
	}
	d := regexp.MustCompile(`\D`).ReplaceAllString(s, "")
	if len(d) > 10 {
		d = d[len(d)-10:]
	}
	return d
}

func validIdentifier(id string) bool { return emailRe.MatchString(id) || phoneRe.MatchString(id) }

func maskEmail(e string) string {
	at := strings.Index(e, "@")
	if at < 0 {
		return e
	}
	keep := min(2, at)
	return e[:keep] + "••••" + e[at:]
}

// maskIdentifier hides most of an email or phone typed at sign-in, for logs.
func maskIdentifier(id string) string {
	if strings.Contains(id, "@") {
		return maskEmail(id)
	}
	if len(id) > 4 {
		return strings.Repeat("•", len(id)-4) + id[len(id)-4:]
	}
	return "••••"
}

func (s *Server) findUser(ctx context.Context, identifier string) (*store.User, error) {
	if strings.Contains(identifier, "@") {
		return store.FindOne[store.User](ctx, s.st.Users, bson.M{"email": identifier})
	}
	return store.FindOne[store.User](ctx, s.st.Users, bson.M{"phone": identifier})
}

/* ---------------- OTP ---------------- */

type otpSent struct {
	OTPRequired bool   `json:"otpRequired,omitempty"`
	SentTo      string `json:"sentTo"`
	ResendAfter int    `json:"resendAfter"`
}

var (
	errResendTooSoon = errors.New("resend too soon")
	errMailFailed    = errors.New("email delivery failed")
)

// issueOTP replaces any pending code for (identifier, purpose) and emails a new one to the user.
func (s *Server) issueOTP(ctx context.Context, u *store.User, identifier, purpose string) (*otpSent, error) {
	if last, err := store.FindOne[store.OTP](ctx, s.st.OTPs, bson.M{"identifier": identifier, "purpose": purpose}); err == nil {
		if time.Since(last.CreatedAt) < otpResendAfter {
			return nil, errResendTooSoon
		}
	}
	code := security.OTPCode()
	now := time.Now().UTC()
	ttl := time.Duration(s.policy(ctx).OTPMinutes) * time.Minute
	if _, err := s.st.OTPs.DeleteMany(ctx, bson.M{"identifier": identifier, "purpose": purpose}); err != nil {
		return nil, err
	}
	if _, err := s.st.OTPs.InsertOne(ctx, store.OTP{
		Identifier: identifier, Purpose: purpose, CodeHash: security.HashOTP(s.cfg.EncryptionKey, identifier, purpose, code),
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}); err != nil {
		return nil, err
	}
	if err := s.mail.Send(ctx, mailer.OTPEmail(u.Email, u.Name, purpose, code, ttl)); err != nil {
		if errors.Is(err, mailer.ErrNotConfigured) {
			return nil, err
		}
		slog.Warn("OTP email failed", "to", u.Email, "err", err)
		return nil, errMailFailed
	}
	if s.cfg.DevLogOTP {
		slog.Warn("Dev mode: OTP", "identifier", identifier, "purpose", purpose, "code", code)
	}
	return &otpSent{SentTo: maskEmail(u.Email), ResendAfter: int(otpResendAfter.Seconds())}, nil
}

func (s *Server) otpError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errResendTooSoon):
		writeErr(w, http.StatusTooManyRequests, "Please wait a few seconds before requesting another code.")
	case errors.Is(err, errMailFailed):
		writeErr(w, http.StatusBadGateway, "We couldn't send the verification email. Please try again in a minute or contact support.")
	case errors.Is(err, mailer.ErrNotConfigured):
		writeErr(w, http.StatusServiceUnavailable, "We can't send emails right now. Please contact your administrator.")
	default:
		s.internal(w, err)
	}
}

// checkOTP verifies and consumes a code. It returns a user-facing error message on failure.
func (s *Server) checkOTP(ctx context.Context, identifier, purpose, code string) (string, error) {
	o, err := store.FindOne[store.OTP](ctx, s.st.OTPs, bson.M{"identifier": identifier, "purpose": purpose, "expiresAt": bson.M{"$gt": time.Now()}})
	if errors.Is(err, store.ErrNotFound) {
		return "This code has expired. Please request a new one.", nil
	}
	if err != nil {
		return "", err
	}
	if o.Attempts >= otpMaxAttempts {
		_, _ = s.st.OTPs.DeleteOne(ctx, bson.M{"_id": o.ID})
		return "Too many incorrect attempts. Please request a new code.", nil
	}
	if !security.EqualHash(o.CodeHash, security.HashOTP(s.cfg.EncryptionKey, identifier, purpose, strings.TrimSpace(code))) {
		_, _ = s.st.OTPs.UpdateOne(ctx, bson.M{"_id": o.ID}, bson.M{"$inc": bson.M{"attempts": 1}})
		left := otpMaxAttempts - o.Attempts - 1
		if left <= 0 {
			return "Too many incorrect attempts. Please request a new code.", nil
		}
		return fmt.Sprintf("That code is incorrect. %d attempt(s) left.", left), nil
	}
	_, _ = s.st.OTPs.DeleteOne(ctx, bson.M{"_id": o.ID})
	return "", nil
}

/* ---------------- session payload ---------------- */

type roleRef struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
}

type orgRef struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Slug  string    `json:"slug"`
	Type  string    `json:"type"`
	Roles []roleRef `json:"roles"`
}

type sessionPayload struct {
	User              *store.User  `json:"user"`
	IsSuperAdmin      bool         `json:"isSuperAdmin"`
	Orgs              []orgRef     `json:"orgs"`
	ActiveOrg         *orgRef      `json:"activeOrg"`
	Permissions       []string     `json:"permissions"`
	NeedsOrgSelection bool         `json:"needsOrgSelection"`
	Branding          brandingView `json:"branding"`
}

// accessibleOrgs lists active organizations the user is a member of, with their roles in each.
// Super administrators belong to no organization: they manage all of them from the Organization page.
func (s *Server) accessibleOrgs(ctx context.Context, u *store.User) ([]orgRef, error) {
	if u.IsSuperAdmin {
		return []orgRef{}, nil
	}
	ms, err := store.FindAll[store.Membership](ctx, s.st.Memberships, bson.M{"userId": u.ID, "status": "active"})
	if err != nil {
		return nil, err
	}
	ids, roleIDs := []bson.ObjectID{}, []bson.ObjectID{}
	for _, m := range ms {
		ids = append(ids, m.OrgID)
		roleIDs = append(roleIDs, m.RoleIDs...)
	}
	roles, err := store.FindAll[store.Role](ctx, s.st.Roles, bson.M{"_id": bson.M{"$in": roleIDs}})
	if err != nil {
		return nil, err
	}
	roleByID := map[bson.ObjectID]store.Role{}
	for _, r := range roles {
		roleByID[r.ID] = r
	}
	memberRoles := map[bson.ObjectID][]roleRef{}
	for _, m := range ms {
		memberRoles[m.OrgID] = []roleRef{}
		for _, rid := range m.RoleIDs {
			if r, ok := roleByID[rid]; ok {
				memberRoles[m.OrgID] = append(memberRoles[m.OrgID], roleRef{r.ID.Hex(), r.Key, r.Name})
			}
		}
	}
	orgs, err := store.FindAll[store.Organization](ctx, s.st.Orgs, bson.M{"_id": bson.M{"$in": ids}, "status": "active"}, options.Find().SetSort(bson.D{{Key: "type", Value: 1}, {Key: "name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	out := make([]orgRef, 0, len(orgs))
	for _, o := range orgs {
		out = append(out, orgRef{o.ID.Hex(), o.Name, o.Slug, string(o.Type), memberRoles[o.ID]})
	}
	return out, nil
}

func (s *Server) buildPayload(ctx context.Context, u *store.User, sess *store.Session) (*sessionPayload, error) {
	orgs, err := s.accessibleOrgs(ctx, u)
	if err != nil {
		return nil, err
	}
	p := &sessionPayload{User: u, IsSuperAdmin: u.IsSuperAdmin, Orgs: orgs, Permissions: []string{}}
	if u.IsSuperAdmin {
		perms, _ := s.permissionsIn(ctx, u, bson.NilObjectID)
		for k := range perms {
			p.Permissions = append(p.Permissions, k)
		}
		if p.Branding, err = s.resolveBranding(ctx, nil); err != nil {
			return nil, err
		}
		return p, nil
	}
	if sess.ActiveOrgID != nil {
		for i := range orgs {
			if orgs[i].ID == sess.ActiveOrgID.Hex() {
				p.ActiveOrg = &orgs[i]
			}
		}
	}
	if p.ActiveOrg != nil {
		perms, err := s.permissionsIn(ctx, u, *sess.ActiveOrgID)
		if err != nil {
			return nil, err
		}
		for k := range perms {
			p.Permissions = append(p.Permissions, k)
		}
	} else {
		p.NeedsOrgSelection = len(orgs) > 0
	}
	var active *bson.ObjectID
	if p.ActiveOrg != nil {
		active = sess.ActiveOrgID
	}
	if p.Branding, err = s.resolveBranding(ctx, active); err != nil {
		return nil, err
	}
	return p, nil
}

// startSession creates a session cookie. With exactly one organization it is selected automatically;
// with several, the client must call /auth/switch-org.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User) (*sessionPayload, error) {
	ctx := r.Context()
	orgs, err := s.accessibleOrgs(ctx, u)
	if err != nil {
		return nil, err
	}
	var active *bson.ObjectID
	if len(orgs) == 1 {
		id, _ := bson.ObjectIDFromHex(orgs[0].ID)
		active = &id
	}
	ttl := time.Duration(s.policy(ctx).SessionHours) * time.Hour
	tok := security.RandomToken(32)
	now := time.Now().UTC()
	sess := store.Session{
		TokenHash: security.HashToken(tok), UserID: u.ID, ActiveOrgID: active,
		IP: clientIP(r), UserAgent: r.UserAgent(), CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	res, err := s.st.Sessions.InsertOne(ctx, sess)
	if err != nil {
		return nil, err
	}
	sess.ID = res.InsertedID.(bson.ObjectID)
	_, _ = s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, bson.M{"$set": bson.M{"lastLoginAt": now, "failedLogins": 0}, "$unset": bson.M{"lockedUntil": ""}})
	s.setSessionCookie(w, tok, sess.ExpiresAt)
	return s.buildPayload(ctx, u, &sess)
}

func (s *Server) issueActionToken(ctx context.Context, userID bson.ObjectID, purpose string) (string, error) {
	tok := security.RandomToken(32)
	now := time.Now().UTC()
	_, err := s.st.Tokens.InsertOne(ctx, store.ActionToken{TokenHash: security.HashToken(tok), UserID: userID, Purpose: purpose, CreatedAt: now, ExpiresAt: now.Add(actionTokenTTL)})
	return tok, err
}

/* ---------------- handlers ---------------- */

// POST /auth/login — step 1: check password, then email an OTP. No session yet.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Identifier, Password string }
	if !decode(w, r, &in) {
		return
	}
	id := normalizeIdentifier(in.Identifier)
	ctx := r.Context()
	const bad = "Incorrect email/phone or password."
	u, err := s.findUser(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		security.CheckPassword(s.dummyHash, in.Password) // equalize timing so unknown accounts aren't revealed
		s.shipEvent(r, nil, nil, logship.Entry{Kind: "security", Level: "warn", Action: "auth.login_failed", Target: maskIdentifier(id), Message: "No account with this email or phone"})
		writeFieldErr(w, http.StatusUnauthorized, "password", bad)
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if u.LockedUntil != nil && time.Now().Before(*u.LockedUntil) {
		mins := int(time.Until(*u.LockedUntil).Minutes()) + 1
		s.shipEvent(r, nil, s.homeOrg(ctx, u), logship.Entry{Kind: "security", Level: "warn", Action: "auth.login_blocked", Target: u.Email, Message: "Sign-in attempt while the account is locked"})
		writeErr(w, http.StatusLocked, fmt.Sprintf("Too many failed attempts. Try again in %d minute(s) or reset your password.", mins))
		return
	}
	pol := s.policy(ctx)
	if !security.CheckPassword(u.PasswordHash, in.Password) {
		upd := bson.M{"$inc": bson.M{"failedLogins": 1}}
		ev := logship.Entry{Kind: "security", Level: "warn", Action: "auth.login_failed", Target: u.Email, Message: fmt.Sprintf("Wrong password (attempt %d of %d)", u.FailedLogins+1, pol.MaxFailedLogins)}
		if u.FailedLogins+1 >= pol.MaxFailedLogins {
			// lock and reset the counter (a single $set: $inc and $set on one field would conflict)
			upd = bson.M{"$set": bson.M{"lockedUntil": time.Now().Add(time.Duration(pol.LockoutMinutes) * time.Minute), "failedLogins": 0}}
			ev.Action, ev.Level = "auth.account_locked", "error"
			ev.Message = fmt.Sprintf("Locked for %d minute(s) after %d wrong passwords", pol.LockoutMinutes, pol.MaxFailedLogins)
		}
		s.shipEvent(r, nil, s.homeOrg(ctx, u), ev)
		_, _ = s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, upd)
		writeFieldErr(w, http.StatusUnauthorized, "password", bad)
		return
	}
	switch u.Status {
	case store.UserDisabled:
		s.shipEvent(r, nil, s.homeOrg(ctx, u), logship.Entry{Kind: "security", Level: "warn", Action: "auth.login_blocked", Target: u.Email, Message: "Sign-in attempt on a disabled account"})
		writeErr(w, http.StatusForbidden, "Your account has been disabled. Please contact your administrator.")
		return
	case store.UserPending:
		writeErr(w, http.StatusForbidden, "Please verify your email first. Sign up again to receive a new code.")
		return
	}
	if !pol.LoginOTP { // Global Settings → Security turned the login code off
		s.completeLogin(w, r, u)
		return
	}
	sent, err := s.issueOTP(ctx, u, id, "login")
	if err != nil && !errors.Is(err, errResendTooSoon) {
		s.otpError(w, err)
		return
	}
	if sent == nil { // a code was sent moments ago; reuse it
		sent = &otpSent{SentTo: maskEmail(u.Email), ResendAfter: int(otpResendAfter.Seconds())}
	}
	sent.OTPRequired = true
	writeJSON(w, http.StatusOK, sent)
}

// completeLogin runs after the password (and code, when required) is verified.
func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, u *store.User) {
	if u.MustResetPassword {
		tok, err := s.issueActionToken(r.Context(), u.ID, "first_login")
		if err != nil {
			s.internal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"passwordChangeRequired": true, "resetToken": tok})
		return
	}
	p, err := s.startSession(w, r, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, &principal{User: u}, nil, "auth.login", u.Email, "")
	writeJSON(w, http.StatusOK, p)
}

// POST /auth/signup — self sign-up always joins the Public organization as a Learner.
func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Email, Phone, Role, Password string }
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	email := normalizeIdentifier(in.Email)
	phone := normalizeIdentifier(in.Phone)
	switch {
	case len(in.Name) < 2:
		writeFieldErr(w, http.StatusBadRequest, "name", "Enter your full name")
		return
	case !emailRe.MatchString(email):
		writeFieldErr(w, http.StatusBadRequest, "email", "Enter a valid email address")
		return
	case !phoneRe.MatchString(phone):
		writeFieldErr(w, http.StatusBadRequest, "phone", "Enter a valid 10-digit mobile number")
		return
	}
	ctx := r.Context()
	pt := s.portal(ctx)
	if !pt.AllowSignup {
		writeErr(w, http.StatusForbidden, "Sign-up is closed. Please contact your administrator for an account.")
		return
	}
	if err := s.validatePassword(ctx, in.Password); err != nil {
		writeFieldErr(w, http.StatusBadRequest, "password", err.Error())
		return
	}
	profile := ""
	if slices.Contains(pt.SignupTypes, in.Role) {
		profile = in.Role
	} else if in.Role != "" {
		writeFieldErr(w, http.StatusBadRequest, "role", "This account type isn't open for sign-up")
		return
	}
	hash, err := security.HashPassword(in.Password)
	if err != nil {
		s.internal(w, err)
		return
	}
	now := time.Now().UTC()
	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"email": email})
	switch {
	case err == nil && u.Status != store.UserPending:
		writeFieldErr(w, http.StatusConflict, "email", "An account with this email already exists. Please log in.")
		return
	case err == nil: // pending: refresh details and resend
		_, err = s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, bson.M{"$set": bson.M{"name": in.Name, "phone": phone, "profileType": profile, "passwordHash": hash, "updatedAt": now}})
		if err != nil {
			s.internal(w, err)
			return
		}
		u.Name = in.Name
	case errors.Is(err, store.ErrNotFound):
		nu := store.User{Email: email, Phone: phone, Name: in.Name, PasswordHash: hash, ProfileType: profile, Status: store.UserPending, CreatedAt: now, UpdatedAt: now}
		res, err := s.st.Users.InsertOne(ctx, nu)
		if mongo.IsDuplicateKeyError(err) {
			writeFieldErr(w, http.StatusConflict, "email", "An account with this email already exists. Please log in.")
			return
		}
		if err != nil {
			s.internal(w, err)
			return
		}
		nu.ID = res.InsertedID.(bson.ObjectID)
		u = &nu
	default:
		s.internal(w, err)
		return
	}
	sent, err := s.issueOTP(ctx, u, email, "signup")
	if err != nil {
		s.otpError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sent)
}

// POST /auth/otp/send — resend a code for a step already in progress.
func (s *Server) handleOTPSend(w http.ResponseWriter, r *http.Request) {
	var in struct{ Identifier, Purpose string }
	if !decode(w, r, &in) {
		return
	}
	id := normalizeIdentifier(in.Identifier)
	ctx := r.Context()
	u, err := s.findUser(ctx, id)
	switch in.Purpose {
	case "reset":
		// Never reveal whether an account exists.
		generic := &otpSent{SentTo: "your registered email", ResendAfter: int(otpResendAfter.Seconds())}
		if err != nil || u.Status != store.UserActive {
			writeJSON(w, http.StatusOK, generic)
			return
		}
		sent, err := s.issueOTP(ctx, u, id, "reset")
		if err != nil {
			s.otpError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sent)
	case "login", "signup":
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Please start again.")
			return
		}
		if in.Purpose == "login" {
			// Only resend while a password-verified login is pending.
			if _, err := store.FindOne[store.OTP](ctx, s.st.OTPs, bson.M{"identifier": id, "purpose": "login"}); err != nil {
				writeErr(w, http.StatusBadRequest, "Your login session expired. Please enter your password again.")
				return
			}
		} else if u.Status != store.UserPending {
			writeErr(w, http.StatusBadRequest, "This account is already verified. Please log in.")
			return
		}
		sent, err := s.issueOTP(ctx, u, id, in.Purpose)
		if err != nil {
			s.otpError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sent)
	default:
		writeErr(w, http.StatusBadRequest, "Unknown purpose")
	}
}

// POST /auth/otp/verify — completes login, sign-up or the reset challenge.
func (s *Server) handleOTPVerify(w http.ResponseWriter, r *http.Request) {
	var in struct{ Identifier, Code, Purpose string }
	if !decode(w, r, &in) {
		return
	}
	id := normalizeIdentifier(in.Identifier)
	ctx := r.Context()
	msg, err := s.checkOTP(ctx, id, in.Purpose, in.Code)
	if err != nil {
		s.internal(w, err)
		return
	}
	if msg != "" {
		writeFieldErr(w, http.StatusBadRequest, "code", msg)
		return
	}
	u, err := s.findUser(ctx, id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Account not found.")
		return
	}

	switch in.Purpose {
	case "login":
		s.completeLogin(w, r, u)

	case "signup":
		pub, err := store.FindOne[store.Organization](ctx, s.st.Orgs, bson.M{"slug": bootstrap.PublicOrgSlug})
		if err != nil {
			s.internal(w, err)
			return
		}
		learner, err := store.FindOne[store.Role](ctx, s.st.Roles, bson.M{"key": s.portal(ctx).SignupRole, "system": true})
		if err != nil {
			s.internal(w, err)
			return
		}
		now := time.Now().UTC()
		if _, err := s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, bson.M{"$set": bson.M{"status": store.UserActive, "updatedAt": now}}); err != nil {
			s.internal(w, err)
			return
		}
		u.Status = store.UserActive
		_, err = s.st.Memberships.UpdateOne(ctx, bson.M{"userId": u.ID, "orgId": pub.ID},
			bson.M{"$setOnInsert": bson.M{"roleIds": []bson.ObjectID{learner.ID}, "status": "active", "createdAt": now, "updatedAt": now}},
			options.UpdateOne().SetUpsert(true))
		if err != nil {
			s.internal(w, err)
			return
		}
		p, err := s.startSession(w, r, u)
		if err != nil {
			s.internal(w, err)
			return
		}
		s.audit(r, &principal{User: u}, &pub.ID, "auth.signup", u.Email, "joined Public organization")
		writeJSON(w, http.StatusOK, p)

	case "reset":
		tok, err := s.issueActionToken(ctx, u.ID, "reset")
		if err != nil {
			s.internal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resetToken": tok})

	default:
		writeErr(w, http.StatusBadRequest, "Unknown purpose")
	}
}

// POST /auth/password/reset — sets a new password using a token from OTP verification.
// For first-login tokens it also signs the user in.
func (s *Server) handlePasswordReset(w http.ResponseWriter, r *http.Request) {
	var in struct{ Identifier, ResetToken, Password string }
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	if err := s.validatePassword(ctx, in.Password); err != nil {
		writeFieldErr(w, http.StatusBadRequest, "password", err.Error())
		return
	}
	t, err := store.FindOne[store.ActionToken](ctx, s.st.Tokens, bson.M{"tokenHash": security.HashToken(in.ResetToken), "expiresAt": bson.M{"$gt": time.Now()}})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "This reset link has expired. Please start again.")
		return
	}
	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"_id": t.UserID})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Account not found.")
		return
	}
	if id := normalizeIdentifier(in.Identifier); id != "" && id != u.Email && id != u.Phone {
		writeErr(w, http.StatusBadRequest, "This reset link doesn't match your account.")
		return
	}
	if security.CheckPassword(u.PasswordHash, in.Password) {
		writeFieldErr(w, http.StatusBadRequest, "password", "Choose a password different from your current one")
		return
	}
	hash, err := security.HashPassword(in.Password)
	if err != nil {
		s.internal(w, err)
		return
	}
	_, _ = s.st.Tokens.DeleteOne(ctx, bson.M{"_id": t.ID})
	if _, err := s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, bson.M{"$set": bson.M{"passwordHash": hash, "mustResetPassword": false, "failedLogins": 0, "updatedAt": time.Now().UTC()}, "$unset": bson.M{"lockedUntil": ""}}); err != nil {
		s.internal(w, err)
		return
	}
	_, _ = s.st.Sessions.DeleteMany(ctx, bson.M{"userId": u.ID}) // sign out everywhere
	u.MustResetPassword = false
	s.audit(r, &principal{User: u}, nil, "auth.password_reset", u.Email, t.Purpose)

	if t.Purpose == "first_login" {
		p, err := s.startSession(w, r, u)
		if err != nil {
			s.internal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /auth/me
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, p *principal) {
	pl, err := s.buildPayload(r.Context(), p.User, p.Session)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pl)
}

// POST /auth/switch-org { orgId }
func (s *Server) handleSwitchOrg(w http.ResponseWriter, r *http.Request, p *principal) {
	var in struct{ OrgID string }
	if !decode(w, r, &in) {
		return
	}
	orgID, ok := parseID(in.OrgID)
	if !ok {
		writeErr(w, http.StatusBadRequest, "Unknown organization")
		return
	}
	ctx := r.Context()
	orgs, err := s.accessibleOrgs(ctx, p.User)
	if err != nil {
		s.internal(w, err)
		return
	}
	allowed := false
	for _, o := range orgs {
		if o.ID == in.OrgID {
			allowed = true
		}
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, "You don't have access to this organization")
		return
	}
	if _, err := s.st.Sessions.UpdateOne(ctx, bson.M{"_id": p.Session.ID}, bson.M{"$set": bson.M{"activeOrgId": orgID}}); err != nil {
		s.internal(w, err)
		return
	}
	_, _ = s.st.Users.UpdateOne(ctx, bson.M{"_id": p.User.ID}, bson.M{"$set": bson.M{"lastOrgId": orgID}})
	p.Session.ActiveOrgID = &orgID
	pl, err := s.buildPayload(ctx, p.User, p.Session)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pl)
}

// POST /auth/password/change { currentPassword, newPassword }
func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request, p *principal) {
	var in struct{ CurrentPassword, NewPassword string }
	if !decode(w, r, &in) {
		return
	}
	if !security.CheckPassword(p.User.PasswordHash, in.CurrentPassword) {
		writeFieldErr(w, http.StatusBadRequest, "currentPassword", "Your current password is incorrect")
		return
	}
	if err := s.validatePassword(r.Context(), in.NewPassword); err != nil {
		writeFieldErr(w, http.StatusBadRequest, "newPassword", err.Error())
		return
	}
	hash, err := security.HashPassword(in.NewPassword)
	if err != nil {
		s.internal(w, err)
		return
	}
	ctx := r.Context()
	if _, err := s.st.Users.UpdateOne(ctx, bson.M{"_id": p.User.ID}, bson.M{"$set": bson.M{"passwordHash": hash, "updatedAt": time.Now().UTC()}}); err != nil {
		s.internal(w, err)
		return
	}
	// keep this session, end all others
	_, _ = s.st.Sessions.DeleteMany(ctx, bson.M{"userId": p.User.ID, "_id": bson.M{"$ne": p.Session.ID}})
	s.audit(r, p, nil, "auth.password_change", p.User.Email, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /auth/logout
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok := s.sessionToken(r); tok != "" {
		_, _ = s.st.Sessions.DeleteOne(r.Context(), bson.M{"tokenHash": security.HashToken(tok)})
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
