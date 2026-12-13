// Package server exposes the auth service HTTP API.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/webxterm/eduencrafters-lms/auth/internal/config"
	"github.com/webxterm/eduencrafters-lms/auth/internal/logship"
	"github.com/webxterm/eduencrafters-lms/auth/internal/mailer"
	"github.com/webxterm/eduencrafters-lms/auth/internal/rbac"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

type Server struct {
	st      *store.Store
	cfg     *config.Config
	mail    *mailer.Mailer
	limiter *rateLimiter
	ship    *logship.Shipper // activity and security events to the log-manager; nil when off

	dummyHash string // bcrypt hash used to keep login timing constant for unknown accounts
}

func New(st *store.Store, cfg *config.Config) *Server {
	dummy, _ := security.HashPassword(security.RandomToken(16))
	return &Server{st: st, cfg: cfg, mail: mailer.New(st, cfg), limiter: newRateLimiter(), dummyHash: dummy,
		ship: logship.New(cfg.LogManagerURL, cfg.LogIngestKey, "auth")}
}

// StartLogShipping starts sending events to the log-manager (no-op when it isn't configured).
func (s *Server) StartLogShipping() { s.ship.Start() }

// LogShippingOn reports whether events go to the log-manager.
func (s *Server) LogShippingOn() bool { return s.ship != nil }

// Close flushes queued log events.
func (s *Server) Close(ctx context.Context) { s.ship.Close(ctx) }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := s.st.Client.Ping(ctx, nil); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// --- authentication (public) ---
	mux.HandleFunc("POST /auth/login", s.handleLogin)
	mux.HandleFunc("POST /auth/signup", s.handleSignup)
	mux.HandleFunc("POST /auth/otp/send", s.handleOTPSend)
	mux.HandleFunc("POST /auth/otp/verify", s.handleOTPVerify)
	mux.HandleFunc("POST /auth/password/reset", s.handlePasswordReset)

	// --- session (signed in) ---
	mux.HandleFunc("GET /auth/me", s.authed(s.handleMe))
	mux.HandleFunc("POST /auth/switch-org", s.authed(s.handleSwitchOrg))
	mux.HandleFunc("POST /auth/password/change", s.authed(s.handlePasswordChange))
	mux.HandleFunc("PATCH /auth/me/preferences", s.authed(s.handlePreferences))
	mux.HandleFunc("POST /auth/logout", s.handleLogout)

	// --- public (sign-in screens) ---
	mux.HandleFunc("GET /public/portal", s.handlePublicPortal)
	mux.HandleFunc("GET /public/branding", s.handlePublicBranding)
	mux.HandleFunc("GET /public/branding/{orgId}/logo.png", s.handleBrandingAsset("logo"))
	mux.HandleFunc("GET /public/branding/{orgId}/favicon.ico", s.handleBrandingAsset("favicon"))

	// --- super administrator ---
	mux.HandleFunc("GET /admin/orgs", s.authed(s.superOnly(s.handleListOrgs)))
	mux.HandleFunc("POST /admin/orgs", s.authed(s.superOnly(s.handleCreateOrg)))
	mux.HandleFunc("GET /admin/orgs/{orgId}", s.authed(s.superOnly(s.handleGetOrgDetails)))
	mux.HandleFunc("PATCH /admin/orgs/{orgId}", s.authed(s.superOnly(s.handleUpdateOrg)))
	mux.HandleFunc("GET /admin/stats", s.authed(s.superOnly(s.handlePlatformStats)))
	mux.HandleFunc("GET /admin/users", s.authed(s.superOnly(s.handleListAllUsers)))
	mux.HandleFunc("PATCH /admin/users/{userId}", s.authed(s.superOnly(s.handleAdminUpdateUser)))
	mux.HandleFunc("DELETE /admin/users/{userId}", s.authed(s.superOnly(s.handleAdminDeleteUser)))
	mux.HandleFunc("POST /admin/users/{userId}/reset-password", s.authed(s.superOnly(s.handleAdminResetPassword)))
	mux.HandleFunc("GET /admin/groups", s.authed(s.superOnly(s.handleListAllGroups)))
	mux.HandleFunc("GET /admin/roles", s.authed(s.superOnly(s.handleListAllRoles)))
	mux.HandleFunc("GET /admin/settings/portal", s.authed(s.superOnly(s.handleGetPortal)))
	mux.HandleFunc("PUT /admin/settings/portal", s.authed(s.superOnly(s.handlePutPortal)))
	mux.HandleFunc("GET /admin/settings/security", s.authed(s.superOnly(s.handleGetSecurity)))
	mux.HandleFunc("PUT /admin/settings/security", s.authed(s.superOnly(s.handlePutSecurity)))
	mux.HandleFunc("GET /admin/settings/smtp", s.authed(s.superOnly(s.handleGetSMTP)))
	mux.HandleFunc("PUT /admin/settings/smtp", s.authed(s.superOnly(s.handlePutSMTP)))
	mux.HandleFunc("POST /admin/settings/smtp/test", s.authed(s.superOnly(s.handleTestSMTP)))
	mux.HandleFunc("GET /admin/audit", s.authed(s.superOnly(s.handleAudit)))

	// --- organization scoped (super admin or members with permission) ---
	mux.HandleFunc("GET /orgs/{orgId}/overview", s.authed(s.orgPerm(rbac.OrgView, s.handleOrgOverview)))
	mux.HandleFunc("GET /orgs/{orgId}/permissions", s.authed(s.orgPerm(rbac.RolesManage, s.handlePermissionCatalog)))
	mux.HandleFunc("GET /orgs/{orgId}/members", s.authed(s.orgPerm(rbac.UsersView, s.handleListMembers)))
	mux.HandleFunc("POST /orgs/{orgId}/members", s.authed(s.orgPerm(rbac.UsersManage, s.handleAddMember)))
	mux.HandleFunc("PATCH /orgs/{orgId}/members/{userId}", s.authed(s.orgPerm(rbac.UsersManage, s.handleUpdateMember)))
	mux.HandleFunc("DELETE /orgs/{orgId}/members/{userId}", s.authed(s.orgPerm(rbac.UsersManage, s.handleRemoveMember)))
	mux.HandleFunc("POST /orgs/{orgId}/members/{userId}/reset-password", s.authed(s.orgPerm(rbac.UsersManage, s.handleResetMemberPassword)))
	mux.HandleFunc("GET /orgs/{orgId}/roles", s.authed(s.orgPerm(rbac.OrgView, s.handleListRoles)))
	mux.HandleFunc("POST /orgs/{orgId}/roles", s.authed(s.orgPerm(rbac.RolesManage, s.handleCreateRole)))
	mux.HandleFunc("PATCH /orgs/{orgId}/roles/{roleId}", s.authed(s.orgPerm(rbac.RolesManage, s.handleUpdateRole)))
	mux.HandleFunc("DELETE /orgs/{orgId}/roles/{roleId}", s.authed(s.orgPerm(rbac.RolesManage, s.handleDeleteRole)))
	mux.HandleFunc("GET /orgs/{orgId}/groups", s.authed(s.orgPerm(rbac.GroupsView, s.handleListGroups)))
	mux.HandleFunc("POST /orgs/{orgId}/groups", s.authed(s.orgPerm(rbac.GroupsManage, s.handleCreateGroup)))
	mux.HandleFunc("GET /orgs/{orgId}/groups/{groupId}", s.authed(s.orgPerm(rbac.GroupsView, s.handleGetGroup)))
	mux.HandleFunc("PATCH /orgs/{orgId}/groups/{groupId}", s.authed(s.orgPerm(rbac.GroupsManage, s.handleUpdateGroup)))
	mux.HandleFunc("DELETE /orgs/{orgId}/groups/{groupId}", s.authed(s.orgPerm(rbac.GroupsManage, s.handleDeleteGroup)))
	mux.HandleFunc("POST /orgs/{orgId}/groups/{groupId}/members", s.authed(s.orgPerm(rbac.GroupsManage, s.handleAddGroupMembers)))
	mux.HandleFunc("DELETE /orgs/{orgId}/groups/{groupId}/members/{userId}", s.authed(s.orgPerm(rbac.GroupsManage, s.handleRemoveGroupMember)))
	mux.HandleFunc("GET /orgs/{orgId}/audit", s.authed(s.orgPerm(rbac.AuditView, s.handleOrgAudit)))
	mux.HandleFunc("GET /orgs/{orgId}/branding", s.authed(s.orgPerm(rbac.OrgSettings, s.handleGetBranding)))
	mux.HandleFunc("PUT /orgs/{orgId}/branding", s.authed(s.orgPerm(rbac.OrgSettings, s.handlePutBranding)))
	mux.HandleFunc("PUT /orgs/{orgId}/branding/{asset}", s.authed(s.orgPerm(rbac.OrgSettings, s.handleUploadBrandingAsset)))
	mux.HandleFunc("DELETE /orgs/{orgId}/branding/{asset}", s.authed(s.orgPerm(rbac.OrgSettings, s.handleDeleteBrandingAsset)))

	return s.recoverer(s.logger(s.cors(s.rateLimit(mux))))
}

/* ---------------- JSON helpers ---------------- */

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func writeFieldErr(w http.ResponseWriter, status int, field, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "field": field})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	slog.Error("Internal error", "err", err)
	writeErr(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
}

func clientIP(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func parseID(s string) (bson.ObjectID, bool) {
	id, err := bson.ObjectIDFromHex(s)
	return id, err == nil
}

/* ---------------- middleware ---------------- */

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("Panic recovered", "value", v, "path", r.URL.Path)
				writeErr(w, http.StatusInternalServerError, "Internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(c int) { sr.status = c; sr.ResponseWriter.WriteHeader(c) }

func (s *Server) logger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		if r.URL.Path != "/healthz" {
			lvl := slog.LevelInfo
			if rec.status >= 500 {
				lvl = slog.LevelError
			}
			slog.Log(r.Context(), lvl, r.Method+" "+r.URL.Path, "status", rec.status, "durationMs", time.Since(start).Milliseconds())
		}
	})
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(r.Header.Get("Origin"), "/")
		if origin != "" && slices.Contains(s.cfg.AllowedOrigins, origin) {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Max-Age", "600")
			h.Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimiter allows a burst of requests per IP per minute on the public auth endpoints.
type rateLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newRateLimiter() *rateLimiter { return &rateLimiter{hits: map[string][]time.Time{}} }

func (rl *rateLimiter) allow(key string, limit int, window time.Duration) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	recent := rl.hits[key][:0]
	for _, t := range rl.hits[key] {
		if now.Sub(t) < window {
			recent = append(recent, t)
		}
	}
	if len(recent) >= limit {
		rl.hits[key] = recent
		return false
	}
	rl.hits[key] = append(recent, now)
	return true
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/auth/") && r.URL.Path != "/auth/logout" {
			if !s.limiter.allow(clientIP(r)+r.URL.Path, 20, time.Minute) {
				writeErr(w, http.StatusTooManyRequests, "Too many attempts. Please wait a minute and try again.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

/* ---------------- sessions & principals ---------------- */

type principal struct {
	User    *store.User
	Session *store.Session
}

func (s *Server) sessionToken(r *http.Request) string {
	if c, err := r.Cookie(s.cfg.CookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

func (s *Server) loadPrincipal(r *http.Request) (*principal, error) {
	tok := s.sessionToken(r)
	if tok == "" {
		return nil, store.ErrNotFound
	}
	ctx := r.Context()
	sess, err := store.FindOne[store.Session](ctx, s.st.Sessions, bson.M{"tokenHash": security.HashToken(tok), "expiresAt": bson.M{"$gt": time.Now()}})
	if err != nil {
		return nil, err
	}
	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"_id": sess.UserID})
	if err != nil {
		return nil, err
	}
	if u.Status != store.UserActive {
		return nil, errors.New("user not active")
	}
	return &principal{User: u, Session: sess}, nil
}

type authedHandler func(w http.ResponseWriter, r *http.Request, p *principal)

func (s *Server) authed(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.loadPrincipal(r)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "Not signed in")
			return
		}
		tagLog(w, p, p.Session.ActiveOrgID)
		h(w, r, p)
	}
}

func (s *Server) superOnly(h authedHandler) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, p *principal) {
		if !p.User.IsSuperAdmin {
			writeErr(w, http.StatusForbidden, "Only super administrators can do this")
			return
		}
		h(w, r, p)
	}
}

type orgHandler func(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool)

// orgPerm loads the {orgId} organization and requires the caller to hold perm in it.
func (s *Server) orgPerm(perm string, h orgHandler) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, p *principal) {
		orgID, ok := parseID(r.PathValue("orgId"))
		if !ok {
			writeErr(w, http.StatusNotFound, "Organization not found")
			return
		}
		org, err := store.FindOne[store.Organization](r.Context(), s.st.Orgs, bson.M{"_id": orgID})
		if err != nil {
			writeErr(w, http.StatusNotFound, "Organization not found")
			return
		}
		perms, err := s.permissionsIn(r.Context(), p.User, orgID)
		if err != nil {
			s.internal(w, err)
			return
		}
		if !perms[perm] {
			writeErr(w, http.StatusForbidden, "You don't have permission to do this in "+org.Name)
			return
		}
		if org.Status != "active" && !p.User.IsSuperAdmin {
			writeErr(w, http.StatusForbidden, "This organization is suspended")
			return
		}
		tagLog(w, p, &org.ID) // the request belongs to the organization in the path
		h(w, r, p, org, perms)
	}
}

// permissionsIn returns the caller's effective permissions inside an organization.
func (s *Server) permissionsIn(ctx context.Context, u *store.User, orgID bson.ObjectID) (map[string]bool, error) {
	perms := map[string]bool{}
	if u.IsSuperAdmin {
		for _, d := range rbac.Defaults {
			if d.Key == rbac.RoleSuperAdmin {
				for _, p := range d.Permissions {
					perms[p] = true
				}
			}
		}
		return perms, nil
	}
	m, err := store.FindOne[store.Membership](ctx, s.st.Memberships, bson.M{"userId": u.ID, "orgId": orgID, "status": "active"})
	if errors.Is(err, store.ErrNotFound) {
		return perms, nil
	}
	if err != nil {
		return nil, err
	}
	roles, err := store.FindAll[store.Role](ctx, s.st.Roles, bson.M{"_id": bson.M{"$in": m.RoleIDs}})
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		for _, p := range r.Permissions {
			perms[p] = true
		}
	}
	return perms, nil
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cfg.CookieName, Value: token, Path: "/", Domain: s.cfg.CookieDomain,
		Expires: expires, MaxAge: int(time.Until(expires).Seconds()),
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cfg.CookieName, Value: "", Path: "/", Domain: s.cfg.CookieDomain, MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
}

/* ---------------- audit ---------------- */

func (s *Server) audit(r *http.Request, p *principal, orgID *bson.ObjectID, action, target, detail string) {
	e := store.AuditEntry{OrgID: orgID, Action: action, Target: target, Detail: detail, IP: clientIP(r), CreatedAt: time.Now().UTC()}
	if p != nil {
		e.ActorID = &p.User.ID
		e.ActorName = p.User.Name
	}
	if _, err := s.st.Audit.InsertOne(context.WithoutCancel(r.Context()), e); err != nil {
		slog.Warn("Audit log write failed", "err", err)
	}

	kind := "activity"
	if strings.HasPrefix(action, "auth.") {
		kind = "security"
	}
	le := logship.Entry{Kind: kind, Level: "info", Action: action, Target: target, Message: detail}
	if orgID == nil && p != nil { // personal events (sign-in, password change) belong to the user's organization
		if p.Session != nil && p.Session.ActiveOrgID != nil {
			orgID = p.Session.ActiveOrgID
		} else {
			orgID = s.homeOrg(r.Context(), p.User)
		}
	}
	s.shipEvent(r, p, orgID, le)
}

// homeOrg is the organization a user's personal events (sign-ins, password changes) are shown in:
// the one they used last, else any they belong to. Super administrators have none.
func (s *Server) homeOrg(ctx context.Context, u *store.User) *bson.ObjectID {
	if u == nil || u.IsSuperAdmin {
		return nil
	}
	if u.LastOrgID != nil {
		return u.LastOrgID
	}
	m, err := store.FindOne[store.Membership](ctx, s.st.Memberships, bson.M{"userId": u.ID, "status": "active"})
	if err != nil {
		return nil
	}
	return &m.OrgID
}

// shipEvent sends one event to the log-manager with the request's IP, browser and request id.
func (s *Server) shipEvent(r *http.Request, p *principal, orgID *bson.ObjectID, e logship.Entry) {
	if s.ship == nil {
		return
	}
	e.IP, e.UserAgent, e.RequestID = clientIP(r), r.UserAgent(), r.Header.Get("X-Request-ID")
	if orgID != nil {
		e.OrgID = orgID.Hex()
	}
	if p != nil && p.User != nil {
		e.ActorID, e.ActorName = p.User.ID.Hex(), p.User.Name
	}
	s.ship.Send(e)
}

// tagLog tells the gateway who made this request, for its access log. The gateway strips these
// headers before the response reaches the browser.
func tagLog(w http.ResponseWriter, p *principal, orgID *bson.ObjectID) {
	h := w.Header()
	h.Set("X-Log-User-Id", p.User.ID.Hex())
	h.Set("X-Log-User-Name", url.QueryEscape(p.User.Name))
	if orgID != nil {
		h.Set("X-Log-Org-Id", orgID.Hex())
	} else {
		h.Del("X-Log-Org-Id")
	}
}
