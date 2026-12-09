package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

// ThemeColors are the accent colours an organization (or a user) can pick.
var ThemeColors = []string{"cyan", "green", "purple", "orange", "blue"}

const (
	maxLogoBytes    = 2 << 20   // 2 MB
	maxFaviconBytes = 512 << 10 // 512 KB
	minLogoPx       = 256
)

// brandingView is what clients render. Each field falls back to the platform (Public organization) value.
type brandingView struct {
	OrgID      string `json:"orgId,omitempty"`
	NamePart1  string `json:"namePart1"`
	NamePart2  string `json:"namePart2"`
	ThemeColor string `json:"themeColor"`
	LogoURL    string `json:"logoUrl,omitempty"`
	FaviconURL string `json:"faviconUrl,omitempty"`
}

// own is the organization's saved values only (for the LMS Settings form).
type brandingOwn struct {
	NamePart1  string `json:"namePart1"`
	NamePart2  string `json:"namePart2"`
	ThemeColor string `json:"themeColor"`
	HasLogo    bool   `json:"hasLogo"`
	HasFavicon bool   `json:"hasFavicon"`
	LogoURL    string `json:"logoUrl,omitempty"`
	FaviconURL string `json:"faviconUrl,omitempty"`
}

var noImages = options.FindOne().SetProjection(bson.M{"logo": 0, "favicon": 0})

func (s *Server) loadBranding(ctx context.Context, orgID bson.ObjectID) (*store.Branding, error) {
	var b store.Branding
	err := s.st.Branding.FindOne(ctx, bson.M{"_id": orgID}, noImages).Decode(&b)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, nil
		}
		return nil, err
	}
	return &b, nil
}

func logoURL(orgID bson.ObjectID, v int64) string {
	return fmt.Sprintf("/public/branding/%s/logo.png?v=%d", orgID.Hex(), v)
}

func faviconURL(orgID bson.ObjectID, v int64) string {
	return fmt.Sprintf("/public/branding/%s/favicon.ico?v=%d", orgID.Hex(), v)
}

func ownView(orgID bson.ObjectID, b *store.Branding) brandingOwn {
	if b == nil {
		return brandingOwn{}
	}
	o := brandingOwn{NamePart1: b.NamePart1, NamePart2: b.NamePart2, ThemeColor: b.ThemeColor, HasLogo: b.LogoVersion > 0, HasFavicon: b.FaviconVersion > 0}
	if o.HasLogo {
		o.LogoURL = logoURL(orgID, b.LogoVersion)
	}
	if o.HasFavicon {
		o.FaviconURL = faviconURL(orgID, b.FaviconVersion)
	}
	return o
}

// resolveBranding merges an organization's branding over the platform default. orgID may be nil (platform only).
func (s *Server) resolveBranding(ctx context.Context, orgID *bson.ObjectID) (brandingView, error) {
	out := brandingView{ThemeColor: "blue"}
	pub, err := s.publicOrg(ctx)
	if err != nil {
		return out, err
	}
	layers := []bson.ObjectID{pub.ID}
	if orgID != nil && *orgID != pub.ID {
		layers = append(layers, *orgID)
	}
	for _, id := range layers {
		b, err := s.loadBranding(ctx, id)
		if err != nil {
			return out, err
		}
		if b == nil {
			continue
		}
		if b.NamePart1 != "" || b.NamePart2 != "" {
			out.NamePart1, out.NamePart2 = b.NamePart1, b.NamePart2
		}
		if b.ThemeColor != "" {
			out.ThemeColor = b.ThemeColor
		}
		if b.LogoVersion > 0 {
			out.LogoURL = logoURL(id, b.LogoVersion)
		}
		if b.FaviconVersion > 0 {
			out.FaviconURL = faviconURL(id, b.FaviconVersion)
		}
	}
	if orgID != nil {
		out.OrgID = orgID.Hex()
	}
	return out, nil
}

// brandingForSlug resolves branding for an organization slug (login links like /login?org=acme).
func (s *Server) brandingForSlug(ctx context.Context, slug string) (brandingView, error) {
	slug = slugify(slug)
	if slug != "" {
		if o, err := store.FindOne[store.Organization](ctx, s.st.Orgs, bson.M{"slug": slug, "status": "active"}); err == nil {
			return s.resolveBranding(ctx, &o.ID)
		}
	}
	return s.resolveBranding(ctx, nil)
}

// GET /public/branding?org=slug
func (s *Server) handlePublicBranding(w http.ResponseWriter, r *http.Request) {
	b, err := s.brandingForSlug(r.Context(), r.URL.Query().Get("org"))
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// GET /public/branding/{orgId}/logo.png and /favicon.ico — the stored images, cacheable.
func (s *Server) handleBrandingAsset(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		orgID, ok := parseID(r.PathValue("orgId"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		var b store.Branding
		if err := s.st.Branding.FindOne(r.Context(), bson.M{"_id": orgID}, options.FindOne().SetProjection(bson.M{kind: 1})).Decode(&b); err != nil {
			http.NotFound(w, r)
			return
		}
		data, ctype := b.Logo, "image/png"
		if kind == "favicon" {
			data, ctype = b.Favicon, "image/x-icon"
		}
		if len(data) == 0 {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", ctype)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'")
		h.Set("Cross-Origin-Resource-Policy", "cross-origin")
		if r.URL.Query().Get("v") != "" {
			h.Set("Cache-Control", "public, max-age=31536000, immutable") // URL changes on every upload
		} else {
			h.Set("Cache-Control", "public, max-age=300")
		}
		_, _ = w.Write(data)
	}
}

// GET /orgs/{orgId}/branding — the organization's own values plus what users actually see.
func (s *Server) handleGetBranding(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	ctx := r.Context()
	b, err := s.loadBranding(ctx, org.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	eff, err := s.resolveBranding(ctx, &org.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"own": ownView(org.ID, b), "effective": eff, "themeColors": ThemeColors, "isPlatform": org.Type == store.OrgPublic})
}

// PUT /orgs/{orgId}/branding { namePart1, namePart2, themeColor }
func (s *Server) handlePutBranding(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	var in struct {
		NamePart1  string `json:"namePart1"`
		NamePart2  string `json:"namePart2"`
		ThemeColor string `json:"themeColor"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.NamePart1, in.NamePart2 = strings.TrimSpace(in.NamePart1), strings.TrimSpace(in.NamePart2)
	if len(in.NamePart1) > 24 {
		writeFieldErr(w, http.StatusBadRequest, "namePart1", "Keep each part under 24 characters")
		return
	}
	if len(in.NamePart2) > 24 {
		writeFieldErr(w, http.StatusBadRequest, "namePart2", "Keep each part under 24 characters")
		return
	}
	if in.ThemeColor != "" && !slices.Contains(ThemeColors, in.ThemeColor) {
		writeFieldErr(w, http.StatusBadRequest, "themeColor", "Pick one of the listed colours")
		return
	}
	ctx := r.Context()
	if _, err := s.st.Branding.UpdateOne(ctx, bson.M{"_id": org.ID}, bson.M{
		"$set":         bson.M{"namePart1": in.NamePart1, "namePart2": in.NamePart2, "themeColor": in.ThemeColor, "updatedBy": p.User.ID, "updatedAt": time.Now().UTC()},
		"$setOnInsert": bson.M{"logoVersion": 0, "faviconVersion": 0},
	}, options.UpdateOne().SetUpsert(true)); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "branding.update", strings.TrimSpace(in.NamePart1+" "+in.NamePart2), in.ThemeColor)
	s.handleGetBranding(w, r, p, org, perms)
}

// PUT /orgs/{orgId}/branding/{asset} — raw image body (logo: PNG, favicon: ICO).
func (s *Server) handleUploadBrandingAsset(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	kind := r.PathValue("asset")
	limit := map[string]int64{"logo": maxLogoBytes, "favicon": maxFaviconBytes}[kind]
	if limit == 0 {
		writeErr(w, http.StatusNotFound, "Unknown asset")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		writeFieldErr(w, http.StatusRequestEntityTooLarge, kind, map[string]string{"logo": "The logo must be 2 MB or smaller", "favicon": "The favicon must be 512 KB or smaller"}[kind])
		return
	}
	if msg := validateAsset(kind, data); msg != "" {
		writeFieldErr(w, http.StatusBadRequest, kind, msg)
		return
	}
	ctx := r.Context()
	ver := time.Now().UnixMilli()
	if _, err := s.st.Branding.UpdateOne(ctx, bson.M{"_id": org.ID}, bson.M{
		"$set": bson.M{kind: data, kind + "Version": ver, "updatedBy": p.User.ID, "updatedAt": time.Now().UTC()},
	}, options.UpdateOne().SetUpsert(true)); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "branding."+kind+"_upload", org.Name, fmt.Sprintf("%d bytes", len(data)))
	s.handleGetBranding(w, r, p, org, perms)
}

// DELETE /orgs/{orgId}/branding/{asset}
func (s *Server) handleDeleteBrandingAsset(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	kind := r.PathValue("asset")
	if kind != "logo" && kind != "favicon" {
		writeErr(w, http.StatusNotFound, "Unknown asset")
		return
	}
	if _, err := s.st.Branding.UpdateOne(r.Context(), bson.M{"_id": org.ID}, bson.M{"$unset": bson.M{kind: ""}, "$set": bson.M{kind + "Version": 0, "updatedAt": time.Now().UTC()}}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "branding."+kind+"_remove", org.Name, "")
	s.handleGetBranding(w, r, p, org, perms)
}

func validateAsset(kind string, data []byte) string {
	switch kind {
	case "logo":
		if !bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) {
			return "Upload a PNG file"
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return "This PNG file can't be read"
		}
		if cfg.Width != cfg.Height {
			return fmt.Sprintf("The logo must be square (this one is %d×%dpx)", cfg.Width, cfg.Height)
		}
		if cfg.Width < minLogoPx {
			return fmt.Sprintf("The logo must be at least %d×%dpx (this one is %d×%dpx)", minLogoPx, minLogoPx, cfg.Width, cfg.Height)
		}
	case "favicon":
		// ICO header: reserved 0, type 1 (icon), image count > 0
		if len(data) < 6 || !bytes.HasPrefix(data, []byte{0, 0, 1, 0}) || (data[4] == 0 && data[5] == 0) {
			return "Upload an .ico file"
		}
	}
	return ""
}

// PATCH /auth/me/preferences { themeColor } — "" goes back to the organization default.
func (s *Server) handlePreferences(w http.ResponseWriter, r *http.Request, p *principal) {
	var in struct {
		ThemeColor string `json:"themeColor"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.ThemeColor != "" && !slices.Contains(ThemeColors, in.ThemeColor) {
		writeFieldErr(w, http.StatusBadRequest, "themeColor", "Pick one of the listed colours")
		return
	}
	ctx := r.Context()
	upd := bson.M{"$set": bson.M{"themeColor": in.ThemeColor, "updatedAt": time.Now().UTC()}}
	if in.ThemeColor == "" {
		upd = bson.M{"$unset": bson.M{"themeColor": ""}, "$set": bson.M{"updatedAt": time.Now().UTC()}}
	}
	if _, err := s.st.Users.UpdateOne(ctx, bson.M{"_id": p.User.ID}, upd); err != nil {
		s.internal(w, err)
		return
	}
	p.User.ThemeColor = in.ThemeColor
	s.handleMe(w, r, p)
}
