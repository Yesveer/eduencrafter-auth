package server

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/rbac"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "-"), "-")
}

func regexSearch(q string) bson.M {
	return bson.M{"$regex": regexp.QuoteMeta(strings.TrimSpace(q)), "$options": "i"}
}

type orgSummary struct {
	store.Organization
	Members int64        `json:"members"`
	Groups  int64        `json:"groups"`
	Roles   int64        `json:"customRoles"`
	Admins  []memberView `json:"admins"`
}

func (s *Server) summarizeOrg(ctx context.Context, o store.Organization, withAdmins bool) (orgSummary, error) {
	sum := orgSummary{Organization: o, Admins: []memberView{}}
	var err error
	if sum.Members, err = s.st.Memberships.CountDocuments(ctx, bson.M{"orgId": o.ID}); err != nil {
		return sum, err
	}
	if sum.Groups, err = s.st.Groups.CountDocuments(ctx, bson.M{"orgId": o.ID}); err != nil {
		return sum, err
	}
	if sum.Roles, err = s.st.Roles.CountDocuments(ctx, bson.M{"orgId": o.ID}); err != nil {
		return sum, err
	}
	if withAdmins {
		admin, err := store.FindOne[store.Role](ctx, s.st.Roles, bson.M{"key": rbac.RoleOrgAdmin, "system": true})
		if err != nil {
			return sum, err
		}
		ms, err := s.listMembers(ctx, o.ID, bson.M{"roleIds": admin.ID}, "")
		if err != nil {
			return sum, err
		}
		sum.Admins = ms
	}
	return sum, nil
}

var orgSorts = map[string]string{"name": "name", "created": "createdAt", "status": "status", "type": "type"}

// GET /admin/orgs?search=&status=&type=&page=&limit=&sort=  (all=1: id+name of every organization, for pickers)
func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	q := r.URL.Query()
	filter := bson.M{}
	if t := q.Get("search"); t != "" {
		filter["$or"] = bson.A{bson.M{"name": regexSearch(t)}, bson.M{"slug": regexSearch(t)}, bson.M{"description": regexSearch(t)}}
	}
	if st := q.Get("status"); st == "active" || st == "suspended" {
		filter["status"] = st
	}
	if t := q.Get("type"); t == string(store.OrgPublic) || t == string(store.OrgTenant) {
		filter["type"] = t
	}
	if q.Get("all") == "1" {
		orgs, err := store.FindAll[store.Organization](ctx, s.st.Orgs, filter, options.Find().SetSort(bson.D{{Key: "type", Value: 1}, {Key: "name", Value: 1}}).SetLimit(1000))
		if err != nil {
			s.internal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, pageResult(orgs, int64(len(orgs)), page{Page: 1, Limit: max(len(orgs), 1)}))
		return
	}
	pg := parsePage(r, orgSorts, "-created")
	total, err := s.st.Orgs.CountDocuments(ctx, filter)
	if err != nil {
		s.internal(w, err)
		return
	}
	orgs, err := store.FindAll[store.Organization](ctx, s.st.Orgs, filter, options.Find().SetSort(pg.Sort).SetSkip(pg.skip()).SetLimit(int64(pg.Limit)))
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]orgSummary, 0, len(orgs))
	for _, o := range orgs {
		sum, err := s.summarizeOrg(ctx, o, true)
		if err != nil {
			s.internal(w, err)
			return
		}
		out = append(out, sum)
	}
	writeJSON(w, http.StatusOK, pageResult(out, total, pg))
}

// GET /admin/stats — platform totals for the Organization page header.
func (s *Server) handlePlatformStats(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	count := func(c interface {
		CountDocuments(context.Context, any, ...options.Lister[options.CountOptions]) (int64, error)
	}, f bson.M) int64 {
		n, _ := c.CountDocuments(ctx, f)
		return n
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"orgs":            count(s.st.Orgs, bson.M{}),
		"activeOrgs":      count(s.st.Orgs, bson.M{"status": "active"}),
		"users":           count(s.st.Users, bson.M{"status": bson.M{"$ne": store.UserPending}}),
		"superAdmins":     count(s.st.Users, bson.M{"isSuperAdmin": true}),
		"groups":          count(s.st.Groups, bson.M{}),
		"customRoles":     count(s.st.Roles, bson.M{"system": false}),
		"pendingSignups":  count(s.st.Users, bson.M{"status": store.UserPending}),
		"disabledUsers":   count(s.st.Users, bson.M{"status": store.UserDisabled}),
	})
}

type adminInput struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Phone string `json:"phone"`
}

// POST /admin/orgs { name, slug?, description, admin: {name, email, phone} }
func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request, p *principal) {
	var in struct {
		Name        string     `json:"name"`
		Slug        string     `json:"slug"`
		Description string     `json:"description"`
		Admin       adminInput `json:"admin"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if len(in.Name) < 2 {
		writeFieldErr(w, http.StatusBadRequest, "name", "Enter the organization name")
		return
	}
	slug := slugify(in.Slug)
	if slug == "" {
		slug = slugify(in.Name)
	}
	if slug == "public" {
		writeFieldErr(w, http.StatusBadRequest, "slug", "This short name is reserved")
		return
	}
	ctx := r.Context()
	admin, err := store.FindOne[store.Role](ctx, s.st.Roles, bson.M{"key": rbac.RoleOrgAdmin, "system": true})
	if err != nil {
		s.internal(w, err)
		return
	}
	// validate the admin before creating anything
	ai := memberInput{Name: in.Admin.Name, Email: in.Admin.Email, Phone: in.Admin.Phone, RoleIDs: []string{admin.ID.Hex()}}
	if field, msg := ai.validate(); field != "" {
		writeFieldErr(w, http.StatusBadRequest, "admin."+field, msg)
		return
	}
	now := time.Now().UTC()
	org := store.Organization{Name: in.Name, Slug: slug, Type: store.OrgTenant, Description: strings.TrimSpace(in.Description), Status: "active", CreatedBy: &p.User.ID, CreatedAt: now, UpdatedAt: now}
	res, err := s.st.Orgs.InsertOne(ctx, org)
	if mongo.IsDuplicateKeyError(err) {
		writeFieldErr(w, http.StatusConflict, "slug", "An organization with this short name already exists")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	org.ID = res.InsertedID.(bson.ObjectID)
	s.audit(r, p, &org.ID, "org.create", org.Name, "")

	result, status, msg := s.addMember(r, p, &org, ai)
	if status != 0 {
		// org created but admin failed: report clearly so the super admin can add one from the org page
		writeJSON(w, http.StatusCreated, map[string]any{"org": org, "adminError": msg})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"org": org, "admin": result})
}

// GET /admin/orgs/{orgId} — organization summary (members, groups and roles have their own paged endpoints).
func (s *Server) handleGetOrgDetails(w http.ResponseWriter, r *http.Request, p *principal) {
	orgID, ok := parseID(r.PathValue("orgId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Organization not found")
		return
	}
	ctx := r.Context()
	o, err := store.FindOne[store.Organization](ctx, s.st.Orgs, bson.M{"_id": orgID})
	if err != nil {
		writeErr(w, http.StatusNotFound, "Organization not found")
		return
	}
	sum, err := s.summarizeOrg(ctx, *o, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"org": sum})
}

// PATCH /admin/orgs/{orgId} { name?, description?, status? }
func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request, p *principal) {
	orgID, ok := parseID(r.PathValue("orgId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Organization not found")
		return
	}
	var in struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Status      *string `json:"status"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	o, err := store.FindOne[store.Organization](ctx, s.st.Orgs, bson.M{"_id": orgID})
	if err != nil {
		writeErr(w, http.StatusNotFound, "Organization not found")
		return
	}
	set := bson.M{"updatedAt": time.Now().UTC()}
	if in.Name != nil {
		if n := strings.TrimSpace(*in.Name); len(n) >= 2 {
			set["name"] = n
		}
	}
	if in.Description != nil {
		set["description"] = strings.TrimSpace(*in.Description)
	}
	if in.Status != nil {
		if *in.Status != "active" && *in.Status != "suspended" {
			writeFieldErr(w, http.StatusBadRequest, "status", "Status must be active or suspended")
			return
		}
		if o.Type == store.OrgPublic && *in.Status != "active" {
			writeErr(w, http.StatusBadRequest, "The Public organization can't be suspended")
			return
		}
		set["status"] = *in.Status
	}
	if _, err := s.st.Orgs.UpdateOne(ctx, bson.M{"_id": orgID}, bson.M{"$set": set}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &orgID, "org.update", o.Name, "")
	o, _ = store.FindOne[store.Organization](ctx, s.st.Orgs, bson.M{"_id": orgID})
	writeJSON(w, http.StatusOK, map[string]any{"org": o})
}

type userMembership struct {
	OrgID   string   `json:"orgId"`
	OrgName string   `json:"orgName"`
	OrgType string   `json:"orgType"`
	Roles   []string `json:"roles"`
	Status  string   `json:"status"`
}

type platformUser struct {
	store.User
	Orgs []userMembership `json:"orgs"`
}

var userSorts = map[string]string{"name": "name", "email": "email", "created": "createdAt", "lastLogin": "lastLoginAt", "status": "status"}

// GET /admin/users?search=&orgId=&status=&kind=super|member|none&page=&limit=&sort=
func (s *Server) handleListAllUsers(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	q := r.URL.Query()
	filter := bson.M{}
	if t := q.Get("search"); t != "" {
		filter["$or"] = bson.A{bson.M{"name": regexSearch(t)}, bson.M{"email": regexSearch(t)}, bson.M{"phone": regexSearch(t)}}
	}
	if st := q.Get("status"); st == string(store.UserActive) || st == string(store.UserDisabled) || st == string(store.UserPending) {
		filter["status"] = st
	}
	if oid, ok := parseID(q.Get("orgId")); ok {
		list := []bson.ObjectID{}
		if err := s.st.Memberships.Distinct(ctx, "userId", bson.M{"orgId": oid}).Decode(&list); err != nil {
			s.internal(w, err)
			return
		}
		filter["_id"] = bson.M{"$in": list}
	}
	switch q.Get("kind") {
	case "super":
		filter["isSuperAdmin"] = true
	case "none": // signed up or created but in no organization
		list := []bson.ObjectID{}
		if err := s.st.Memberships.Distinct(ctx, "userId", bson.M{}).Decode(&list); err != nil {
			s.internal(w, err)
			return
		}
		filter["_id"] = bson.M{"$nin": list}
		filter["isSuperAdmin"] = false
	}
	pg := parsePage(r, userSorts, "-created")
	total, err := s.st.Users.CountDocuments(ctx, filter)
	if err != nil {
		s.internal(w, err)
		return
	}
	users, err := store.FindAll[store.User](ctx, s.st.Users, filter, options.Find().SetSort(pg.Sort).SetSkip(pg.skip()).SetLimit(int64(pg.Limit)))
	if err != nil {
		s.internal(w, err)
		return
	}
	out, err := s.withMemberships(ctx, users)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pageResult(out, total, pg))
}

// withMemberships adds each user's organizations and roles.
func (s *Server) withMemberships(ctx context.Context, users []store.User) ([]platformUser, error) {
	out := make([]platformUser, 0, len(users))
	if len(users) == 0 {
		return out, nil
	}
	ids := make([]bson.ObjectID, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	ms, err := store.FindAll[store.Membership](ctx, s.st.Memberships, bson.M{"userId": bson.M{"$in": ids}})
	if err != nil {
		return nil, err
	}
	orgIDs, roleIDs := []bson.ObjectID{}, []bson.ObjectID{}
	for _, m := range ms {
		orgIDs = append(orgIDs, m.OrgID)
		roleIDs = append(roleIDs, m.RoleIDs...)
	}
	orgs, err := store.FindAll[store.Organization](ctx, s.st.Orgs, bson.M{"_id": bson.M{"$in": orgIDs}})
	if err != nil {
		return nil, err
	}
	roles, err := store.FindAll[store.Role](ctx, s.st.Roles, bson.M{"_id": bson.M{"$in": roleIDs}})
	if err != nil {
		return nil, err
	}
	orgBy := map[bson.ObjectID]store.Organization{}
	for _, o := range orgs {
		orgBy[o.ID] = o
	}
	roleBy := map[bson.ObjectID]string{}
	for _, rl := range roles {
		roleBy[rl.ID] = rl.Name
	}
	byUser := map[bson.ObjectID][]userMembership{}
	for _, m := range ms {
		o, ok := orgBy[m.OrgID]
		if !ok {
			continue
		}
		um := userMembership{OrgID: o.ID.Hex(), OrgName: o.Name, OrgType: string(o.Type), Status: m.Status, Roles: []string{}}
		for _, rid := range m.RoleIDs {
			if n, ok := roleBy[rid]; ok {
				um.Roles = append(um.Roles, n)
			}
		}
		byUser[m.UserID] = append(byUser[m.UserID], um)
	}
	for _, u := range users {
		ums := byUser[u.ID]
		if ums == nil {
			ums = []userMembership{}
		}
		out = append(out, platformUser{User: u, Orgs: ums})
	}
	return out, nil
}

// PATCH /admin/users/{userId} { name?, phone?, status?, isSuperAdmin? }
func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, p *principal) {
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	var in struct {
		Name         *string `json:"name"`
		Phone        *string `json:"phone"`
		Status       *string `json:"status"`
		IsSuperAdmin *bool   `json:"isSuperAdmin"`
	}
	if !decode(w, r, &in) {
		return
	}
	if uid == p.User.ID && (in.Status != nil || in.IsSuperAdmin != nil) {
		writeErr(w, http.StatusBadRequest, "You can't change your own status or super administrator access")
		return
	}
	set := bson.M{"updatedAt": time.Now().UTC()}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if len(n) < 2 {
			writeFieldErr(w, http.StatusBadRequest, "name", "Enter the full name")
			return
		}
		set["name"] = n
	}
	if in.Phone != nil {
		ph := normalizeIdentifier(*in.Phone)
		if ph != "" && !phoneRe.MatchString(ph) {
			writeFieldErr(w, http.StatusBadRequest, "phone", "Enter a valid 10-digit mobile number")
			return
		}
		set["phone"] = ph
	}
	if in.Status != nil {
		if *in.Status != string(store.UserActive) && *in.Status != string(store.UserDisabled) {
			writeFieldErr(w, http.StatusBadRequest, "status", "Status must be active or disabled")
			return
		}
		set["status"] = *in.Status
	}
	if in.IsSuperAdmin != nil {
		set["isSuperAdmin"] = *in.IsSuperAdmin
	}
	ctx := r.Context()
	res, err := s.st.Users.UpdateOne(ctx, bson.M{"_id": uid}, bson.M{"$set": set})
	if err != nil {
		s.internal(w, err)
		return
	}
	if res.MatchedCount == 0 {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	if in.Status != nil && *in.Status == string(store.UserDisabled) {
		_, _ = s.st.Sessions.DeleteMany(ctx, bson.M{"userId": uid})
	}
	if in.IsSuperAdmin != nil && *in.IsSuperAdmin {
		// super administrators work at platform level, outside every organization
		_, _ = s.st.Memberships.DeleteMany(ctx, bson.M{"userId": uid})
		_, _ = s.st.Groups.UpdateMany(ctx, bson.M{"memberIds": uid}, bson.M{"$pull": bson.M{"memberIds": uid}})
		_, _ = s.st.Sessions.UpdateMany(ctx, bson.M{"userId": uid}, bson.M{"$unset": bson.M{"activeOrgId": ""}})
	}
	s.audit(r, p, nil, "user.admin_update", uid.Hex(), "")
	u, _ := store.FindOne[store.User](ctx, s.st.Users, bson.M{"_id": uid})
	out, _ := s.withMemberships(ctx, []store.User{*u})
	writeJSON(w, http.StatusOK, map[string]any{"user": out[0]})
}

// POST /admin/users/{userId}/reset-password — new temporary password by email, for any account.
func (s *Server) handleAdminResetPassword(w http.ResponseWriter, r *http.Request, p *principal) {
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	if uid == p.User.ID {
		writeErr(w, http.StatusBadRequest, "Use Settings to change your own password")
		return
	}
	ctx := r.Context()
	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"_id": uid})
	if err != nil {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	out, err := s.issueTempPassword(ctx, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, nil, "user.reset_password", u.Email, "")
	writeJSON(w, http.StatusOK, out)
}

// DELETE /admin/users/{userId} — deletes the account everywhere.
func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, p *principal) {
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	if uid == p.User.ID {
		writeErr(w, http.StatusBadRequest, "You can't delete your own account")
		return
	}
	ctx := r.Context()
	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"_id": uid})
	if err != nil {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	if u.Email == s.cfg.SuperAdminEmail {
		writeErr(w, http.StatusBadRequest, "The bootstrap super administrator can't be deleted")
		return
	}
	_, _ = s.st.Memberships.DeleteMany(ctx, bson.M{"userId": uid})
	_, _ = s.st.Groups.UpdateMany(ctx, bson.M{"memberIds": uid}, bson.M{"$pull": bson.M{"memberIds": uid}})
	_, _ = s.st.Sessions.DeleteMany(ctx, bson.M{"userId": uid})
	_, _ = s.st.Tokens.DeleteMany(ctx, bson.M{"userId": uid})
	if _, err := s.st.Users.DeleteOne(ctx, bson.M{"_id": uid}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, nil, "user.delete", u.Email, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /admin/groups?search=&type=&orgId=&page=&limit=&sort=
func (s *Server) handleListAllGroups(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	f := groupFilter(r)
	if oid, ok := parseID(r.URL.Query().Get("orgId")); ok {
		f["orgId"] = oid
	}
	pg := parsePage(r, groupSorts, "name")
	total, err := s.st.Groups.CountDocuments(ctx, f)
	if err != nil {
		s.internal(w, err)
		return
	}
	gs, err := store.FindAll[store.Group](ctx, s.st.Groups, f, options.Find().SetSort(pg.Sort).SetSkip(pg.skip()).SetLimit(int64(pg.Limit)))
	if err != nil {
		s.internal(w, err)
		return
	}
	names, err := orgNames(s, ctx, gs, func(g store.Group) bson.ObjectID { return g.OrgID })
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]groupView, 0, len(gs))
	for _, g := range gs {
		out = append(out, groupView{Group: g, MemberCount: len(g.MemberIDs), OrgName: names[g.OrgID]})
	}
	writeJSON(w, http.StatusOK, pageResult(out, total, pg))
}

// GET /admin/roles?search=&orgId=&scope=system|custom&page=&limit=&sort=
func (s *Server) handleListAllRoles(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	q := r.URL.Query()
	f := bson.M{}
	oid, hasOrg := parseID(q.Get("orgId"))
	switch {
	case q.Get("scope") == "system":
		f["system"] = true
	case q.Get("scope") == "custom" && hasOrg:
		f["orgId"] = oid
	case q.Get("scope") == "custom":
		f["system"] = false
	case hasOrg:
		f["$or"] = bson.A{bson.M{"system": true, "key": bson.M{"$ne": rbac.RoleSuperAdmin}}, bson.M{"orgId": oid}}
	}
	if t := q.Get("search"); t != "" {
		f = bson.M{"$and": bson.A{f, bson.M{"$or": bson.A{bson.M{"name": regexSearch(t)}, bson.M{"description": regexSearch(t)}}}}}
	}
	pg := parsePage(r, map[string]string{"name": "name", "created": "createdAt", "system": "system"}, "-system")
	total, err := s.st.Roles.CountDocuments(ctx, f)
	if err != nil {
		s.internal(w, err)
		return
	}
	roles, err := store.FindAll[store.Role](ctx, s.st.Roles, f, options.Find().SetSort(pg.Sort).SetSkip(pg.skip()).SetLimit(int64(pg.Limit)))
	if err != nil {
		s.internal(w, err)
		return
	}
	names, err := orgNames(s, ctx, roles, func(rl store.Role) bson.ObjectID {
		if rl.OrgID == nil {
			return bson.NilObjectID
		}
		return *rl.OrgID
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]roleView, 0, len(roles))
	for _, rl := range roles {
		mf := bson.M{"roleIds": rl.ID}
		if hasOrg {
			mf["orgId"] = oid
		}
		var n int64
		if rl.Key == rbac.RoleSuperAdmin && rl.System {
			n, _ = s.st.Users.CountDocuments(ctx, bson.M{"isSuperAdmin": true})
		} else {
			n, _ = s.st.Memberships.CountDocuments(ctx, mf)
		}
		v := roleView{Role: rl, Members: n}
		if rl.OrgID != nil {
			v.OrgName = names[*rl.OrgID]
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, pageResult(out, total, pg))
}

// orgNames maps organization IDs used by items to their names.
func orgNames[T any](s *Server, ctx context.Context, items []T, id func(T) bson.ObjectID) (map[bson.ObjectID]string, error) {
	ids := []bson.ObjectID{}
	for _, it := range items {
		if v := id(it); !v.IsZero() {
			ids = append(ids, v)
		}
	}
	out := map[bson.ObjectID]string{}
	if len(ids) == 0 {
		return out, nil
	}
	orgs, err := store.FindAll[store.Organization](ctx, s.st.Orgs, bson.M{"_id": bson.M{"$in": ids}}, options.Find().SetProjection(bson.M{"name": 1}))
	if err != nil {
		return nil, err
	}
	for _, o := range orgs {
		out[o.ID] = o.Name
	}
	return out, nil
}

// GET /orgs/{orgId}/overview — numbers for the organization dashboard.
func (s *Server) handleOrgOverview(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	ctx := r.Context()
	sum, err := s.summarizeOrg(ctx, *org, perms[rbac.UsersView])
	if err != nil {
		s.internal(w, err)
		return
	}
	// members per role
	roles, err := s.rolesFor(ctx, org.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	byRole := []map[string]any{}
	for _, rl := range roles {
		n, err := s.st.Memberships.CountDocuments(ctx, bson.M{"orgId": org.ID, "roleIds": rl.ID})
		if err != nil {
			s.internal(w, err)
			return
		}
		if rl.Key == rbac.RoleSuperAdmin {
			continue
		}
		byRole = append(byRole, map[string]any{"roleId": rl.ID.Hex(), "name": rl.Name, "count": n})
	}
	perm := []string{}
	for k := range perms {
		perm = append(perm, k)
	}
	writeJSON(w, http.StatusOK, map[string]any{"org": sum, "membersByRole": byRole, "permissions": perm})
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, f bson.M) {
	ctx := r.Context()
	if t := r.URL.Query().Get("search"); t != "" {
		f["$or"] = bson.A{bson.M{"actorName": regexSearch(t)}, bson.M{"action": regexSearch(t)}, bson.M{"target": regexSearch(t)}}
	}
	pg := parsePage(r, map[string]string{"time": "createdAt"}, "-time")
	total, err := s.st.Audit.CountDocuments(ctx, f)
	if err != nil {
		s.internal(w, err)
		return
	}
	list, err := store.FindAll[store.AuditEntry](ctx, s.st.Audit, f, options.Find().SetSort(pg.Sort).SetSkip(pg.skip()).SetLimit(int64(pg.Limit)))
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pageResult(list, total, pg))
}

// GET /admin/audit?orgId=&search=&page=&limit=
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, p *principal) {
	f := bson.M{}
	if oid, ok := parseID(r.URL.Query().Get("orgId")); ok {
		f["orgId"] = oid
	}
	s.auditPage(w, r, f)
}

// GET /orgs/{orgId}/audit?search=&page=&limit=
func (s *Server) handleOrgAudit(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	s.auditPage(w, r, bson.M{"orgId": org.ID})
}
