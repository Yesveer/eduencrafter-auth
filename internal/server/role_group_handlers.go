package server

import (
	"net/http"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/rbac"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

/* ---------------- roles ---------------- */

type roleView struct {
	store.Role
	Members int64  `json:"members"`
	OrgName string `json:"orgName,omitempty"`
}

// GET /orgs/{orgId}/roles?search=&scope=system|custom&page=&limit=  (all=1 returns every role, for pickers)
func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	ctx := r.Context()
	q := r.URL.Query()
	roles, err := s.rolesFor(ctx, org.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := []roleView{}
	for _, rl := range roles {
		if sc := q.Get("scope"); (sc == "system" && !rl.System) || (sc == "custom" && rl.System) {
			continue
		}
		if t := q.Get("search"); t != "" && !containsFold(rl.Name, t) && !containsFold(rl.Description, t) {
			continue
		}
		n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"orgId": org.ID, "roleIds": rl.ID})
		out = append(out, roleView{Role: rl, Members: n})
	}
	pg := parsePage(r, map[string]string{"name": "name"}, "")
	if q.Get("all") == "1" {
		pg.Limit = max(len(out), 1)
	}
	writeJSON(w, http.StatusOK, pageResult(paginate(out, pg), int64(len(out)), pg))
}

// GET /orgs/{orgId}/permissions — permissions that can be put on custom roles.
func (s *Server) handlePermissionCatalog(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	out := []map[string]any{}
	for _, a := range rbac.Assignable {
		out = append(out, map[string]any{"key": a.Key, "label": a.Label, "description": a.Description, "grantable": p.User.IsSuperAdmin || perms[a.Key]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": out})
}

type roleInput struct {
	Name        *string   `json:"name"`
	Description *string   `json:"description"`
	Permissions *[]string `json:"permissions"`
}

func (s *Server) checkPerms(p *principal, perms map[string]bool, list []string) string {
	for _, k := range list {
		if !rbac.IsAssignable(k) {
			return "Unknown permission: " + k
		}
		if !p.User.IsSuperAdmin && !perms[k] {
			return "You can't grant a permission you don't have: " + k
		}
	}
	return ""
}

// POST /orgs/{orgId}/roles { name, description, permissions }
func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	var in roleInput
	if !decode(w, r, &in) {
		return
	}
	if in.Name == nil || len(strings.TrimSpace(*in.Name)) < 2 {
		writeFieldErr(w, http.StatusBadRequest, "name", "Enter a role name")
		return
	}
	name := strings.TrimSpace(*in.Name)
	permList := []string{}
	if in.Permissions != nil {
		permList = *in.Permissions
	}
	if msg := s.checkPerms(p, perms, permList); msg != "" {
		writeFieldErr(w, http.StatusBadRequest, "permissions", msg)
		return
	}
	key := slugify(name)
	for _, d := range rbac.Defaults {
		if d.Key == strings.ReplaceAll(key, "-", "_") || strings.EqualFold(d.Name, name) {
			writeFieldErr(w, http.StatusConflict, "name", "This name is used by a built-in role")
			return
		}
	}
	desc := ""
	if in.Description != nil {
		desc = strings.TrimSpace(*in.Description)
	}
	now := time.Now().UTC()
	role := store.Role{OrgID: &org.ID, Key: key, Name: name, Description: desc, Permissions: permList, CreatedAt: now, UpdatedAt: now}
	res, err := s.st.Roles.InsertOne(r.Context(), role)
	if mongo.IsDuplicateKeyError(err) {
		writeFieldErr(w, http.StatusConflict, "name", "A role with this name already exists")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	role.ID = res.InsertedID.(bson.ObjectID)
	s.audit(r, p, &org.ID, "role.create", name, strings.Join(permList, ","))
	writeJSON(w, http.StatusCreated, map[string]any{"role": roleView{Role: role}})
}

func (s *Server) customRole(r *http.Request, w http.ResponseWriter, org *store.Organization) (*store.Role, bool) {
	rid, ok := parseID(r.PathValue("roleId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Role not found")
		return nil, false
	}
	rl, err := store.FindOne[store.Role](r.Context(), s.st.Roles, bson.M{"_id": rid})
	if err != nil {
		writeErr(w, http.StatusNotFound, "Role not found")
		return nil, false
	}
	if rl.System {
		writeErr(w, http.StatusBadRequest, "Built-in roles can't be changed")
		return nil, false
	}
	if rl.OrgID == nil || *rl.OrgID != org.ID {
		writeErr(w, http.StatusNotFound, "Role not found")
		return nil, false
	}
	return rl, true
}

// PATCH /orgs/{orgId}/roles/{roleId}
func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	rl, ok := s.customRole(r, w, org)
	if !ok {
		return
	}
	var in roleInput
	if !decode(w, r, &in) {
		return
	}
	set := bson.M{"updatedAt": time.Now().UTC()}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if len(n) < 2 {
			writeFieldErr(w, http.StatusBadRequest, "name", "Enter a role name")
			return
		}
		set["name"] = n
	}
	if in.Description != nil {
		set["description"] = strings.TrimSpace(*in.Description)
	}
	if in.Permissions != nil {
		if msg := s.checkPerms(p, perms, *in.Permissions); msg != "" {
			writeFieldErr(w, http.StatusBadRequest, "permissions", msg)
			return
		}
		set["permissions"] = *in.Permissions
	}
	ctx := r.Context()
	if _, err := s.st.Roles.UpdateOne(ctx, bson.M{"_id": rl.ID}, bson.M{"$set": set}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "role.update", rl.Name, "")
	updated, _ := store.FindOne[store.Role](ctx, s.st.Roles, bson.M{"_id": rl.ID})
	n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"orgId": org.ID, "roleIds": rl.ID})
	writeJSON(w, http.StatusOK, map[string]any{"role": roleView{Role: *updated, Members: n}})
}

// DELETE /orgs/{orgId}/roles/{roleId} — also removes the role from members who had it.
func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	rl, ok := s.customRole(r, w, org)
	if !ok {
		return
	}
	ctx := r.Context()
	// don't leave anyone without a role
	if n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"orgId": org.ID, "roleIds": bson.A{rl.ID}}); n > 0 {
		writeErr(w, http.StatusConflict, "Some members have only this role. Give them another role first.")
		return
	}
	_, _ = s.st.Memberships.UpdateMany(ctx, bson.M{"orgId": org.ID}, bson.M{"$pull": bson.M{"roleIds": rl.ID}})
	if _, err := s.st.Roles.DeleteOne(ctx, bson.M{"_id": rl.ID}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "role.delete", rl.Name, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

/* ---------------- groups (classes / batches / teams) ---------------- */

var groupTypes = map[string]bool{"class": true, "batch": true, "team": true}

type groupInput struct {
	Name        *string `json:"name"`
	Type        *string `json:"type"`
	Description *string `json:"description"`
}

type groupView struct {
	store.Group
	MemberCount int    `json:"memberCount"`
	OrgName     string `json:"orgName,omitempty"`
}

var groupSorts = map[string]string{"name": "name", "type": "type", "created": "createdAt"}

// groupFilter builds the shared ?search=&type= filter for group lists.
func groupFilter(r *http.Request) bson.M {
	q := r.URL.Query()
	f := bson.M{}
	if t := q.Get("search"); t != "" {
		f["$or"] = bson.A{bson.M{"name": regexSearch(t)}, bson.M{"description": regexSearch(t)}}
	}
	if t := q.Get("type"); groupTypes[t] {
		f["type"] = t
	}
	return f
}

// GET /orgs/{orgId}/groups?search=&type=&page=&limit=&sort=  (all=1 returns up to 500, for pickers)
func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	ctx := r.Context()
	f := groupFilter(r)
	f["orgId"] = org.ID
	pg := parsePage(r, groupSorts, "name")
	if r.URL.Query().Get("all") == "1" {
		pg.Page, pg.Limit = 1, 500
	}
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
	out := make([]groupView, 0, len(gs))
	for _, g := range gs {
		out = append(out, groupView{Group: g, MemberCount: len(g.MemberIDs)})
	}
	writeJSON(w, http.StatusOK, pageResult(out, total, pg))
}

// POST /orgs/{orgId}/groups
func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	var in groupInput
	if !decode(w, r, &in) {
		return
	}
	if in.Name == nil || len(strings.TrimSpace(*in.Name)) < 2 {
		writeFieldErr(w, http.StatusBadRequest, "name", "Enter a group name")
		return
	}
	typ := "class"
	if in.Type != nil {
		typ = *in.Type
	}
	if !groupTypes[typ] {
		writeFieldErr(w, http.StatusBadRequest, "type", "Type must be class, batch or team")
		return
	}
	desc := ""
	if in.Description != nil {
		desc = strings.TrimSpace(*in.Description)
	}
	now := time.Now().UTC()
	g := store.Group{OrgID: org.ID, Name: strings.TrimSpace(*in.Name), Type: typ, Description: desc, MemberIDs: []bson.ObjectID{}, CreatedBy: &p.User.ID, CreatedAt: now, UpdatedAt: now}
	res, err := s.st.Groups.InsertOne(r.Context(), g)
	if mongo.IsDuplicateKeyError(err) {
		writeFieldErr(w, http.StatusConflict, "name", "A group with this name already exists")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	g.ID = res.InsertedID.(bson.ObjectID)
	s.audit(r, p, &org.ID, "group.create", g.Name, typ)
	writeJSON(w, http.StatusCreated, map[string]any{"group": groupView{Group: g}})
}

func (s *Server) loadGroup(r *http.Request, w http.ResponseWriter, org *store.Organization) (*store.Group, bool) {
	gid, ok := parseID(r.PathValue("groupId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Group not found")
		return nil, false
	}
	g, err := store.FindOne[store.Group](r.Context(), s.st.Groups, bson.M{"_id": gid, "orgId": org.ID})
	if err != nil {
		writeErr(w, http.StatusNotFound, "Group not found")
		return nil, false
	}
	return g, true
}

// GET /orgs/{orgId}/groups/{groupId} — group with its members.
func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	g, ok := s.loadGroup(r, w, org)
	if !ok {
		return
	}
	members := []memberView{}
	if len(g.MemberIDs) > 0 {
		var err error
		members, err = s.listMembers(r.Context(), org.ID, bson.M{"userId": bson.M{"$in": g.MemberIDs}}, "")
		if err != nil {
			s.internal(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"group": groupView{Group: *g, MemberCount: len(g.MemberIDs)}, "members": members})
}

// PATCH /orgs/{orgId}/groups/{groupId}
func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	g, ok := s.loadGroup(r, w, org)
	if !ok {
		return
	}
	var in groupInput
	if !decode(w, r, &in) {
		return
	}
	set := bson.M{"updatedAt": time.Now().UTC()}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if len(n) < 2 {
			writeFieldErr(w, http.StatusBadRequest, "name", "Enter a group name")
			return
		}
		set["name"] = n
	}
	if in.Type != nil {
		if !groupTypes[*in.Type] {
			writeFieldErr(w, http.StatusBadRequest, "type", "Type must be class, batch or team")
			return
		}
		set["type"] = *in.Type
	}
	if in.Description != nil {
		set["description"] = strings.TrimSpace(*in.Description)
	}
	ctx := r.Context()
	if _, err := s.st.Groups.UpdateOne(ctx, bson.M{"_id": g.ID}, bson.M{"$set": set}); mongo.IsDuplicateKeyError(err) {
		writeFieldErr(w, http.StatusConflict, "name", "A group with this name already exists")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "group.update", g.Name, "")
	updated, _ := store.FindOne[store.Group](ctx, s.st.Groups, bson.M{"_id": g.ID})
	writeJSON(w, http.StatusOK, map[string]any{"group": groupView{Group: *updated, MemberCount: len(updated.MemberIDs)}})
}

// DELETE /orgs/{orgId}/groups/{groupId}
func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	g, ok := s.loadGroup(r, w, org)
	if !ok {
		return
	}
	if _, err := s.st.Groups.DeleteOne(r.Context(), bson.M{"_id": g.ID}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "group.delete", g.Name, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /orgs/{orgId}/groups/{groupId}/members { userIds: [] }
func (s *Server) handleAddGroupMembers(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	g, ok := s.loadGroup(r, w, org)
	if !ok {
		return
	}
	var in struct {
		UserIDs []string `json:"userIds"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	ids := []bson.ObjectID{}
	for _, raw := range in.UserIDs {
		id, ok := parseID(raw)
		if !ok {
			writeErr(w, http.StatusBadRequest, "Unknown user")
			return
		}
		if n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"userId": id, "orgId": org.ID}); n == 0 {
			writeErr(w, http.StatusBadRequest, "Only members of this organization can join its groups")
			return
		}
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		if _, err := s.st.Groups.UpdateOne(ctx, bson.M{"_id": g.ID}, bson.M{"$addToSet": bson.M{"memberIds": bson.M{"$each": ids}}}); err != nil {
			s.internal(w, err)
			return
		}
	}
	s.audit(r, p, &org.ID, "group.add_members", g.Name, "")
	r.SetPathValue("groupId", g.ID.Hex())
	s.handleGetGroup(w, r, p, org, nil)
}

// DELETE /orgs/{orgId}/groups/{groupId}/members/{userId}
func (s *Server) handleRemoveGroupMember(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	g, ok := s.loadGroup(r, w, org)
	if !ok {
		return
	}
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	if _, err := s.st.Groups.UpdateOne(r.Context(), bson.M{"_id": g.ID}, bson.M{"$pull": bson.M{"memberIds": uid}}); err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "group.remove_member", g.Name, uid.Hex())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
