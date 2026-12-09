package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/mailer"
	"github.com/webxterm/eduencrafters-lms/auth/internal/rbac"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

type memberView struct {
	UserID            string     `json:"userId"`
	Name              string     `json:"name"`
	Email             string     `json:"email"`
	Phone             string     `json:"phone,omitempty"`
	UserStatus        string     `json:"userStatus"`
	MembershipStatus  string     `json:"status"`
	MustResetPassword bool       `json:"mustResetPassword"`
	Roles             []roleRef  `json:"roles"`
	Groups            []groupRef `json:"groups"`
	LastLoginAt       *time.Time `json:"lastLoginAt,omitempty"`
	JoinedAt          time.Time  `json:"joinedAt"`
}

type groupRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// rolesFor returns the built-in organization roles plus the organization's custom roles.
// Super Administrator is a platform role and never appears inside an organization.
func (s *Server) rolesFor(ctx context.Context, orgID bson.ObjectID) ([]store.Role, error) {
	return store.FindAll[store.Role](ctx, s.st.Roles,
		bson.M{"$or": bson.A{bson.M{"system": true, "key": bson.M{"$ne": rbac.RoleSuperAdmin}}, bson.M{"orgId": orgID}}},
		options.Find().SetSort(bson.D{{Key: "system", Value: -1}, {Key: "createdAt", Value: 1}}))
}

// listMembers returns every matching member (no paging); used for small internal lists.
func (s *Server) listMembers(ctx context.Context, orgID bson.ObjectID, extra bson.M, search string) ([]memberView, error) {
	out, _, err := s.queryMembers(ctx, orgID, extra, search, bson.D{{Key: "createdAt", Value: -1}}, 0, 0)
	return out, err
}

var memberSorts = map[string]string{"name": "u.name", "email": "u.email", "joined": "createdAt", "lastLogin": "u.lastLoginAt", "status": "status"}

// queryMembers joins memberships with users, filters, sorts and pages them. limit 0 = everything.
func (s *Server) queryMembers(ctx context.Context, orgID bson.ObjectID, extra bson.M, search string, sort bson.D, skip, limit int64) ([]memberView, int64, error) {
	match := bson.M{"orgId": orgID}
	for k, v := range extra {
		match[k] = v
	}
	pipe := mongo.Pipeline{
		{{Key: "$match", Value: match}},
		{{Key: "$lookup", Value: bson.M{"from": "users", "localField": "userId", "foreignField": "_id", "as": "u"}}},
		{{Key: "$unwind", Value: "$u"}},
	}
	if search = strings.TrimSpace(search); search != "" {
		pipe = append(pipe, bson.D{{Key: "$match", Value: bson.M{"$or": bson.A{bson.M{"u.name": regexSearch(search)}, bson.M{"u.email": regexSearch(search)}, bson.M{"u.phone": regexSearch(search)}}}}})
	}
	items := bson.A{bson.M{"$sort": sort}}
	if skip > 0 {
		items = append(items, bson.M{"$skip": skip})
	}
	if limit > 0 {
		items = append(items, bson.M{"$limit": limit})
	}
	pipe = append(pipe, bson.D{{Key: "$facet", Value: bson.M{"items": items, "total": bson.A{bson.M{"$count": "n"}}}}})

	cur, err := s.st.Memberships.Aggregate(ctx, pipe)
	if err != nil {
		return nil, 0, err
	}
	var res []struct {
		Items []struct {
			store.Membership `bson:",inline"`
			U                store.User `bson:"u"`
		} `bson:"items"`
		Total []struct {
			N int64 `bson:"n"`
		} `bson:"total"`
	}
	if err := cur.All(ctx, &res); err != nil {
		return nil, 0, err
	}
	if len(res) == 0 || len(res[0].Items) == 0 {
		var total int64
		if len(res) > 0 && len(res[0].Total) > 0 {
			total = res[0].Total[0].N
		}
		return []memberView{}, total, nil
	}
	total := res[0].Total[0].N

	roles, err := s.rolesFor(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	roleByID := map[bson.ObjectID]store.Role{}
	for _, r := range roles {
		roleByID[r.ID] = r
	}
	uids := make([]bson.ObjectID, 0, len(res[0].Items))
	for _, it := range res[0].Items {
		uids = append(uids, it.UserID)
	}
	groups, err := store.FindAll[store.Group](ctx, s.st.Groups, bson.M{"orgId": orgID, "memberIds": bson.M{"$in": uids}})
	if err != nil {
		return nil, 0, err
	}
	groupsOf := map[bson.ObjectID][]groupRef{}
	for _, g := range groups {
		for _, uid := range g.MemberIDs {
			groupsOf[uid] = append(groupsOf[uid], groupRef{g.ID.Hex(), g.Name, g.Type})
		}
	}
	out := make([]memberView, 0, len(res[0].Items))
	for _, it := range res[0].Items {
		u := it.U
		mv := memberView{
			UserID: u.ID.Hex(), Name: u.Name, Email: u.Email, Phone: u.Phone, UserStatus: string(u.Status),
			MembershipStatus: it.Status, MustResetPassword: u.MustResetPassword, LastLoginAt: u.LastLoginAt, JoinedAt: it.CreatedAt,
			Roles: []roleRef{}, Groups: groupsOf[u.ID],
		}
		if mv.Groups == nil {
			mv.Groups = []groupRef{}
		}
		for _, rid := range it.RoleIDs {
			if r, ok := roleByID[rid]; ok {
				mv.Roles = append(mv.Roles, roleRef{r.ID.Hex(), r.Key, r.Name})
			}
		}
		out = append(out, mv)
	}
	return out, total, nil
}

// GET /orgs/{orgId}/members?search=&roleId=&groupId=&status=&page=&limit=&sort=
func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	q := r.URL.Query()
	pg := parsePage(r, memberSorts, "-joined")
	extra := bson.M{}
	if rid, ok := parseID(q.Get("roleId")); ok {
		extra["roleIds"] = rid
	}
	if st := q.Get("status"); st == "active" || st == "suspended" {
		extra["status"] = st
	}
	ctx := r.Context()
	if gid, ok := parseID(q.Get("groupId")); ok {
		g, err := store.FindOne[store.Group](ctx, s.st.Groups, bson.M{"_id": gid, "orgId": org.ID})
		if err != nil {
			writeJSON(w, http.StatusOK, pageResult([]memberView{}, 0, pg))
			return
		}
		extra["userId"] = bson.M{"$in": g.MemberIDs}
	}
	members, total, err := s.queryMembers(ctx, org.ID, extra, q.Get("search"), pg.Sort, pg.skip(), int64(pg.Limit))
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pageResult(members, total, pg))
}

type memberInput struct {
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	Phone    string   `json:"phone"`
	RoleIDs  []string `json:"roleIds"`
	GroupIDs []string `json:"groupIds"`
}

func (in *memberInput) validate() (field, msg string) {
	in.Name = strings.TrimSpace(in.Name)
	in.Email = normalizeIdentifier(in.Email)
	if in.Phone != "" {
		in.Phone = normalizeIdentifier(in.Phone)
	}
	switch {
	case len(in.Name) < 2:
		return "name", "Enter the full name"
	case !emailRe.MatchString(in.Email):
		return "email", "Enter a valid email address"
	case in.Phone != "" && !phoneRe.MatchString(in.Phone):
		return "phone", "Enter a valid 10-digit mobile number"
	case len(in.RoleIDs) == 0:
		return "roleIds", "Choose at least one role"
	}
	return "", ""
}

// resolveRoles checks role IDs belong to the org (or are system roles) and are assignable by the caller.
func (s *Server) resolveRoles(ctx context.Context, p *principal, orgID bson.ObjectID, ids []string, callerPerms map[string]bool) ([]store.Role, string) {
	out := []store.Role{}
	for _, raw := range ids {
		id, ok := parseID(raw)
		if !ok {
			return nil, "Unknown role"
		}
		r, err := store.FindOne[store.Role](ctx, s.st.Roles, bson.M{"_id": id, "$or": bson.A{bson.M{"system": true}, bson.M{"orgId": orgID}}})
		if err != nil {
			return nil, "Unknown role"
		}
		if r.Key == rbac.RoleSuperAdmin {
			return nil, "Super Administrator is a platform role and can't be assigned inside an organization"
		}
		if !p.User.IsSuperAdmin {
			for _, perm := range r.Permissions {
				if !callerPerms[perm] {
					return nil, "You can't assign the role " + r.Name + " because it has permissions you don't have"
				}
			}
		}
		out = append(out, *r)
	}
	return out, ""
}

func (s *Server) resolveGroups(ctx context.Context, orgID bson.ObjectID, ids []string) ([]bson.ObjectID, string) {
	out := []bson.ObjectID{}
	for _, raw := range ids {
		id, ok := parseID(raw)
		if !ok {
			return nil, "Unknown group"
		}
		if n, _ := s.st.Groups.CountDocuments(ctx, bson.M{"_id": id, "orgId": orgID}); n == 0 {
			return nil, "Unknown group"
		}
		out = append(out, id)
	}
	return out, ""
}

type addMemberResult struct {
	Member       *memberView `json:"member"`
	Created      bool        `json:"created"` // a new user account was created
	EmailSent    bool        `json:"emailSent"`
	TempPassword string      `json:"tempPassword,omitempty"` // only returned when the welcome email could not be sent
}

// addMember creates the user if needed and adds them to the organization.
// It returns (result, httpStatus, message); status 0 means success.
func (s *Server) addMember(r *http.Request, p *principal, org *store.Organization, in memberInput) (*addMemberResult, int, string) {
	ctx := r.Context()
	perms, err := s.permissionsIn(ctx, p.User, org.ID)
	if err != nil {
		return nil, 500, err.Error()
	}
	roles, msg := s.resolveRoles(ctx, p, org.ID, in.RoleIDs, perms)
	if msg != "" {
		return nil, http.StatusBadRequest, msg
	}
	groupIDs, msg := s.resolveGroups(ctx, org.ID, in.GroupIDs)
	if msg != "" {
		return nil, http.StatusBadRequest, msg
	}
	roleIDs := make([]bson.ObjectID, 0, len(roles))
	names := []string{}
	for _, rl := range roles {
		roleIDs = append(roleIDs, rl.ID)
		names = append(names, rl.Name)
	}
	now := time.Now().UTC()
	loginURL := s.cfg.AppURL + "/login"
	res := &addMemberResult{}

	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"email": in.Email})
	switch {
	case err == nil:
		if u.IsSuperAdmin {
			return nil, http.StatusConflict, "This is a super administrator account. Super administrators manage every organization and can't be added as members."
		}
		if n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"userId": u.ID, "orgId": org.ID}); n > 0 {
			return nil, http.StatusConflict, "This person is already a member of " + org.Name
		}
		if u.Status == store.UserPending { // unfinished self sign-up: activate with a temporary password
			tmp := security.TempPassword()
			hash, _ := security.HashPassword(tmp)
			_, _ = s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, bson.M{"$set": bson.M{"status": store.UserActive, "passwordHash": hash, "mustResetPassword": true, "updatedAt": now}})
			res.Created = true
			res.EmailSent = s.mail.Send(ctx, mailer.WelcomeEmail(u.Email, u.Name, org.Name, tmp, loginURL)) == nil
			if !res.EmailSent {
				res.TempPassword = tmp
			}
		} else {
			res.EmailSent = s.mail.Send(ctx, mailer.AddedToOrgEmail(u.Email, u.Name, org.Name, strings.Join(names, ", "), loginURL)) == nil
		}
	case errors.Is(err, store.ErrNotFound):
		tmp := security.TempPassword()
		hash, err := security.HashPassword(tmp)
		if err != nil {
			return nil, 500, err.Error()
		}
		nu := store.User{Email: in.Email, Phone: in.Phone, Name: in.Name, PasswordHash: hash, Status: store.UserActive, MustResetPassword: true, CreatedAt: now, UpdatedAt: now}
		ins, err := s.st.Users.InsertOne(ctx, nu)
		if mongo.IsDuplicateKeyError(err) {
			return nil, http.StatusConflict, "A user with this email already exists"
		}
		if err != nil {
			return nil, 500, err.Error()
		}
		nu.ID = ins.InsertedID.(bson.ObjectID)
		u = &nu
		res.Created = true
		if err := s.mail.Send(ctx, mailer.WelcomeEmail(u.Email, u.Name, org.Name, tmp, loginURL)); err != nil {
			slog.Warn("Welcome email failed", "to", u.Email, "err", err)
			res.TempPassword = tmp
		} else {
			res.EmailSent = true
		}
	default:
		return nil, 500, err.Error()
	}

	if _, err := s.st.Memberships.InsertOne(ctx, store.Membership{UserID: u.ID, OrgID: org.ID, RoleIDs: roleIDs, Status: "active", InvitedBy: &p.User.ID, CreatedAt: now, UpdatedAt: now}); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return nil, http.StatusConflict, "This person is already a member of " + org.Name
		}
		return nil, 500, err.Error()
	}
	if len(groupIDs) > 0 {
		_, _ = s.st.Groups.UpdateMany(ctx, bson.M{"_id": bson.M{"$in": groupIDs}}, bson.M{"$addToSet": bson.M{"memberIds": u.ID}})
	}
	s.audit(r, p, &org.ID, "member.add", u.Email, strings.Join(names, ", "))
	ms, _ := s.listMembers(ctx, org.ID, bson.M{"userId": u.ID}, "")
	if len(ms) == 1 {
		res.Member = &ms[0]
	}
	return res, 0, ""
}

// POST /orgs/{orgId}/members
func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	var in memberInput
	if !decode(w, r, &in) {
		return
	}
	if field, msg := in.validate(); field != "" {
		writeFieldErr(w, http.StatusBadRequest, field, msg)
		return
	}
	res, status, msg := s.addMember(r, p, org, in)
	if status == 500 {
		s.internal(w, errors.New(msg))
		return
	}
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

// PATCH /orgs/{orgId}/members/{userId} { roleIds?, groupIds?, status? }
func (s *Server) handleUpdateMember(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, perms map[string]bool) {
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	var in struct {
		RoleIDs  *[]string `json:"roleIds"`
		GroupIDs *[]string `json:"groupIds"`
		Status   *string   `json:"status"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	m, err := store.FindOne[store.Membership](ctx, s.st.Memberships, bson.M{"userId": uid, "orgId": org.ID})
	if err != nil {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	set := bson.M{"updatedAt": time.Now().UTC()}
	if in.RoleIDs != nil {
		if len(*in.RoleIDs) == 0 {
			writeFieldErr(w, http.StatusBadRequest, "roleIds", "Choose at least one role")
			return
		}
		if uid == p.User.ID && !p.User.IsSuperAdmin {
			writeErr(w, http.StatusBadRequest, "You can't change your own roles")
			return
		}
		roles, msg := s.resolveRoles(ctx, p, org.ID, *in.RoleIDs, perms)
		if msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		ids := []bson.ObjectID{}
		for _, rl := range roles {
			ids = append(ids, rl.ID)
		}
		set["roleIds"] = ids
	}
	if in.Status != nil {
		if *in.Status != "active" && *in.Status != "suspended" {
			writeFieldErr(w, http.StatusBadRequest, "status", "Status must be active or suspended")
			return
		}
		if uid == p.User.ID {
			writeErr(w, http.StatusBadRequest, "You can't suspend yourself")
			return
		}
		set["status"] = *in.Status
	}
	if _, err := s.st.Memberships.UpdateOne(ctx, bson.M{"_id": m.ID}, bson.M{"$set": set}); err != nil {
		s.internal(w, err)
		return
	}
	if in.GroupIDs != nil {
		gids, msg := s.resolveGroups(ctx, org.ID, *in.GroupIDs)
		if msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		_, _ = s.st.Groups.UpdateMany(ctx, bson.M{"orgId": org.ID}, bson.M{"$pull": bson.M{"memberIds": uid}})
		if len(gids) > 0 {
			_, _ = s.st.Groups.UpdateMany(ctx, bson.M{"_id": bson.M{"$in": gids}}, bson.M{"$addToSet": bson.M{"memberIds": uid}})
		}
	}
	s.audit(r, p, &org.ID, "member.update", uid.Hex(), "")
	ms, _ := s.listMembers(ctx, org.ID, bson.M{"userId": uid}, "")
	if len(ms) == 1 {
		writeJSON(w, http.StatusOK, map[string]any{"member": ms[0]})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// DELETE /orgs/{orgId}/members/{userId} — removes access to this organization only (the account stays).
func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	if uid == p.User.ID {
		writeErr(w, http.StatusBadRequest, "You can't remove yourself")
		return
	}
	ctx := r.Context()
	res, err := s.st.Memberships.DeleteOne(ctx, bson.M{"userId": uid, "orgId": org.ID})
	if err != nil {
		s.internal(w, err)
		return
	}
	if res.DeletedCount == 0 {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	_, _ = s.st.Groups.UpdateMany(ctx, bson.M{"orgId": org.ID}, bson.M{"$pull": bson.M{"memberIds": uid}})
	_, _ = s.st.Sessions.UpdateMany(ctx, bson.M{"userId": uid, "activeOrgId": org.ID}, bson.M{"$unset": bson.M{"activeOrgId": ""}})
	s.audit(r, p, &org.ID, "member.remove", uid.Hex(), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /orgs/{orgId}/members/{userId}/reset-password — issues a new temporary password by email.
// Org admins can only do this for users who belong to their organization alone.
func (s *Server) handleResetMemberPassword(w http.ResponseWriter, r *http.Request, p *principal, org *store.Organization, _ map[string]bool) {
	uid, ok := parseID(r.PathValue("userId"))
	if !ok {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	ctx := r.Context()
	if n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"userId": uid, "orgId": org.ID}); n == 0 {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	u, err := store.FindOne[store.User](ctx, s.st.Users, bson.M{"_id": uid})
	if err != nil {
		writeErr(w, http.StatusNotFound, "Member not found")
		return
	}
	if !p.User.IsSuperAdmin {
		if u.IsSuperAdmin {
			writeErr(w, http.StatusForbidden, "You can't reset a super administrator's password")
			return
		}
		if n, _ := s.st.Memberships.CountDocuments(ctx, bson.M{"userId": uid}); n > 1 {
			writeErr(w, http.StatusForbidden, "This person also belongs to other organizations. Ask them to use “Forgot password” or contact a super administrator.")
			return
		}
	}
	out, err := s.issueTempPassword(ctx, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.audit(r, p, &org.ID, "member.reset_password", u.Email, "")
	writeJSON(w, http.StatusOK, out)
}

// issueTempPassword sets a new temporary password that must be changed at next sign-in, ends the user's
// sessions and emails it. If the email can't be sent the password is returned so an admin can share it.
func (s *Server) issueTempPassword(ctx context.Context, u *store.User) (map[string]any, error) {
	tmp := security.TempPassword()
	hash, err := security.HashPassword(tmp)
	if err != nil {
		return nil, err
	}
	if _, err := s.st.Users.UpdateOne(ctx, bson.M{"_id": u.ID}, bson.M{"$set": bson.M{"passwordHash": hash, "mustResetPassword": true, "failedLogins": 0, "updatedAt": time.Now().UTC()}, "$unset": bson.M{"lockedUntil": ""}}); err != nil {
		return nil, err
	}
	_, _ = s.st.Sessions.DeleteMany(ctx, bson.M{"userId": u.ID})
	out := map[string]any{"emailSent": true}
	if err := s.mail.Send(ctx, mailer.PasswordResetByAdminEmail(u.Email, u.Name, tmp, s.cfg.AppURL+"/login")); err != nil {
		out["emailSent"] = false
		out["tempPassword"] = tmp
	}
	return out, nil
}
