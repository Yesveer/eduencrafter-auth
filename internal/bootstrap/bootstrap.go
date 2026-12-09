// Package bootstrap seeds the database at startup: default roles, the public organization and the super administrator.
package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/webxterm/eduencrafters-lms/auth/internal/config"
	"github.com/webxterm/eduencrafters-lms/auth/internal/rbac"
	"github.com/webxterm/eduencrafters-lms/auth/internal/security"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

const PublicOrgSlug = "public"

func Run(ctx context.Context, st *store.Store, cfg *config.Config) error {
	now := time.Now().UTC()

	// 1) Built-in roles: upsert so permission changes in code reach existing databases.
	for _, d := range rbac.Defaults {
		_, err := st.Roles.UpdateOne(ctx,
			bson.M{"key": d.Key, "system": true, "orgId": bson.M{"$exists": false}},
			bson.M{
				"$set":         bson.M{"name": d.Name, "description": d.Description, "permissions": d.Permissions, "updatedAt": now},
				"$setOnInsert": bson.M{"key": d.Key, "system": true, "createdAt": now},
			},
			options.UpdateOne().SetUpsert(true))
		if err != nil {
			return err
		}
	}

	keys := make([]string, 0, len(rbac.Defaults))
	for _, d := range rbac.Defaults {
		keys = append(keys, d.Name)
	}
	slog.Info("Default roles ready", "roles", keys)

	// 2) Public organization for self sign-ups.
	_, err := st.Orgs.UpdateOne(ctx, bson.M{"slug": PublicOrgSlug},
		bson.M{"$setOnInsert": bson.M{
			"name": "Public", "slug": PublicOrgSlug, "type": store.OrgPublic, "status": "active",
			"description": "Everyone who signs up on their own joins here as a Learner.",
			"createdAt":   now, "updatedAt": now,
		}}, options.UpdateOne().SetUpsert(true))
	if err != nil {
		return err
	}
	slog.Info("Public organization ready", "slug", PublicOrgSlug, "note", "self sign-ups join here as Learner")

	// 3) Super administrator: create once; if the email already exists, skip creation.
	existing, err := store.FindOne[store.User](ctx, st.Users, bson.M{"email": cfg.SuperAdminEmail})
	switch {
	case err == nil:
		if !existing.IsSuperAdmin {
			_, _ = st.Users.UpdateOne(ctx, bson.M{"_id": existing.ID}, bson.M{"$set": bson.M{"isSuperAdmin": true, "updatedAt": now}})
			slog.Info("Super administrator ready", "email", cfg.SuperAdminEmail, "note", "existing user promoted to super administrator")
		} else {
			slog.Info("Super administrator ready", "email", cfg.SuperAdminEmail, "note", "already exists, creation skipped")
		}
	case errors.Is(err, store.ErrNotFound):
		hash, err := security.HashPassword(cfg.SuperAdminPassword)
		if err != nil {
			return err
		}
		_, err = st.Users.InsertOne(ctx, store.User{
			Email: cfg.SuperAdminEmail, Name: cfg.SuperAdminName, PasswordHash: hash,
			Status: store.UserActive, IsSuperAdmin: true, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			return err
		}
		slog.Info("Super administrator created", "email", cfg.SuperAdminEmail, "note", "sign in and change the bootstrap password")
	default:
		return err
	}

	// 4) Super administrators run the platform and are never members of an organization.
	supers, err := store.FindAll[store.User](ctx, st.Users, bson.M{"isSuperAdmin": true})
	if err != nil {
		return err
	}
	ids := make([]bson.ObjectID, 0, len(supers))
	for _, u := range supers {
		ids = append(ids, u.ID)
	}
	if len(ids) > 0 {
		res, err := st.Memberships.DeleteMany(ctx, bson.M{"userId": bson.M{"$in": ids}})
		if err != nil {
			return err
		}
		_, _ = st.Groups.UpdateMany(ctx, bson.M{}, bson.M{"$pull": bson.M{"memberIds": bson.M{"$in": ids}}})
		_, _ = st.Sessions.UpdateMany(ctx, bson.M{"userId": bson.M{"$in": ids}}, bson.M{"$unset": bson.M{"activeOrgId": ""}})
		if res.DeletedCount > 0 {
			slog.Info("Super administrators removed from organizations", "memberships", res.DeletedCount, "note", "super administrators work at platform level")
		}
	}
	return nil
}
