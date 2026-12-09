// Package store holds the MongoDB connection, collections and indexes.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type Store struct {
	Client *mongo.Client
	DB     *mongo.Database

	Users       *mongo.Collection
	Orgs        *mongo.Collection
	Roles       *mongo.Collection
	Memberships *mongo.Collection
	Groups      *mongo.Collection
	Sessions    *mongo.Collection
	OTPs        *mongo.Collection
	Tokens      *mongo.Collection
	Settings    *mongo.Collection
	Audit       *mongo.Collection
	Branding    *mongo.Collection
}

var ErrNotFound = errors.New("not found")

// CollectionNames lists the collections this service owns.
var CollectionNames = []string{"users", "organizations", "roles", "memberships", "groups", "sessions", "otps", "action_tokens", "settings", "audit_logs", "branding"}

func Connect(ctx context.Context, uri, dbName string) (*Store, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(uri).SetAppName("eduencrafters-auth").SetServerSelectionTimeout(15 * time.Second))
	if err != nil {
		return nil, err
	}
	if err := client.Ping(ctx, nil); err != nil {
		return nil, fmt.Errorf("mongo ping: %w", err)
	}
	db := client.Database(dbName)
	s := &Store{
		Client:      client,
		DB:          db,
		Users:       db.Collection("users"),
		Orgs:        db.Collection("organizations"),
		Roles:       db.Collection("roles"),
		Memberships: db.Collection("memberships"),
		Groups:      db.Collection("groups"),
		Sessions:    db.Collection("sessions"),
		OTPs:        db.Collection("otps"),
		Tokens:      db.Collection("action_tokens"),
		Settings:    db.Collection("settings"),
		Audit:       db.Collection("audit_logs"),
		Branding:    db.Collection("branding"),
	}
	return s, s.ensureIndexes(ctx)
}

func idx(keys bson.D, unique bool) mongo.IndexModel {
	o := options.Index()
	if unique {
		o.SetUnique(true)
	}
	return mongo.IndexModel{Keys: keys, Options: o}
}

func ttl(field string) mongo.IndexModel {
	return mongo.IndexModel{Keys: bson.D{{Key: field, Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}
}

func (s *Store) ensureIndexes(ctx context.Context) error {
	sets := []struct {
		c   *mongo.Collection
		ims []mongo.IndexModel
	}{
		{s.Users, []mongo.IndexModel{idx(bson.D{{Key: "email", Value: 1}}, true), idx(bson.D{{Key: "phone", Value: 1}}, false)}},
		{s.Orgs, []mongo.IndexModel{idx(bson.D{{Key: "slug", Value: 1}}, true)}},
		{s.Roles, []mongo.IndexModel{idx(bson.D{{Key: "orgId", Value: 1}, {Key: "key", Value: 1}}, true)}},
		{s.Memberships, []mongo.IndexModel{idx(bson.D{{Key: "userId", Value: 1}, {Key: "orgId", Value: 1}}, true), idx(bson.D{{Key: "orgId", Value: 1}}, false)}},
		{s.Groups, []mongo.IndexModel{idx(bson.D{{Key: "orgId", Value: 1}, {Key: "name", Value: 1}}, true)}},
		{s.Sessions, []mongo.IndexModel{idx(bson.D{{Key: "tokenHash", Value: 1}}, true), idx(bson.D{{Key: "userId", Value: 1}}, false), ttl("expiresAt")}},
		{s.OTPs, []mongo.IndexModel{idx(bson.D{{Key: "identifier", Value: 1}, {Key: "purpose", Value: 1}}, false), ttl("expiresAt")}},
		{s.Tokens, []mongo.IndexModel{idx(bson.D{{Key: "tokenHash", Value: 1}}, true), ttl("expiresAt")}},
		{s.Audit, []mongo.IndexModel{idx(bson.D{{Key: "createdAt", Value: -1}}, false), idx(bson.D{{Key: "orgId", Value: 1}, {Key: "createdAt", Value: -1}}, false)}},
		{s.Users, []mongo.IndexModel{idx(bson.D{{Key: "createdAt", Value: -1}}, false)}},
		{s.Groups, []mongo.IndexModel{idx(bson.D{{Key: "memberIds", Value: 1}}, false)}},
	}
	for _, x := range sets {
		if _, err := x.c.Indexes().CreateMany(ctx, x.ims); err != nil {
			return fmt.Errorf("indexes on %s: %w", x.c.Name(), err)
		}
	}
	return nil
}

// FindOne decodes a single document, returning ErrNotFound when nothing matches.
func FindOne[T any](ctx context.Context, c *mongo.Collection, filter any) (*T, error) {
	var out T
	err := c.FindOne(ctx, filter).Decode(&out)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// FindAll decodes every matching document.
func FindAll[T any](ctx context.Context, c *mongo.Collection, filter any, opts ...options.Lister[options.FindOptions]) ([]T, error) {
	cur, err := c.Find(ctx, filter, opts...)
	if err != nil {
		return nil, err
	}
	out := []T{}
	if err := cur.All(ctx, &out); err != nil {
		return nil, err
	}
	return out, nil
}
