package store

import (
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

type UserStatus string

const (
	UserPending  UserStatus = "pending" // self sign-up, email not verified yet
	UserActive   UserStatus = "active"
	UserDisabled UserStatus = "disabled"
)

type User struct {
	ID                bson.ObjectID  `bson:"_id,omitempty" json:"id"`
	Email             string         `bson:"email" json:"email"`
	Phone             string         `bson:"phone,omitempty" json:"phone,omitempty"`
	Name              string         `bson:"name" json:"name"`
	PasswordHash      string         `bson:"passwordHash" json:"-"`
	ProfileType       string         `bson:"profileType,omitempty" json:"profileType,omitempty"` // student | college | corporate (from sign-up)
	Status            UserStatus     `bson:"status" json:"status"`
	IsSuperAdmin      bool           `bson:"isSuperAdmin" json:"isSuperAdmin"`
	MustResetPassword bool           `bson:"mustResetPassword" json:"mustResetPassword"`
	FailedLogins      int            `bson:"failedLogins" json:"-"`
	LockedUntil       *time.Time     `bson:"lockedUntil,omitempty" json:"-"`
	LastOrgID         *bson.ObjectID `bson:"lastOrgId,omitempty" json:"-"`
	LastLoginAt       *time.Time     `bson:"lastLoginAt,omitempty" json:"lastLoginAt,omitempty"`
	ThemeColor        string         `bson:"themeColor,omitempty" json:"themeColor,omitempty"` // personal accent; overrides the organization default
	CreatedAt         time.Time      `bson:"createdAt" json:"createdAt"`
	UpdatedAt         time.Time      `bson:"updatedAt" json:"updatedAt"`
}

type OrgType string

const (
	OrgPublic OrgType = "public" // where all self sign-ups land
	OrgTenant OrgType = "tenant" // created by the super administrator
)

type Organization struct {
	ID          bson.ObjectID  `bson:"_id,omitempty" json:"id"`
	Name        string         `bson:"name" json:"name"`
	Slug        string         `bson:"slug" json:"slug"`
	Type        OrgType        `bson:"type" json:"type"`
	Description string         `bson:"description,omitempty" json:"description,omitempty"`
	Status      string         `bson:"status" json:"status"` // active | suspended
	CreatedBy   *bson.ObjectID `bson:"createdBy,omitempty" json:"createdBy,omitempty"`
	CreatedAt   time.Time      `bson:"createdAt" json:"createdAt"`
	UpdatedAt   time.Time      `bson:"updatedAt" json:"updatedAt"`
}

// Role is either a built-in system role (OrgID nil, available in every organization)
// or a custom role owned by one organization.
type Role struct {
	ID          bson.ObjectID  `bson:"_id,omitempty" json:"id"`
	OrgID       *bson.ObjectID `bson:"orgId,omitempty" json:"orgId,omitempty"`
	Key         string         `bson:"key" json:"key"`
	Name        string         `bson:"name" json:"name"`
	Description string         `bson:"description,omitempty" json:"description,omitempty"`
	Permissions []string       `bson:"permissions" json:"permissions"`
	System      bool           `bson:"system" json:"system"`
	CreatedAt   time.Time      `bson:"createdAt" json:"createdAt"`
	UpdatedAt   time.Time      `bson:"updatedAt" json:"updatedAt"`
}

// Membership links a user to an organization with one or more roles.
type Membership struct {
	ID        bson.ObjectID   `bson:"_id,omitempty" json:"id"`
	UserID    bson.ObjectID   `bson:"userId" json:"userId"`
	OrgID     bson.ObjectID   `bson:"orgId" json:"orgId"`
	RoleIDs   []bson.ObjectID `bson:"roleIds" json:"roleIds"`
	Status    string          `bson:"status" json:"status"` // active | suspended
	InvitedBy *bson.ObjectID  `bson:"invitedBy,omitempty" json:"invitedBy,omitempty"`
	CreatedAt time.Time       `bson:"createdAt" json:"createdAt"`
	UpdatedAt time.Time       `bson:"updatedAt" json:"updatedAt"`
}

// Group is a class, batch or team inside an organization.
type Group struct {
	ID          bson.ObjectID   `bson:"_id,omitempty" json:"id"`
	OrgID       bson.ObjectID   `bson:"orgId" json:"orgId"`
	Name        string          `bson:"name" json:"name"`
	Type        string          `bson:"type" json:"type"` // class | batch | team
	Description string          `bson:"description,omitempty" json:"description,omitempty"`
	MemberIDs   []bson.ObjectID `bson:"memberIds" json:"memberIds"`
	CreatedBy   *bson.ObjectID  `bson:"createdBy,omitempty" json:"createdBy,omitempty"`
	CreatedAt   time.Time       `bson:"createdAt" json:"createdAt"`
	UpdatedAt   time.Time       `bson:"updatedAt" json:"updatedAt"`
}

type Session struct {
	ID          bson.ObjectID  `bson:"_id,omitempty"`
	TokenHash   string         `bson:"tokenHash"`
	UserID      bson.ObjectID  `bson:"userId"`
	ActiveOrgID *bson.ObjectID `bson:"activeOrgId,omitempty"`
	IP          string         `bson:"ip,omitempty"`
	UserAgent   string         `bson:"userAgent,omitempty"`
	CreatedAt   time.Time      `bson:"createdAt"`
	ExpiresAt   time.Time      `bson:"expiresAt"`
}

type OTP struct {
	ID         bson.ObjectID `bson:"_id,omitempty"`
	Identifier string        `bson:"identifier"`
	Purpose    string        `bson:"purpose"` // login | signup | reset
	CodeHash   string        `bson:"codeHash"`
	Attempts   int           `bson:"attempts"`
	CreatedAt  time.Time     `bson:"createdAt"`
	ExpiresAt  time.Time     `bson:"expiresAt"`
}

// ActionToken is a short-lived single-use token, e.g. for password reset after OTP.
type ActionToken struct {
	ID        bson.ObjectID `bson:"_id,omitempty"`
	TokenHash string        `bson:"tokenHash"`
	UserID    bson.ObjectID `bson:"userId"`
	Purpose   string        `bson:"purpose"` // reset | first_login
	CreatedAt time.Time     `bson:"createdAt"`
	ExpiresAt time.Time     `bson:"expiresAt"`
}

type SMTPSettings struct {
	Key               string         `bson:"_id"` // always "smtp"
	Host              string         `bson:"host"`
	Port              int            `bson:"port"`
	Secure            bool           `bson:"secure"`
	Username          string         `bson:"username"`
	PasswordEncrypted string         `bson:"passwordEncrypted"`
	From              string         `bson:"from"`
	UpdatedBy         *bson.ObjectID `bson:"updatedBy,omitempty"`
	UpdatedAt         time.Time      `bson:"updatedAt"`
}

type AuditEntry struct {
	ID        bson.ObjectID  `bson:"_id,omitempty" json:"id"`
	ActorID   *bson.ObjectID `bson:"actorId,omitempty" json:"actorId,omitempty"`
	ActorName string         `bson:"actorName,omitempty" json:"actorName,omitempty"`
	OrgID     *bson.ObjectID `bson:"orgId,omitempty" json:"orgId,omitempty"`
	Action    string         `bson:"action" json:"action"`
	Target    string         `bson:"target,omitempty" json:"target,omitempty"`
	Detail    string         `bson:"detail,omitempty" json:"detail,omitempty"`
	IP        string         `bson:"ip,omitempty" json:"ip,omitempty"`
	CreatedAt time.Time      `bson:"createdAt" json:"createdAt"`
}

// Branding is an organization's look in the LMS. The Public organization's branding is the platform default.
type Branding struct {
	OrgID          bson.ObjectID  `bson:"_id"`
	NamePart1      string         `bson:"namePart1"`
	NamePart2      string         `bson:"namePart2"`
	ThemeColor     string         `bson:"themeColor"`
	Logo           []byte         `bson:"logo,omitempty"`
	LogoVersion    int64          `bson:"logoVersion"`
	Favicon        []byte         `bson:"favicon,omitempty"`
	FaviconVersion int64          `bson:"faviconVersion"`
	UpdatedBy      *bson.ObjectID `bson:"updatedBy,omitempty"`
	UpdatedAt      time.Time      `bson:"updatedAt"`
}

// PortalSettings control the public portal (self sign-up and contact details). Stored as settings/_id "portal".
type PortalSettings struct {
	AllowSignup  bool     `bson:"allowSignup" json:"allowSignup"`
	SignupTypes  []string `bson:"signupTypes" json:"signupTypes"` // student | college | corporate
	SignupRole   string   `bson:"signupRole" json:"signupRole"`   // learner | tutor
	SupportEmail string   `bson:"supportEmail" json:"supportEmail"`
	SupportPhone string   `bson:"supportPhone" json:"supportPhone"`
	Announcement string   `bson:"announcement" json:"announcement"` // shown on the sign-in screen when set
}

// SecurityPolicy applies to every user on the platform. Stored as settings/_id "security".
type SecurityPolicy struct {
	SessionHours      int  `bson:"sessionHours" json:"sessionHours"`
	OTPMinutes        int  `bson:"otpMinutes" json:"otpMinutes"`
	MaxFailedLogins   int  `bson:"maxFailedLogins" json:"maxFailedLogins"`
	LockoutMinutes    int  `bson:"lockoutMinutes" json:"lockoutMinutes"`
	MinPasswordLength int  `bson:"minPasswordLength" json:"minPasswordLength"`
	LoginOTP          bool `bson:"loginOtp" json:"loginOtp"` // ask for an emailed code after the password
}
