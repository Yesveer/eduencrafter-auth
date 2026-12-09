// Package rbac defines permissions and the built-in roles.
package rbac

// Permissions are checked per organization. Super administrators bypass every check.
const (
	PlatformManage = "platform.manage" // super administrator only: organizations, portal settings
	OrgView        = "org.view"
	UsersView      = "users.view"
	UsersManage    = "users.manage"
	GroupsView     = "groups.view"
	GroupsManage   = "groups.manage"
	RolesManage    = "roles.manage"
	AuditView      = "audit.view"
	OrgSettings    = "org.settings" // LMS settings: logo, favicon, product name, theme colour
	CoursesView    = "courses.view"   // reserved for the courses service
	CoursesManage  = "courses.manage" // reserved for the courses service
)

type PermissionInfo struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// Assignable lists permissions that can be put on custom roles (never platform.manage).
var Assignable = []PermissionInfo{
	{OrgView, "View organization", "See the organization dashboard and details"},
	{UsersView, "View users", "See members of the organization"},
	{UsersManage, "Manage users", "Add, edit, remove members and reset their passwords"},
	{GroupsView, "View groups", "See classes, batches and teams"},
	{GroupsManage, "Manage groups", "Create classes/batches and manage their members"},
	{RolesManage, "Manage roles", "Create custom roles and set permissions"},
	{AuditView, "View activity log", "See who changed what in the organization"},
	{OrgSettings, "LMS settings", "Change the organization's logo, favicon, product name and theme colour"},
	{CoursesView, "View courses", "Access course content (courses service)"},
	{CoursesManage, "Manage courses", "Create and edit courses (courses service)"},
}

func IsAssignable(p string) bool {
	for _, a := range Assignable {
		if a.Key == p {
			return true
		}
	}
	return false
}

const (
	RoleSuperAdmin = "super_admin"
	RoleOrgAdmin   = "org_admin"
	RoleTutor      = "tutor"
	RoleLearner    = "learner"
)

type DefaultRole struct {
	Key, Name, Description string
	Permissions            []string
}

var Defaults = []DefaultRole{
	{RoleSuperAdmin, "Super Administrator", "Platform owner: manages every organization and the portal. Not a member of any organization.", []string{PlatformManage, OrgView, UsersView, UsersManage, GroupsView, GroupsManage, RolesManage, AuditView, OrgSettings, CoursesView, CoursesManage}},
	{RoleOrgAdmin, "Organization Admin", "Manages users, groups and roles in their organization", []string{OrgView, UsersView, UsersManage, GroupsView, GroupsManage, RolesManage, AuditView, OrgSettings, CoursesView, CoursesManage}},
	{RoleTutor, "Tutor", "Teaches classes and sees their learners", []string{OrgView, UsersView, GroupsView, CoursesView, CoursesManage}},
	{RoleLearner, "Learner", "Takes courses, labs and assessments", []string{OrgView, CoursesView}},
}
