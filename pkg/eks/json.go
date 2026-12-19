package eks

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// jsonFile collects the IAM objects of one JSON file: a raw policy, the output of "aws iam" commands or of
// "terraform show -json", or anything else that has policy documents in it.
type jsonFile struct {
	*scope
	source Source
	roles  map[string]*Role // by role name
	order  []*Role
}

func (s *scope) loadJSON(path string) error {
	content, err := readFile(path)
	if err != nil {
		return err
	}
	name := displayPath(path)
	var root any
	if err := json.Unmarshal(content, &root); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if strings.HasSuffix(name, ".tf.json") {
		s.inv.warnf("%s: Terraform JSON syntax is not supported: only complete policy documents in it are audited", name)
	}
	// ponytail: encoding/json gives no positions, so everything is on line 1; a token scanner would replace it.
	f := &jsonFile{scope: s, source: Source{File: name, Line: 1}, roles: map[string]*Role{}}
	location := "$"
	if plan, ok := root.(map[string]any); ok && plan["planned_values"] != nil {
		// The rest of a plan repeats these resources as they were before the change.
		root, location = plan["planned_values"], "$.planned_values"
	}
	f.walk(root, location, nil)
	for _, role := range f.order {
		s.mergeRole(role)
	}
	return nil
}

// mergeRole adds a role read from a JSON file. "aws iam" prints the trust policy and the role policies with
// separate commands, so a role may be spread over files; two trust policies, however, are two roles (say, of
// two accounts), and one must not vouch for the other.
func (s *scope) mergeRole(role *Role) {
	for _, known := range s.rolesNamed(role.Name) {
		if known.Trust == nil || role.Trust == nil {
			if known.Trust == nil {
				known.Trust = role.Trust
			}
			known.Policies = append(known.Policies, role.Policies...)
			return
		}
	}
	s.roles = append(s.roles, role)
}

// walk looks for policy documents in v. role is the role of the nearest ancestor that names one, or nil.
func (f *jsonFile) walk(v any, path string, role *Role) {
	if raw, ok := asPolicy(v); ok {
		f.addPolicy(raw, path, role)
		return
	}
	switch v := v.(type) {
	case []any:
		for i, item := range v {
			f.walk(item, fmt.Sprintf("%s[%d]", path, i), role)
		}
	case map[string]any:
		if v["IsDefaultVersion"] == false { // an old version of a managed policy: not in force
			return
		}
		resourceType, _ := v["type"].(string)
		if values, ok := v["values"].(map[string]any); ok {
			address, _ := v["address"].(string)
			if f.addResource(resourceType, address, values, path+".values", role) {
				return
			}
		}
		trust := ""
		if name, ok := v["RoleName"].(string); ok && name != "" {
			role, trust = f.role(name), "AssumeRolePolicyDocument"
			f.addTrust(role, v, path, trust)
		}
		f.walkMembers(v, path, role, trust)
	}
}

// walkMembers walks the members of object, in order, except the one named skip.
func (f *jsonFile) walkMembers(object map[string]any, path string, role *Role, skip string) {
	for _, key := range slices.Sorted(maps.Keys(object)) {
		if key != skip {
			f.walk(object[key], path+"."+key, role)
		}
	}
}

// addResource reads one resource of "terraform show -json". It returns false when there is nothing special
// about the type.
func (f *jsonFile) addResource(resourceType, address string, values map[string]any, path string, role *Role) bool {
	text := func(key string) string { s, _ := values[key].(string); return s }
	switch resourceType {
	case "aws_iam_policy_document":
		// The resource that uses the document has a copy of it.
	case "aws_iam_role":
		role = f.role(text("name"))
		if role.Name == "" {
			role.Address = address // all there is to tell the role by
		}
		if values["assume_role_policy"] == nil {
			f.warnUnresolved(path+".assume_role_policy", address)
		}
		f.addTrust(role, values, path, "assume_role_policy")
		f.walkMembers(values, path, role, "assume_role_policy")
	case "aws_iam_role_policy", "aws_iam_policy":
		if name := text("role"); name != "" {
			role = f.role(name)
		}
		raw, ok := asPolicy(values["policy"])
		if !ok {
			f.warnUnresolved(path+".policy", address)
			return true
		}
		f.addPolicy(raw, path+".policy", role)
	case "aws_eks_pod_identity_association":
		f.associations = append(f.associations, namedAssociation{
			Association: Association{
				ClusterName: text("cluster_name"), Namespace: text("namespace"), ServiceAccount: text("service_account"), Source: f.source,
			},
			roleName: RoleNameFromARN(text("role_arn")),
			label:    f.source.File + "#" + path + ": " + address,
		})
	default:
		return false
	}
	return true
}

// role returns the role of that name in this file.
func (f *jsonFile) role(name string) *Role {
	role := f.roles[name]
	if role == nil || name == "" {
		role = &Role{Name: name, Source: f.source}
		f.roles[name] = role
		f.order = append(f.order, role)
	}
	return role
}

// addTrust sets the trust policy of role from a member of object.
func (f *jsonFile) addTrust(role *Role, object map[string]any, path, member string) {
	if object[member] == nil {
		return
	}
	path += "." + member
	raw, ok := asPolicy(object[member])
	if !ok {
		f.warnUnresolved(path, "AssumeRolePolicyDocument")
		return
	}
	trust := f.document(raw, path)
	switch {
	case role.Trust == nil:
		role.Trust = trust
	case !reflect.DeepEqual(role.Trust.Statements, trust.Statements):
		f.inv.warnf("%s: role %q has more than one trust policy in this file; only the first one is used", trust.Name, role.Name)
	}
}

// addPolicy links an identity policy to role. A policy with principals is a resource policy and ignored.
func (f *jsonFile) addPolicy(raw map[string]any, path string, role *Role) {
	if decodePolicy(raw, f.source).hasPrincipal {
		return
	}
	document := f.document(raw, path)
	if role == nil {
		f.inv.Unattached = append(f.inv.Unattached, document)
		return
	}
	role.Policies = append(role.Policies, document)
}

func (f *jsonFile) document(raw map[string]any, path string) *Document {
	policy := decodePolicy(raw, f.source)
	name := f.source.File + "#" + path
	for _, problem := range policy.problems {
		f.inv.warnf("%s: %s", name, problem)
	}
	return &Document{Name: name, Statements: policy.statements, Source: f.source}
}

func (f *jsonFile) warnUnresolved(path, object string) {
	f.inv.warnf("%s#%s: %s: policy is not statically resolvable (not a policy document, or only known after apply); not audited",
		f.source.File, path, object)
}
