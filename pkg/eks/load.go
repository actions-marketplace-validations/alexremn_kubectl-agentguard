package eks

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// maxFileSize is far above any real Terraform or JSON file and keeps a hostile one from exhausting memory.
const maxFileSize = 20 << 20

// Load reads the IAM roles, policies and Pod Identity associations defined in the *.tf, *.tofu and *.json files
// under dir. Nothing is executed and nothing outside dir is read; what cannot be resolved statically is named in
// Inventory.Warnings. Every directory is a scope of its own: names and addresses resolve only within it.
func Load(dir string) (*Inventory, error) {
	inv := &Inventory{}
	scopes, err := findFiles(dir, inv)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		return nil, fmt.Errorf("no *.tf, *.tofu or *.json files found in %s", dir)
	}
	for _, files := range scopes {
		s := &scope{inv: inv}
		if err := s.load(files); err != nil {
			return nil, err
		}
		inv.Roles = append(inv.Roles, s.roles...)
	}
	slices.Sort(inv.Warnings)
	inv.Warnings = slices.Compact(inv.Warnings)
	return inv, nil
}

// findFiles returns the files to read, grouped by directory, in lexical order.
func findFiles(dir string, inv *Inventory) ([][]string, error) {
	if dir != "" { // Clean would make it the working directory
		dir = filepath.Clean(dir) // Lstat follows a link that is written with a trailing slash
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (symlinks are not followed)", dir)
	}
	byDir := map[string][]string{}
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir():
			// .git has no configuration, and .terraform is a cache: the providers and modules that "terraform init"
			// downloads. Any other hidden directory may hold policies and is read.
			if path != dir && (entry.Name() == ".git" || entry.Name() == ".terraform") {
				return filepath.SkipDir
			}
		case entry.Type()&fs.ModeSymlink != 0:
			inv.warnf("%s: symlinks are not followed; not audited", displayPath(path))
		case entry.Type().IsRegular() && (isTerraform(path) || isJSON(path)):
			byDir[filepath.Dir(path)] = append(byDir[filepath.Dir(path)], path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	scopes := make([][]string, 0, len(dirs))
	for _, d := range dirs {
		scopes = append(scopes, byDir[d])
	}
	return scopes, nil
}

func isTerraform(path string) bool {
	return strings.HasSuffix(path, ".tf") || strings.HasSuffix(path, ".tofu")
}

func isJSON(path string) bool { return strings.HasSuffix(path, ".json") }

func readFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("%s: file is larger than %d MiB", displayPath(path), maxFileSize>>20)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	return content, nil
}

// displayPath is path relative to the working directory when it is under it, else absolute; slash-separated.
func displayPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	if wd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(wd, abs); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

func (inv *Inventory) warnf(format string, args ...any) {
	inv.Warnings = append(inv.Warnings, fmt.Sprintf(format, args...))
}

// scope is one directory while it is read.
type scope struct {
	inv          *Inventory
	roles        []*Role
	associations []namedAssociation
}

// namedAssociation is an association whose role may be known only by name until the whole directory is read.
type namedAssociation struct {
	Association
	roleName string
	label    string // for warnings
}

func (s *scope) load(files []string) error {
	if err := s.loadTerraform(files); err != nil {
		return err
	}
	for _, path := range files {
		if !isJSON(path) {
			continue
		}
		if err := s.loadJSON(path); err != nil {
			return err
		}
	}
	s.mergeRoles()
	s.linkAssociations()
	return nil
}

// mergeRoles joins the roles of the directory that were read in parts: "aws iam" prints the trust policy and
// the role policies with separate commands. Two trust policies, however, are two roles (say, of two accounts).
// It is not known which of them a part without a trust policy belongs to, so it is audited under each, apart
// from their own policies: neither trust policy and no Deny of one role may vouch for the other.
func (s *scope) mergeRoles() {
	var whole, parts []*Role
	for _, role := range s.roles {
		if role.Trust != nil || role.Name == "" {
			whole = append(whole, role)
		} else {
			parts = append(parts, role)
		}
	}
	s.roles = slices.Clone(whole)
	withoutTrust := map[string]*Role{}
	for _, part := range parts {
		candidates := rolesNamed(whole, part.Name)
		if len(candidates) == 0 {
			if known := withoutTrust[part.Name]; known != nil {
				candidates = []*Role{known}
			}
		}
		switch len(candidates) {
		case 0:
			withoutTrust[part.Name] = part
			s.roles = append(s.roles, part)
		case 1:
			candidates[0].Policies = append(candidates[0].Policies, part.Policies...)
		default:
			s.addAmbiguous(part, candidates)
		}
	}
}

func (s *scope) addAmbiguous(part *Role, candidates []*Role) {
	if len(part.Policies) == 0 {
		return
	}
	s.inv.warnf("%s: role %q is ambiguous: %d roles of this directory have that name; its policies are audited under each of them",
		part.Source.File, part.Name, len(candidates))
	for _, role := range candidates {
		s.roles = append(s.roles, &Role{
			Name: role.Name, Address: role.Address, Trust: role.Trust, Policies: part.Policies, Source: part.Source,
		})
	}
}

func (s *scope) linkAssociations() {
	for _, a := range s.associations {
		if a.Namespace == "" || a.ServiceAccount == "" {
			s.inv.warnf("%s: namespace or service_account is not statically resolvable; association ignored", a.label)
			continue
		}
		roles := rolesNamed(s.roles, a.roleName)
		if a.Role != nil {
			roles = []*Role{a.Role}
		}
		if len(roles) == 0 {
			s.inv.warnf("%s: role_arn does not name a role of this directory; association ignored", a.label)
		}
		for _, role := range roles {
			a.Role = role
			s.inv.Associations = append(s.inv.Associations, a.Association)
		}
	}
}

// roleNameOf returns the role name of an IAM role ARN of which the part before the role may be unknown:
// "arn:aws:iam::${local.account}:role/team/agent". It returns "" when the name or its path is not known.
func roleNameOf(arn string) string {
	if isKnown(arn) {
		return RoleNameFromARN(arn)
	}
	const marker = ":role/"
	i := strings.LastIndex(arn, marker)
	if i < 0 || !isKnown(arn[i:]) {
		return ""
	}
	return arn[strings.LastIndex(arn, "/")+1:]
}

func rolesNamed(roles []*Role, name string) []*Role {
	var named []*Role
	for _, role := range roles {
		if name != "" && role.Name == name {
			named = append(named, role)
		}
	}
	return named
}
