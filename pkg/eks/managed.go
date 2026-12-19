package eks

import "strings"

// managedPolicies has, for the AWS managed policies that give broad administrative access, the statement that
// allows the dangerous actions. Other policies of AWS are not known here.
var managedPolicies = map[string]Statement{
	"AdministratorAccess": {Effect: "Allow", Actions: []string{"*"}, Resources: []string{"*"}},
	"IAMFullAccess":       {Effect: "Allow", Actions: []string{"iam:*"}, Resources: []string{"*"}},
	"PowerUserAccess":     {Effect: "Allow", NotActions: []string{"iam:*", "organizations:*", "account:*"}, Resources: []string{"*"}},
}

// managedPolicy returns the AWS managed policy with that ARN, in any partition, or nil when it is not one of
// managedPolicies. source is where it is attached.
func managedPolicy(arn string, source Source) *Document {
	_, name, _ := strings.Cut(arn, ":iam::aws:policy/")
	statement, ok := managedPolicies[name]
	if !ok {
		return nil
	}
	statement.Source = source
	return &Document{Name: strings.ReplaceAll(arn, Unknown, "*"), Statements: []Statement{statement}, Source: source}
}

// link is a policy that a role has, or that is attached to no known role at source.
type link struct {
	role   *Role
	policy string
	source Source
}

// link adds the policy to the role, unless the role has it already. Without a role it is unattached.
func (s *scope) link(role *Role, document *Document) {
	key := link{role: role, policy: document.Name}
	if role == nil {
		key.source = document.Source
	}
	if s.links[key] {
		return
	}
	s.links[key] = true
	if role == nil {
		s.inv.Unattached = append(s.inv.Unattached, document)
	} else {
		role.Policies = append(role.Policies, document)
	}
}

// unsupportedKinds are the resources of the Cloud Control provider that hold IAM policies.
var unsupportedKinds = []string{
	"awscc_iam_role", "awscc_iam_role_policy", "awscc_iam_managed_policy",
	"awscc_iam_user", "awscc_iam_user_policy", "awscc_iam_group", "awscc_iam_group_policy",
}

const unsupported = "%s is not supported; its policies are not audited completely"
