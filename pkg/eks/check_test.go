package eks

import (
	"reflect"
	"testing"
)

// unattached is an inventory of one policy that belongs to no role.
func unattached(statements ...Statement) *Inventory {
	return &Inventory{Unattached: []*Document{{Name: "policy", Statements: statements}}}
}

func allow(actions ...string) Statement {
	return Statement{Effect: "Allow", Actions: actions, Resources: []string{"*"}}
}

func deny(actions ...string) Statement {
	return Statement{Effect: "Deny", Actions: actions, Resources: []string{"*"}}
}

func with(s Statement, change func(*Statement)) Statement {
	change(&s)
	return s
}

const (
	passRole          = "iam:PassRole"
	createAssociation = "eks:CreatePodIdentityAssociation"
)

func TestCheck_MatchesTheActionsAStatementAllows(t *testing.T) {
	tests := []struct {
		name       string
		statements []Statement
		want       []string
	}{
		{"exact", []Statement{allow(passRole)}, []string{passRole}},
		{"another case", []Statement{allow("IAM:passrole")}, []string{passRole}},
		{"both, sorted", []Statement{allow(passRole, createAssociation)}, []string{createAssociation, passRole}},
		{"service wildcard", []Statement{allow("iam:*")}, []string{passRole}},
		{"full wildcard", []Statement{allow("*")}, []string{createAssociation, passRole}},
		{"prefix wildcard", []Statement{allow("iam:Pass*")}, []string{passRole}},
		{"inner wildcard", []Statement{allow("eks:*Identity*tion")}, []string{createAssociation}},
		{"question mark", []Statement{allow("iam:Pass?ole")}, []string{passRole}},
		{"question mark needs a character", []Statement{allow("iam:PassRole?")}, nil},
		{"longer action", []Statement{allow("iam:PassRoles")}, nil},
		{"unrelated", []Statement{allow("iam:GetRole", "eks:Describe*")}, nil},
		{"NotAction of other actions", []Statement{{Effect: "Allow", NotActions: []string{"s3:*"}}}, []string{createAssociation, passRole}},
		{"NotAction of one of them", []Statement{{Effect: "Allow", NotActions: []string{"iam:*"}}}, []string{createAssociation}},
		{"NotAction of both", []Statement{{Effect: "Allow", NotActions: []string{"iam:pass*", "EKS:*"}}}, nil},
		{"only a Deny", []Statement{deny("*")}, nil},

		{"unconditional Deny", []Statement{allow("*"), deny(passRole)}, []string{createAssociation}},
		{"Deny without Resource", []Statement{allow(passRole), {Effect: "Deny", Actions: []string{"iam:*"}}}, nil},
		{"Deny by NotAction", []Statement{allow("*"), {Effect: "Deny", NotActions: []string{"eks:*"}}}, []string{createAssociation}},
		{"conditional Deny", []Statement{allow(passRole), with(deny(passRole), func(s *Statement) {
			s.Conditions = []Condition{{Operator: "Bool", Key: "aws:MultiFactorAuthPresent", Values: []string{"false"}}}
		})}, []string{passRole}},
		{"Deny on one resource", []Statement{allow(passRole), with(deny(passRole), func(s *Statement) {
			s.Resources = []string{"arn:aws:iam::123456789012:role/admin"}
		})}, []string{passRole}},
		{"Deny with NotResource", []Statement{allow(passRole), with(deny(passRole), func(s *Statement) {
			s.Resources = []string{}
		})}, []string{passRole}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, v := range Check(unattached(tt.statements...)) {
				got = append(got, v.Actions...)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("actions = %q, want %q", got, tt.want)
			}
		})
	}
}

// Whether a role really has another policy, with its Deny, cannot be told from the files.
func TestCheck_ADenyCoversOnlyItsOwnDocument(t *testing.T) {
	denying := &Document{Name: "deny", Statements: []Statement{deny(passRole)}}
	both := &Document{Name: "both", Statements: []Statement{allow(passRole), deny(passRole)}}
	partlyRead := &Document{Name: "partly read", Statements: both.Statements, Incomplete: true} // the rest may override the Deny
	tests := []struct {
		name     string
		policies []*Document
		want     int
	}{
		{"in the same document", []*Document{both}, 0},
		{"in another policy of the role", []*Document{{Name: "allow", Statements: []Statement{allow(passRole)}}, denying}, 1},
		{"in a document that is not known completely", []*Document{partlyRead}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Check(&Inventory{Roles: []*Role{{Name: "agent", Policies: tt.policies}}}); len(got) != tt.want {
				t.Errorf("violations = %q, want %d", summaries(got), tt.want)
			}
		})
	}
}

func TestCheck_AcceptsOnlyConditionsThatRequireTheTags(t *testing.T) {
	const cluster, namespace = "aws:PrincipalTag/eks-cluster-name", "aws:PrincipalTag/kubernetes-namespace"
	pin := func(operator, key string, values ...string) Condition {
		return Condition{Operator: operator, Key: key, Values: values}
	}
	tests := []struct {
		name       string
		conditions []Condition
		resources  []string
		missing    []string // nil: no violation
	}{
		{name: "StringEquals", conditions: []Condition{pin("StringEquals", cluster, "c"), pin("StringEquals", namespace, "n")}},
		{name: "StringEqualsIgnoreCase", conditions: []Condition{pin("StringEqualsIgnoreCase", cluster, "c"), pin("StringEqualsIgnoreCase", namespace, "n")}},
		{name: "StringLike", conditions: []Condition{pin("StringLike", cluster, "c-*"), pin("StringLike", namespace, "n")}},
		{name: "ForAnyValue:StringEquals", conditions: []Condition{pin("ForAnyValue:StringEquals", cluster, "c"), pin("foranyvalue:stringequals", namespace, "n")}},
		{name: "key in another case", conditions: []Condition{pin("StringEquals", "AWS:principaltag/EKS-cluster-name", "c"), pin("StringEquals", namespace, "n")}},
		{name: "cluster ARN", conditions: []Condition{pin("StringEquals", "aws:PrincipalTag/eks-cluster-arn", "arn"), pin("StringEquals", namespace, "n")}},
		{name: "value known at plan time", conditions: []Condition{pin("StringEquals", cluster, Unknown), pin("StringEquals", namespace, Unknown)}},
		{name: "variables in a condition value", conditions: []Condition{
			pin("StringLike", "iam:PassedToService", "${aws:PrincipalTag/eks-cluster-name}-${AWS:PrincipalTag/Kubernetes-Namespace}"),
		}},
		{name: "variables in a resource", resources: []string{"arn:aws:iam::1:role/${aws:PrincipalTag/eks-cluster-arn}/${aws:PrincipalTag/kubernetes-namespace}"}},
		{name: "variables in every resource", resources: []string{
			"arn:aws:iam::1:role/${aws:PrincipalTag/eks-cluster-name}/${aws:PrincipalTag/kubernetes-namespace}/*",
			"arn:aws:iam::2:role/${aws:PrincipalTag/kubernetes-namespace}/${aws:PrincipalTag/eks-cluster-name}/*",
		}},
		{name: "variables in every condition value", conditions: []Condition{
			pin("StringEquals", "iam:ResourceTag/ns", "a-${aws:PrincipalTag/kubernetes-namespace}", "b-${aws:PrincipalTag/kubernetes-namespace}"),
			pin("StringEquals", cluster, "c"),
		}},
		{name: "ARN pattern that names the cluster", conditions: []Condition{
			pin("StringLike", "aws:PrincipalTag/eks-cluster-arn", "arn:aws:eks:*:*:cluster/prod"), pin("StringEquals", namespace, "n"),
		}},

		{name: "variable in only one of the resources", resources: []string{"arn:aws:iam::1:role/${aws:PrincipalTag/kubernetes-namespace}/*", "*"},
			conditions: []Condition{pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "variables in what the caller says about itself", conditions: []Condition{
			pin("StringEquals", "aws:UserAgent", "${aws:PrincipalTag/eks-cluster-name}"), pin("StringEquals", "AWS:referer", "${aws:PrincipalTag/kubernetes-namespace}"),
		}, missing: []string{"eks-cluster-name", "kubernetes-namespace"}},
		{name: "variables in tags that the caller chooses", conditions: []Condition{
			pin("StringEquals", "aws:RequestTag/cluster", "${aws:PrincipalTag/eks-cluster-name}"), pin("ForAnyValue:StringEquals", "aws:TagKeys", "${aws:PrincipalTag/kubernetes-namespace}"),
		}, missing: []string{"eks-cluster-name", "kubernetes-namespace"}},
		{name: "variable in only one of the condition values", conditions: []Condition{
			pin("StringEquals", "iam:ResourceTag/ns", "${aws:PrincipalTag/kubernetes-namespace}", "shared"), pin("StringEquals", cluster, "c"),
		}, missing: []string{"kubernetes-namespace"}},
		{name: "variables with wildcards elsewhere", resources: []string{
			"arn:aws:iam::*:role/${aws:PrincipalTag/eks-cluster-name}/${aws:PrincipalTag/kubernetes-namespace}/*",
			"arn:aws:iam::*:role/${aws:PrincipalTag/eks-cluster-name}/${aws:PrincipalTag/kubernetes-namespace}-*",
		}},
		{name: "wildcard after the variable", resources: []string{"role/${aws:PrincipalTag/kubernetes-namespace}*"},
			conditions: []Condition{pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "unknown text before the variable", resources: []string{"role/" + Unknown + "${aws:PrincipalTag/kubernetes-namespace}"},
			conditions: []Condition{pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "unknown text after the variable", resources: []string{"role/${aws:PrincipalTag/kubernetes-namespace}" + Unknown},
			conditions: []Condition{pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "unknown text elsewhere", resources: []string{"arn:aws:iam::" + Unknown + ":role/${aws:PrincipalTag/kubernetes-namespace}/*"},
			conditions: []Condition{pin("StringEquals", cluster, "c")}},
		{name: "wildcard before the variable", resources: []string{"role/?${aws:PrincipalTag/kubernetes-namespace}"},
			conditions: []Condition{pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "wildcard at the second occurrence", resources: []string{"role/${aws:PrincipalTag/kubernetes-namespace}/*${aws:PrincipalTag/kubernetes-namespace}"},
			conditions: []Condition{pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "wildcard next to the variable in a condition value", conditions: []Condition{
			pin("StringLike", "iam:ResourceTag/ns", "*${aws:PrincipalTag/kubernetes-namespace}*"), pin("StringEquals", cluster, "c"),
		}, missing: []string{"kubernetes-namespace"}},
		{name: "tag compared with itself", conditions: []Condition{
			pin("StringEquals", cluster, "c"), pin("StringEquals", namespace, "${aws:principaltag/Kubernetes-Namespace}"),
		}, missing: []string{"kubernetes-namespace"}},
		{name: "tag compared with another tag of the same session", conditions: []Condition{
			pin("StringLike", "aws:PrincipalTag/eks-cluster-arn", "arn:aws:eks:*:*:cluster/${aws:PrincipalTag/eks-cluster-name}"), pin("StringEquals", namespace, "n"),
		}, missing: []string{"eks-cluster-name"}},
		{name: "patterns with a literal start", conditions: []Condition{
			pin("StringLike", cluster, "prod-*"), pin("StringLike", namespace, "team-a-*", "team-b?"),
		}},
		{name: "pattern that starts with *", conditions: []Condition{pin("StringLike", cluster, "prod-*"), pin("StringLike", namespace, "*a*")},
			missing: []string{"kubernetes-namespace"}},
		{name: "pattern that starts with ?", conditions: []Condition{pin("StringLike", cluster, "?rod"), pin("StringEquals", namespace, "n")},
			missing: []string{"eks-cluster-name"}},
		{name: "ARN pattern that matches every cluster", conditions: []Condition{
			pin("StringLike", "aws:PrincipalTag/eks-cluster-arn", "arn:aws:eks:*:*:cluster/*"), pin("StringEquals", namespace, "n"),
		}, missing: []string{"eks-cluster-name"}},
		{name: "StringEqualsIfExists", conditions: []Condition{pin("StringEqualsIfExists", cluster, "c"), pin("StringEquals", namespace, "n")}, missing: []string{"eks-cluster-name"}},
		{name: "ForAllValues:StringEquals", conditions: []Condition{pin("StringEquals", cluster, "c"), pin("ForAllValues:StringEquals", namespace, "n")}, missing: []string{"kubernetes-namespace"}},
		{name: "StringNotEquals", conditions: []Condition{pin("StringNotEquals", cluster, "c"), pin("StringEquals", namespace, "n")}, missing: []string{"eks-cluster-name"}},
		{name: "Null", conditions: []Condition{pin("Null", cluster, "false"), pin("StringEquals", namespace, "n")}, missing: []string{"eks-cluster-name"}},
		{name: "StringLike *", conditions: []Condition{pin("StringEquals", cluster, "c"), pin("StringLike", namespace, "n", "*")}, missing: []string{"kubernetes-namespace"}},
		{name: "StringLike ?*", conditions: []Condition{pin("StringEquals", cluster, "c"), pin("StringLike", namespace, "?*")}, missing: []string{"kubernetes-namespace"}},
		{name: "no values", conditions: []Condition{pin("StringEquals", cluster, "c"), pin("StringEquals", namespace)}, missing: []string{"kubernetes-namespace"}},
		{name: "unknown operator", conditions: []Condition{pin(Unknown, cluster, "c"), pin("StringEquals", namespace, "n")}, missing: []string{"eks-cluster-name"}},
		{name: "request tag on an identity policy", conditions: []Condition{pin("StringEquals", "aws:RequestTag/kubernetes-namespace", "n"), pin("StringEquals", cluster, "c")}, missing: []string{"kubernetes-namespace"}},
		{name: "variable under a negated operator", conditions: []Condition{
			pin("StringNotLike", "iam:PassedToService", "${aws:PrincipalTag/eks-cluster-name}"), pin("StringEquals", namespace, "n"),
		}, missing: []string{"eks-cluster-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statement := with(allow(passRole), func(s *Statement) { s.Conditions, s.Resources = tt.conditions, tt.resources })

			var missing []string
			for _, v := range Check(unattached(statement)) {
				missing = append(missing, v.Missing...)
			}
			if !reflect.DeepEqual(missing, tt.missing) {
				t.Errorf("missing = %q, want %q", missing, tt.missing)
			}
		})
	}
}

func TestCheck_AcceptsTrustPoliciesThatNameTheNamespace(t *testing.T) {
	const provider = "arn:aws:iam::123456789012:oidc-provider/"
	const oidc = provider + "oidc.eks.eu-west-1.amazonaws.com/id/X"
	podIdentity := func(conditions ...Condition) Statement {
		return Statement{Effect: "Allow", Principals: map[string][]string{"Service": {"pods.eks.amazonaws.com"}}, Conditions: conditions}
	}
	irsa := func(operator, key string, values ...string) Statement {
		return Statement{Effect: "Allow", Principals: map[string][]string{"Federated": {oidc}}, Conditions: []Condition{{Operator: operator, Key: key, Values: values}}}
	}
	requestTag := func(tag, value string) Condition {
		return Condition{Operator: "StringEquals", Key: "aws:RequestTag/" + tag, Values: []string{value}}
	}
	pinnedPodIdentity := podIdentity(requestTag("kubernetes-namespace", "n"), requestTag("eks-cluster-name", "c"))
	const sub = "oidc.eks.eu-west-1.amazonaws.com/id/X:sub"
	pinnedIRSA := irsa("StringEquals", sub, "system:serviceaccount:n:a")
	trusts := func(principalType, identifier string) Statement {
		return Statement{Effect: "Allow", Principals: map[string][]string{principalType: {identifier}}}
	}
	ec2, account := trusts("Service", "ec2.amazonaws.com"), trusts("AWS", "arn:aws:iam::123456789012:root")
	tests := []struct {
		name  string
		trust []Statement
		want  string // Violation.Trust; "" when the trust policy is accepted
	}{
		{"both request tags", []Statement{pinnedPodIdentity}, ""},
		{"cluster ARN tag", []Statement{podIdentity(requestTag("kubernetes-namespace", "n"), requestTag("eks-cluster-arn", "a"))}, ""},
		{"namespace tag only", []Statement{podIdentity(requestTag("kubernetes-namespace", "n"))}, "pod-identity"},
		{"cluster tag only", []Statement{podIdentity(requestTag("eks-cluster-name", "c"))}, "pod-identity"},
		{"namespace tag pattern with a literal start", []Statement{podIdentity(Condition{
			Operator: "StringLike", Key: "aws:RequestTag/kubernetes-namespace", Values: []string{"prod-*"},
		}, requestTag("eks-cluster-name", "c"))}, ""},
		{"namespace tag pattern that starts with a wildcard", []Statement{podIdentity(Condition{
			Operator: "StringLike", Key: "aws:RequestTag/kubernetes-namespace", Values: []string{"*a*"},
		}, requestTag("eks-cluster-name", "c"))}, "pod-identity"},
		{"wildcard namespace tag", []Statement{podIdentity(requestTag("kubernetes-namespace", "*"), requestTag("eks-cluster-name", "c"))}, "pod-identity"},
		{"cluster ARN pattern that names the cluster", []Statement{podIdentity(
			requestTag("kubernetes-namespace", "n"), requestTag("eks-cluster-arn", "arn:aws:eks:*:*:cluster/prod"))}, ""},
		{"cluster ARN pattern that matches every cluster", []Statement{podIdentity(
			requestTag("kubernetes-namespace", "n"), requestTag("eks-cluster-arn", "arn:aws:eks:*:*:cluster/*"))}, "pod-identity"},
		{"one of two statements", []Statement{pinnedPodIdentity, podIdentity()}, "pod-identity"},
		{"pinned Pod Identity next to open IRSA", []Statement{pinnedPodIdentity, irsa("StringLike", sub, "*")}, "irsa"},

		{"exact subject", []Statement{irsa("StringEquals", sub, "system:serviceaccount:n:a")}, ""},
		{"several namespaces", []Statement{irsa("StringLike", sub, "system:serviceaccount:n:*", "system:serviceaccount:m:a")}, ""},
		{"wildcard namespace", []Statement{irsa("StringLike", sub, "system:serviceaccount:*:*")}, "irsa"},
		{"one wildcard namespace", []Statement{irsa("StringLike", sub, "system:serviceaccount:n:a", "system:serviceaccount:n?:a")}, "irsa"},
		{"other subject form", []Statement{irsa("StringLike", sub, "system:serviceaccount:n*")}, "irsa"},
		{"audience only", []Statement{irsa("StringEquals", "oidc.eks.eu-west-1.amazonaws.com/id/X:aud", "sts.amazonaws.com")}, "irsa"},
		{"negated subject", []Statement{irsa("StringNotEquals", sub, "system:serviceaccount:n:a")}, "irsa"},

		{"other service", []Statement{trusts("Service", "lambda.amazonaws.com")}, ""},
		{"a node role, which a pod can get from the instance metadata", []Statement{ec2}, "other"},
		{"a node role in China", []Statement{trusts("Service", "ec2.amazonaws.com.cn")}, "other"},
		{"an account", []Statement{account}, ""},
		{"everybody", []Statement{trusts("*", "*")}, "other"},
		{"every AWS identity", []Statement{trusts("AWS", "*")}, "other"},
		{"no statements", []Statement{}, ""},
		{"a service that Terraform names", []Statement{trusts("Service", Unknown)}, "other"},
		{"the EKS service with an unknown DNS suffix", []Statement{trusts("Service", "pods.eks."+Unknown)}, "other"},
		{"EC2 with an unknown DNS suffix", []Statement{trusts("Service", "ec2."+Unknown)}, "other"},
		{"an account that Terraform names", []Statement{trusts("AWS", Unknown)}, ""},
		{"principals that are not statically known", []Statement{trusts(Unknown, Unknown)}, "other"},
		{"every principal except some", []Statement{{Effect: "Allow", Principals: map[string][]string{}}}, "other"},
		{"an unknown provider with web identity", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{"sts:AssumeRoleWithWebIdentity"}
		})}, "irsa"},
		{"an unknown provider with SAML", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{"sts:AssumeRoleWithSAML"}
		})}, ""},
		{"an unknown provider with an unknown action", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{Unknown}
		})}, "other"},
		{"not found", nil, "none"},
		{"GitHub Actions, which no pod can get a token from", []Statement{trusts("Federated", provider+"token.actions.githubusercontent.com")}, ""},
		{"CircleCI, whose provider has a path", []Statement{trusts("Federated", provider+"oidc.circleci.com/org/1")}, ""},
		{"GitHub Actions in an account that Terraform names", []Statement{with(trusts("Federated", "arn:aws:iam::"+Unknown+":oidc-provider/token.actions.githubusercontent.com"), func(s *Statement) {
			s.Actions = []string{Unknown}
		})}, ""},
		{"a provider that Terraform creates, with the claim of GitHub Actions", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{"sts:AssumeRoleWithWebIdentity"}
			s.Conditions = []Condition{{Operator: "StringLike", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:acme/shop:*"}}}
		})}, ""},
		{"the claim of GitHub Actions only if it is there", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{"sts:AssumeRoleWithWebIdentity"}
			s.Conditions = []Condition{{Operator: "StringLikeIfExists", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:acme/shop:*"}}}
		})}, "irsa"},
		{"any but the claim of GitHub Actions", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{"sts:AssumeRoleWithWebIdentity"}
			s.Conditions = []Condition{{Operator: "StringNotLike", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:acme/shop:*"}}}
		})}, "irsa"},
		{"a claim of another host", []Statement{with(trusts("Federated", Unknown), func(s *Statement) {
			s.Actions = []string{"sts:AssumeRoleWithWebIdentity"}
			s.Conditions = []Condition{{Operator: "StringLike", Key: "oidc.example.org:sub", Values: []string{"repo:acme/shop:*"}}}
		})}, "irsa"},
		{"a host that only starts like a CI service", []Statement{trusts("Federated", provider+"gitlab.com.example.org")}, "irsa"},
		{"another OIDC provider", []Statement{trusts("Federated", provider+"oidc.example.org/cluster")}, "irsa"},
		{"GitHub Actions and EKS in one statement", []Statement{with(trusts("Federated", oidc), func(s *Statement) {
			s.Principals["Federated"] = append(s.Principals["Federated"], provider+"token.actions.githubusercontent.com")
		})}, "irsa"},
		{"GitLab next to open Pod Identity", []Statement{trusts("Federated", provider+"gitlab.com"), podIdentity()}, "other"},

		{"pinned Pod Identity and EC2", []Statement{pinnedPodIdentity, ec2}, "other"},
		{"EC2 and pinned Pod Identity", []Statement{ec2, pinnedPodIdentity}, "other"},
		{"pinned IRSA and an account", []Statement{pinnedIRSA, account}, "other"},
		{"an account and pinned IRSA", []Statement{account, pinnedIRSA}, "other"},
		{"pinned Pod Identity and pinned IRSA", []Statement{pinnedPodIdentity, pinnedIRSA}, ""},
		{"pinned Pod Identity and a Deny", []Statement{pinnedPodIdentity, with(account, func(s *Statement) { s.Effect = "Deny" })}, ""},
		{"an account in the pinned Pod Identity statement can choose the tags", []Statement{with(pinnedPodIdentity, func(s *Statement) {
			s.Principals = map[string][]string{"Service": {"pods.eks.amazonaws.com"}, "AWS": {"arn:aws:iam::123456789012:root"}}
		})}, "pod-identity"},

		{"request tag compared with itself", []Statement{podIdentity(
			requestTag("kubernetes-namespace", "${aws:requesttag/Kubernetes-Namespace}"), requestTag("eks-cluster-name", "c"))}, "pod-identity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role := &Role{Name: "agent", Policies: []*Document{{Name: "p", Statements: []Statement{allow(passRole)}}}}
			if tt.trust != nil {
				role.Trust = &Document{Statements: tt.trust}
			}

			got := ""
			for _, v := range Check(&Inventory{Roles: []*Role{role}}) {
				got = v.Trust
			}
			if got != tt.want {
				t.Errorf("trust = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheck_ReportsARoleWithoutEKSStatementWhenItsTrustIsIncomplete(t *testing.T) {
	lambda := Statement{Effect: "Allow", Principals: map[string][]string{"Service": {"lambda.amazonaws.com"}}}
	for _, incomplete := range []bool{false, true} {
		role := &Role{
			Name:     "function",
			Trust:    &Document{Statements: []Statement{lambda}, Incomplete: incomplete},
			Policies: []*Document{{Name: "p", Statements: []Statement{allow(passRole)}}},
		}

		if got := Check(&Inventory{Roles: []*Role{role}}); (len(got) == 1) != incomplete {
			t.Errorf("incomplete = %t: violations = %q", incomplete, summaries(got))
		}
	}
}

func TestCheck_SortsViolationsByFileAndLine(t *testing.T) {
	at := func(file string, line int) Statement {
		return with(allow(passRole), func(s *Statement) { s.Source = Source{File: file, Line: line} })
	}

	got := Check(unattached(at("b.tf", 1), at("a.tf", 20), at("a.tf", 3)))

	want := []Source{{File: "a.tf", Line: 3}, {File: "a.tf", Line: 20}, {File: "b.tf", Line: 1}}
	for i := range want {
		if got[i].Source != want[i] {
			t.Errorf("violation %d is at %v, want %v", i, got[i].Source, want[i])
		}
	}
}
