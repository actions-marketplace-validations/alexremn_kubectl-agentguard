package eks

import (
	"cmp"
	"slices"
	"strings"
)

// The session tags of EKS Pod Identity that limit a role to one cluster and one namespace.
const (
	clusterTag    = "eks-cluster-name"
	clusterARNTag = "eks-cluster-arn" // stricter than the name, so accepted in its place
	namespaceTag  = "kubernetes-namespace"
)

// Values of Violation.Trust.
const (
	trustPodIdentity = "pod-identity"
	trustIRSA        = "irsa"
	trustOther       = "other"
	trustNone        = "none"
)

// dangerousActions can hand out an IAM role. Sorted.
var dangerousActions = []string{"eks:CreatePodIdentityAssociation", "iam:PassRole"}

// Check returns the statements of inv that allow iam:PassRole or eks:CreatePodIdentityAssociation without
// conditions on the EKS cluster and namespace session tags, sorted by position.
func Check(inv *Inventory) []Violation {
	var violations []Violation
	for _, role := range inv.Roles {
		if trust, pinned := classifyTrust(role.Trust); !pinned {
			violations = append(violations, checkPolicies(role.Policies, role, trust)...)
		}
	}
	for _, document := range inv.Unattached {
		violations = append(violations, checkPolicies([]*Document{document}, nil, trustNone)...)
	}
	slices.SortStableFunc(violations, func(a, b Violation) int {
		return cmp.Or(
			cmp.Compare(a.Source.File, b.Source.File),
			cmp.Compare(a.Source.Line, b.Source.Line),
			cmp.Compare(a.Policy, b.Policy),
			cmp.Compare(a.Sid, b.Sid),
		)
	})
	return violations
}

// checkPolicies checks policies that apply together: an unconditional Deny in one covers all of them.
func checkPolicies(policies []*Document, role *Role, trust string) []Violation {
	actions := slices.DeleteFunc(slices.Clone(dangerousActions), func(action string) bool {
		return slices.ContainsFunc(policies, func(d *Document) bool { return denies(d, action) })
	})
	var violations []Violation
	for _, document := range policies {
		for i := range document.Statements {
			s := &document.Statements[i]
			missing := missingTags(s)
			if s.Effect != "Allow" || len(missing) == 0 {
				continue
			}
			allowed := slices.DeleteFunc(slices.Clone(actions), func(action string) bool { return !covers(s, action) })
			if len(allowed) == 0 {
				continue
			}
			violations = append(violations, Violation{
				Role: role, Policy: document.Name, Sid: s.Sid, Actions: allowed, Missing: missing, Trust: trust, Source: s.Source,
			})
		}
	}
	return violations
}

// denies reports whether the document denies the action always and everywhere.
func denies(document *Document, action string) bool {
	return slices.ContainsFunc(document.Statements, func(s Statement) bool {
		everywhere := s.Resources == nil || slices.Contains(s.Resources, "*")
		return s.Effect == "Deny" && len(s.Conditions) == 0 && everywhere && covers(&s, action)
	})
}

// covers reports whether the statement is about the action, by Action or by NotAction.
func covers(s *Statement, action string) bool {
	matches := func(pattern string) bool { return matchWildcard(strings.ToLower(pattern), strings.ToLower(action)) }
	if len(s.NotActions) > 0 {
		return !slices.ContainsFunc(s.NotActions, matches)
	}
	return slices.ContainsFunc(s.Actions, matches)
}

// matchWildcard matches text against a pattern in which * is any text and ? any one character.
func matchWildcard(pattern, text string) bool {
	p, t := 0, 0
	star, resume := -1, 0 // the last * seen, and where its match ends so far
	for t < len(text) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, resume = p, t
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]):
			p++
			t++
		case star >= 0:
			resume++
			p, t = star+1, resume
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// missingTags returns the required session tags that the statement does not pin, sorted.
func missingTags(s *Statement) []string {
	var missing []string
	if !pinsTag(s, clusterTag) && !pinsTag(s, clusterARNTag) {
		missing = append(missing, clusterTag)
	}
	if !pinsTag(s, namespaceTag) {
		missing = append(missing, namespaceTag)
	}
	return missing
}

// pinsTag reports whether the statement applies only to sessions with a certain value of the tag: by a
// condition on the tag, or by the policy variable of the tag in another condition or in the resources. IAM needs
// only one of the values or resources to match, so every one of them must have the variable.
func pinsTag(s *Statement, tag string) bool {
	lacksVariable := func(value string) bool {
		return !strings.Contains(strings.ToLower(value), "${aws:principaltag/"+tag+"}")
	}
	allHaveVariable := func(values []string) bool { return len(values) > 0 && !slices.ContainsFunc(values, lacksVariable) }
	if requiresKey(s, "aws:PrincipalTag/"+tag) || allHaveVariable(s.Resources) {
		return true
	}
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool {
		return isPositive(c.Operator) && allHaveVariable(c.Values)
	})
}

// requiresKey reports whether a condition requires the key to have a certain value.
func requiresKey(s *Statement, key string) bool {
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool {
		return isPositive(c.Operator) && strings.EqualFold(c.Key, key) &&
			len(c.Values) > 0 && !slices.ContainsFunc(c.Values, matchesAnything)
	})
}

// isPositive reports whether a condition operator is false for a request without the key. The IfExists,
// ForAllValues and Not variants are true for it, and Null does not look at the value.
func isPositive(operator string) bool {
	switch strings.TrimPrefix(strings.ToLower(operator), "foranyvalue:") {
	case "stringequals", "stringequalsignorecase", "stringlike":
		return true
	default:
		return false
	}
}

// matchesAnything reports whether a tag value has only wildcards where the name is: "*", or
// "arn:aws:eks:*:*:cluster/*" for a cluster ARN.
func matchesAnything(value string) bool {
	name := value[strings.LastIndex(value, "/")+1:]
	return name != "" && strings.Trim(name, "*?") == ""
}

// classifyTrust returns the kind of a trust policy and whether it lets in only named clusters and namespaces:
// every statement that trusts EKS must. The kind is the one of the first statement that does not.
func classifyTrust(trust *Document) (kind string, pinned bool) {
	if trust == nil {
		return trustNone, false
	}
	kind = trustOther
	for i := range trust.Statements {
		s := &trust.Statements[i]
		var open bool
		switch {
		case s.Effect != "Allow":
			continue
		case slices.Contains(s.Principals["Service"], "pods.eks.amazonaws.com"):
			kind, open = trustPodIdentity, !pinsRequestTags(s)
		case trustsOIDC(s):
			kind, open = trustIRSA, !pinsSubject(s)
		}
		if open {
			return kind, false
		}
	}
	return kind, kind != trustOther
}

// pinsRequestTags reports whether a Pod Identity trust statement names the cluster and the namespace.
func pinsRequestTags(s *Statement) bool {
	const prefix = "aws:RequestTag/"
	return requiresKey(s, prefix+namespaceTag) && (requiresKey(s, prefix+clusterTag) || requiresKey(s, prefix+clusterARNTag))
}

// trustsOIDC reports whether the statement trusts an OIDC provider. A provider that Terraform creates in the
// same run has no static ARN; the web-identity action then tells it from a SAML provider.
func trustsOIDC(s *Statement) bool {
	return slices.ContainsFunc(s.Principals["Federated"], func(provider string) bool {
		return strings.Contains(provider, "oidc-provider/") ||
			(!isKnown(provider) && covers(s, "sts:AssumeRoleWithWebIdentity"))
	})
}

// pinsSubject reports whether an IRSA trust statement names the namespaces of its ServiceAccounts. The OIDC
// provider already stands for the cluster.
func pinsSubject(s *Statement) bool {
	return slices.ContainsFunc(s.Conditions, func(c Condition) bool {
		operator := strings.ToLower(c.Operator)
		return (operator == "stringequals" || operator == "stringlike") &&
			strings.HasSuffix(strings.ToLower(c.Key), ":sub") &&
			len(c.Values) > 0 && !slices.ContainsFunc(c.Values, func(v string) bool { return !namesNamespace(v) })
	})
}

// namesNamespace reports whether an OIDC subject has the form system:serviceaccount:<namespace>:<name> without
// a wildcard in the namespace.
func namesNamespace(subject string) bool {
	rest, ok := strings.CutPrefix(subject, "system:serviceaccount:")
	namespace, name, found := strings.Cut(rest, ":")
	return ok && found && namespace != "" && name != "" && !strings.ContainsAny(namespace, "*?")
}
