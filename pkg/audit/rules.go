package audit

import "slices"

// rbacRules are the rules that look at RBAC grants only. check returns the message and the evidence; no evidence means
// that the rule does not fire.
var rbacRules = []struct {
	id    string
	check func([]grant) (string, []item)
}{
	{"AG001", checkContainerInjection},
	{"AG002", checkPodAccess},
	{"AG003", checkWildcards},
	{"AG004", checkEscalation},
	{"AG005", checkSecrets},
	{"AG006", checkDestruction},
}

// rbacFinding is a finding of AG001 to AG006. grants[i] is the index, in the evaluated slice, of the grant behind
// Evidence[i].
type rbacFinding struct {
	Finding
	grants []int
}

// evaluateRBAC runs AG001 to AG006 over grants, which need not come from a snapshot.
func evaluateRBAC(subject Subject, grants []grant) []rbacFinding {
	var out []rbacFinding
	for _, rule := range rbacRules {
		text, items := rule.check(grants)
		if len(items) == 0 {
			continue
		}
		slices.SortStableFunc(items, compareItems)
		f := rbacFinding{Finding: newFinding(rule.id, subject, text)}
		for i := range items {
			f.Evidence = append(f.Evidence, items[i].Evidence)
			f.grants = append(f.grants, items[i].grant)
		}
		out = append(out, f)
	}
	return out
}

func newFinding(ruleID string, subject Subject, text string) Finding {
	rule, _ := RuleByID(ruleID)
	return Finding{
		RuleID: rule.ID, Severity: rule.Severity, Title: rule.Title, Subject: subject,
		Message: text, Rationale: rule.Rationale, Remediation: rule.Remediation,
	}
}
