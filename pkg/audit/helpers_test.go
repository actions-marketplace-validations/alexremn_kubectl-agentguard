package audit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

var agent = Subject{Kind: KindServiceAccount, Namespace: "agents", Name: "ai-agent"}

// option adds objects to a snapshot. Names are numbered, so every option makes its own role and binding.
type option func(*kube.Snapshot)

func snapshot(opts ...option) *kube.Snapshot {
	snap := &kube.Snapshot{Sources: map[kube.ObjectRef]kube.Source{}}
	for _, o := range opts {
		o(snap)
	}
	return snap
}

// rule builds a PolicyRule from comma-separated lists; the empty string is the core group.
func rule(groups, resources, verbs string, names ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{
		APIGroups: strings.Split(groups, ","), Resources: strings.Split(resources, ","), Verbs: strings.Split(verbs, ","), ResourceNames: names,
	}
}

func rbacSubject(s Subject) rbacv1.Subject {
	return rbacv1.Subject{Kind: s.Kind, Namespace: s.Namespace, Name: s.Name}
}

func group(name string) Subject { return Subject{Kind: KindGroup, Name: name} }
func user(name string) Subject  { return Subject{Kind: KindUser, Name: name} }
func account(namespace, name string) Subject {
	return Subject{Kind: KindServiceAccount, Namespace: namespace, Name: name}
}

// clusterGrant gives subject a ClusterRole with rules through a ClusterRoleBinding.
func clusterGrant(subject Subject, rules ...rbacv1.PolicyRule) option {
	return func(s *kube.Snapshot) {
		name := fmt.Sprintf("role-%d", len(s.ClusterRoles))
		clusterRole(name, rules...)(s)
		clusterBinding(fmt.Sprintf("binding-%d", len(s.ClusterRoleBindings)), name, subject)(s)
	}
}

// grantIn gives subject a Role with rules through a RoleBinding in namespace.
func grantIn(namespace string, subject Subject, rules ...rbacv1.PolicyRule) option {
	return func(s *kube.Snapshot) {
		name := fmt.Sprintf("role-%d", len(s.Roles))
		s.Roles = append(s.Roles, rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Rules: rules})
		bindingIn(namespace, fmt.Sprintf("binding-%d", len(s.RoleBindings)), rbacv1.RoleRef{Kind: "Role", Name: name}, subject)(s)
	}
}

// clusterRoleIn gives subject a ClusterRole with rules through a RoleBinding in namespace.
func clusterRoleIn(namespace string, subject Subject, rules ...rbacv1.PolicyRule) option {
	return func(s *kube.Snapshot) {
		name := fmt.Sprintf("role-%d", len(s.ClusterRoles))
		clusterRole(name, rules...)(s)
		bindingIn(namespace, fmt.Sprintf("binding-%d", len(s.RoleBindings)), rbacv1.RoleRef{Kind: "ClusterRole", Name: name}, subject)(s)
	}
}

func clusterRole(name string, rules ...rbacv1.PolicyRule) option {
	return func(s *kube.Snapshot) {
		s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: rules})
	}
}

func clusterBinding(name, role string, subjects ...Subject) option {
	return func(s *kube.Snapshot) {
		b := rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: role}}
		for _, subject := range subjects {
			b.Subjects = append(b.Subjects, rbacSubject(subject))
		}
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, b)
	}
}

func bindingIn(namespace, name string, ref rbacv1.RoleRef, subjects ...Subject) option {
	return func(s *kube.Snapshot) {
		b := rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, RoleRef: ref}
		for _, subject := range subjects {
			b.Subjects = append(b.Subjects, rbacSubject(subject))
		}
		s.RoleBindings = append(s.RoleBindings, b)
	}
}

// serviceAccount adds a ServiceAccount object; edit may be nil.
func serviceAccount(subject Subject, edit func(*corev1.ServiceAccount)) option {
	return func(s *kube.Snapshot) {
		sa := corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: subject.Namespace, Name: subject.Name}}
		if edit != nil {
			edit(&sa)
		}
		s.ServiceAccounts = append(s.ServiceAccounts, sa)
	}
}

func workload(kind, name string, runsAs Subject, automount *bool, labels map[string]string) option {
	return func(s *kube.Snapshot) {
		s.Workloads = append(s.Workloads, kube.Workload{
			Ref:            kube.ObjectRef{Kind: kind, Namespace: runsAs.Namespace, Name: name},
			ServiceAccount: runsAs.Name, Automount: automount, Labels: labels,
		})
	}
}

func offline(s *kube.Snapshot) { s.Offline = true }

func mustAudit(t *testing.T, snap *kube.Snapshot, opts Options) *Report {
	t.Helper()
	report, err := Audit(snap, nil, opts)
	if err != nil {
		t.Fatalf("Audit() error = %v", err)
	}
	return report
}

func mustExplain(t *testing.T, snap *kube.Snapshot, subject Subject) *Explanation {
	t.Helper()
	explanation, err := Explain(snap, nil, subject)
	if err != nil {
		t.Fatalf("Explain(%s) error = %v", subject, err)
	}
	return explanation
}

func findingOf(findings []Finding, ruleID string, subject Subject) *Finding {
	for i := range findings {
		if findings[i].RuleID == ruleID && findings[i].Subject == subject {
			return &findings[i]
		}
	}
	return nil
}

func ruleIDs(findings []Finding, subject Subject) []string {
	var ids []string
	for i := range findings {
		if findings[i].Subject == subject {
			ids = append(ids, findings[i].RuleID)
		}
	}
	return ids
}

// brief shows the literal role entries of e: "agents: create,get on pods/exec.core".
func brief(e *Evidence) string {
	groups := strings.Join(e.APIGroups, ",")
	if e.APIGroups[0] == "" {
		groups = "core" + groups
	}
	s := fmt.Sprintf("%s: %s on %s.%s", e.Scope, strings.Join(e.Verbs, ","), strings.Join(e.Resources, ","), groups)
	if len(e.ResourceNames) > 0 {
		s += " named " + strings.Join(e.ResourceNames, ",")
	}
	if e.Via != "" {
		s += " via " + e.Via
	}
	if e.Context {
		s += " (context)"
	}
	return s
}

func briefs(f *Finding) []string {
	if f == nil {
		return nil
	}
	var out []string
	for i := range f.Evidence {
		out = append(out, brief(&f.Evidence[i]))
	}
	return out
}

type ruleCase struct {
	name   string
	grants []option
	want   []string // the evidence, as brief writes it; nil when the rule must not fire
}

// runRuleCases audits agents/ai-agent by name, so that inherited findings are not handed over to their group.
func runRuleCases(t *testing.T, ruleID string, cases []ruleCase) {
	t.Helper()
	want, _ := RuleByID(ruleID)
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(append(tt.grants, serviceAccount(agent, nil))...)
			f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, ruleID, agent)
			if got := briefs(f); !slices.Equal(got, tt.want) {
				t.Fatalf("evidence =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tt.want, "\n  "))
			}
			if f == nil {
				return
			}
			if f.Severity != want.Severity || f.Title != want.Title || f.Rationale != want.Rationale || f.Remediation != want.Remediation {
				t.Errorf("finding does not carry the text of %s: %+v", ruleID, f)
			}
			if f.Message == "" || strings.Contains(f.Message, "\n") {
				t.Errorf("message must be one line: %q", f.Message)
			}
			for i := range f.Evidence {
				if e := &f.Evidence[i]; e.Summary == "" || strings.Contains(e.Summary, "\n") || e.Role == nil || e.Binding == nil {
					t.Errorf("incomplete evidence: %+v", e)
				}
			}
		})
	}
}

func assertMessage(t *testing.T, want, ruleID string, grants ...option) {
	t.Helper()
	snap := snapshot(append(grants, serviceAccount(agent, nil))...)
	f := findingOf(mustAudit(t, snap, Options{Subjects: []Subject{agent}}).Findings, ruleID, agent)
	if f == nil {
		t.Fatalf("%s did not fire", ruleID)
	}
	if f.Message != want {
		t.Errorf("%s message =\n  %s\nwant\n  %s", ruleID, f.Message, want)
	}
}
