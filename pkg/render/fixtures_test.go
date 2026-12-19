package render_test

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Rewrite the golden files with: make test PKG='./pkg/render/ -update'.
var update = flag.Bool("update", false, "rewrite the golden files in testdata")

var (
	agent     = audit.Subject{Kind: audit.KindServiceAccount, Namespace: "agents", Name: "ai-agent"}
	agentRole = kube.ObjectRef{Kind: "Role", Namespace: "agents", Name: "agent"}
	agentRB   = kube.ObjectRef{Kind: "RoleBinding", Namespace: "agents", Name: "agent"}
	adminRole = kube.ObjectRef{Kind: "ClusterRole", Name: "cluster-admin"}
	adminCRB  = kube.ObjectRef{Kind: "ClusterRoleBinding", Name: "agent-admin"}
	agentDep  = kube.ObjectRef{Kind: "Deployment", Namespace: "agents", Name: "ai-agent"}
)

// capture returns what write writes, and fails the test on an error.
func capture(t *testing.T, write func(io.Writer) error) string {
	t.Helper()
	var out bytes.Buffer
	if err := write(&out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func source(file string, line int) *kube.Source { return &kube.Source{File: file, Line: line} }

// finding fills the fields that come from the rule.
func finding(id string, subject audit.Subject, message string, evidence ...audit.Evidence) audit.Finding {
	rule, _ := audit.RuleByID(id)
	return audit.Finding{
		RuleID: id, Severity: rule.Severity, Title: rule.Title, Subject: subject, Message: message,
		Rationale: rule.Rationale, Remediation: rule.Remediation, Evidence: evidence,
	}
}

func execFinding() audit.Finding {
	return finding("AG002", agent, "can exec into pods in namespace agents and read Secrets there",
		audit.Evidence{
			Summary: "secrets read through RoleBinding/agents/agent", Context: true,
			Binding: &agentRB, Role: &agentRole, Scope: "agents",
			APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"},
			Source: source("manifests/rbac.yaml", 30), BindingSource: source("manifests/rbac.yaml", 50),
		},
		audit.Evidence{
			Summary: "pod access through RoleBinding/agents/agent",
			Binding: &agentRB, Role: &agentRole, Scope: "agents",
			APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"},
			Source: source("manifests/rbac.yaml", 12), BindingSource: source("manifests/rbac.yaml", 50),
		})
}

func adminFinding() audit.Finding {
	return finding("AG003", agent, "is bound to cluster-admin through ClusterRoleBinding/agent-admin",
		audit.Evidence{
			Summary: "bound to cluster-admin", Binding: &adminCRB, Role: &adminRole, Scope: "*",
			APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"},
			BindingSource: source("manifests/admin.yaml", 3),
		})
}

func iamFinding() audit.Finding {
	return finding("AG007", audit.Subject{Kind: audit.KindIAMRole, Name: "deployer"},
		"policy aws_iam_policy.deployer allows iam:PassRole without session-tag conditions",
		audit.Evidence{
			Summary: "aws_iam_policy.deployer allows iam:PassRole",
			IAM: &audit.IAMEvidence{
				Role: "deployer", Policy: "aws_iam_policy.deployer", Sid: "Pass", Actions: []string{"iam:PassRole"},
				Missing: []string{"eks-cluster-name", "kubernetes-namespace"}, Trust: "pod-identity",
			},
			Source: source("/srv/iam files/main.tf", 7),
		})
}

func automountFinding() audit.Finding {
	return finding("AG008", agent, "its token is mounted into 1 workload; whether it is used cannot be determined statically",
		audit.Evidence{
			Summary: "Deployment/agents/ai-agent mounts the token", Workload: &agentDep,
			Source: source("manifests/deploy.yaml", 1),
		})
}

func offlineReport() *audit.Report {
	return &audit.Report{
		Findings: []audit.Finding{execFinding(), adminFinding(), iamFinding(), automountFinding()},
		Subjects: []audit.SubjectResult{
			{Subject: agent, BlastRadius: audit.SeverityCritical, Findings: 3},
			{Subject: audit.Subject{Kind: audit.KindUser, Name: "ci-bot"}, BlastRadius: audit.SeverityLow},
			{Subject: audit.Subject{Kind: audit.KindIAMRole, Name: "deployer"}, BlastRadius: audit.SeverityHigh, Findings: 1},
		},
		Skipped:  2,
		Warnings: []string{"RoleBinding agents/x references ClusterRole <y>, which was not found: its grants are unknown"},
	}
}

func liveReport() *audit.Report {
	report := offlineReport()
	for i := range report.Findings {
		f := &report.Findings[i]
		for i := range f.Evidence {
			f.Evidence[i].Source, f.Evidence[i].BindingSource = nil, nil
		}
	}
	return report
}

func cleanReport() *audit.Report {
	return &audit.Report{
		Subjects: []audit.SubjectResult{{Subject: agent, BlastRadius: audit.SeverityLow}},
		Skipped:  4,
	}
}

func explanation() *audit.Explanation {
	return &audit.Explanation{
		Subject: agent, BlastRadius: audit.SeverityCritical,
		Permissions: []audit.Permission{
			{Scope: "*", Binding: adminCRB, Role: adminRole, APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
			{Scope: "*", Binding: adminCRB, Role: adminRole, NonResourceURLs: []string{"*"}, Verbs: []string{"*"}},
			{
				Scope: "*", Via: "Group/system:authenticated", Verbs: []string{"create"},
				Binding:   kube.ObjectRef{Kind: "ClusterRoleBinding", Name: "system:basic-user"},
				Role:      kube.ObjectRef{Kind: "ClusterRole", Name: "system:basic-user"},
				APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"selfsubjectaccessreviews", "selfsubjectrulesreviews"},
			},
			{
				Scope: "agents", Binding: agentRB, Role: agentRole, APIGroups: []string{"", "apps"},
				Resources: []string{"configmaps"}, ResourceNames: []string{"agent-config"}, Verbs: []string{"get", "update"},
			},
		},
		EscalationPaths: []audit.EscalationPath{
			{
				Kind: "full-control", Scope: "*", Description: "full control of the cluster", Role: adminRole, Binding: adminCRB,
				Targets: []audit.Target{{
					Subject:     audit.Subject{Kind: audit.KindServiceAccount, Namespace: "ci", Name: "deployer"},
					BlastRadius: audit.SeverityHigh,
				}},
			},
			{Kind: "admission-control", Scope: "*", Description: "can change admission webhooks", Role: adminRole, Binding: adminCRB},
		},
		Findings:  []audit.Finding{adminFinding(), automountFinding()},
		Workloads: []kube.ObjectRef{agentDep},
		Warnings:  []string{},
	}
}

func suggestion() *audit.Suggestion {
	labels := map[string]string{"app.kubernetes.io/managed-by": "kubectl-agentguard"}
	return &audit.Suggestion{
		Subject: agent,
		Roles: []rbacv1.Role{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "ai-agent-least-privilege", Namespace: "agents", Labels: labels},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"configmaps", "pods"}, Verbs: []string{"get", "list"}},
					{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"llm-key"}, Verbs: []string{"get"}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "ai-agent-least-privilege", Namespace: "shared", Labels: labels},
				Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"get"}}},
			},
		},
		ClusterRoles: []rbacv1.ClusterRole{{
			ObjectMeta: metav1.ObjectMeta{Name: "agents-ai-agent-least-privilege", Labels: labels},
			Rules:      []rbacv1.PolicyRule{{NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"}}},
		}},
		Removed: []audit.Removal{
			{
				RuleID: "AG002", Scope: "agents", APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"},
				Reason: "exec combined with secret access",
			},
			{
				RuleID: "AG005", Scope: "agents", APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"},
				Reason: "unscoped secret access", Replacement: "get on secrets named llm-key",
			},
		},
		Notes: []string{"replace RoleBinding/agents/agent"},
	}
}
