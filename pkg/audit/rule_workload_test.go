package audit

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func mounting(v bool) func(*corev1.ServiceAccount) {
	return func(sa *corev1.ServiceAccount) { sa.AutomountServiceAccountToken = &v }
}

func TestAG008_WorkloadsThatMountAPrivilegedToken(t *testing.T) {
	yes, no := true, false
	bad := clusterGrant(agent, rule("", "secrets", "get"))
	tests := []struct {
		name string
		opts []option
		want []string
	}{
		{"mounts by default", []option{bad, serviceAccount(agent, nil), workload("Deployment", "a", agent, nil, nil)}, []string{"Deployment/agents/a"}},
		{"mounts by default without a ServiceAccount object", []option{bad, workload("Deployment", "a", agent, nil, nil)}, []string{"Deployment/agents/a"}},
		{"turned off on the workload", []option{bad, serviceAccount(agent, mounting(true)), workload("Deployment", "a", agent, &no, nil)}, nil},
		{"turned off on the ServiceAccount", []option{bad, serviceAccount(agent, mounting(false)), workload("Deployment", "a", agent, nil, nil)}, nil},
		{"the workload overrides the ServiceAccount", []option{bad, serviceAccount(agent, mounting(false)), workload("Deployment", "a", agent, &yes, nil)}, []string{"Deployment/agents/a"}},
		{
			"one evidence item per workload",
			[]option{bad, workload("Pod", "b", agent, nil, nil), workload("CronJob", "c", agent, nil, nil), workload("Pod", "a", agent, &no, nil), workload("Pod", "b", agent, nil, nil)},
			[]string{"CronJob/agents/c", "Pod/agents/b"},
		},
		{"no privileged permission", []option{clusterGrant(agent, getPods), workload("Pod", "a", agent, nil, nil)}, nil},
		{"only other accounts run workloads", []option{bad, workload("Pod", "a", account("agents", "web"), nil, nil), workload("Pod", "a", account("web", "ai-agent"), nil, nil)}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := findingOf(mustAudit(t, snapshot(tt.opts...), Options{AllSubjects: true}).Findings, "AG008", agent)
			var got []string
			if f != nil {
				for _, e := range f.Evidence {
					got = append(got, e.Workload.String())
				}
			}
			assertLines(t, got, tt.want)
		})
	}
}

func TestAG008_AppliesToTheDefaultServiceAccount(t *testing.T) {
	sa := account("agents", "default")
	snap := snapshot(clusterGrant(sa, rule("", "secrets", "get")), workload("Pod", "a", sa, nil, nil))
	if findingOf(mustAudit(t, snap, Options{AllSubjects: true}).Findings, "AG008", sa) == nil {
		t.Error("AG008 did not fire for the default ServiceAccount")
	}
}

func TestAG008_FollowsTheFindingsThatAreReportedOnTheServiceAccount(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), workload("Pod", "a", agent, nil, nil), clusterGrant(group("system:serviceaccounts"), rule("", "secrets", "get")))
	if f := findingOf(mustAudit(t, snap, Options{}).Findings, "AG008", agent); f != nil {
		t.Errorf("the group reports the permission, yet audit has %+v", f)
	}
	if findingOf(mustExplain(t, snap, agent).Findings, "AG008", agent) == nil {
		t.Error("explain must show that the inherited permission is mounted")
	}
}

func TestAG008_MessageDoesNotClaimThatTheTokenIsUnused(t *testing.T) {
	assertMessage(t, "its token is mounted into Deployment/agents/a and 1 more workload, which gives them the permissions behind AG005, AG006; "+
		"whether a workload uses the token cannot be determined statically",
		"AG008", clusterGrant(agent, rule("", "secrets", "get"), rule("", "namespaces", "delete")),
		workload("Deployment", "a", agent, nil, nil), workload("Pod", "b", agent, nil, nil))
}
