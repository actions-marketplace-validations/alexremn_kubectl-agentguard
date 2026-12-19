package audit

import (
	"errors"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

func audited(r *Report) []string {
	out := make([]string, 0, len(r.Subjects))
	for _, s := range r.Subjects {
		out = append(out, s.Subject.String())
	}
	return out
}

func labelled(l map[string]string) func(*corev1.ServiceAccount) {
	return func(sa *corev1.ServiceAccount) { sa.Labels = l }
}

func TestAudit_NamedSubjectsReplaceTheSelection(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(account("other", "web"), nil), clusterGrant(group("system:authenticated"), getPods))

	report := mustAudit(t, snap, Options{Namespace: "agents", Subjects: []Subject{account("other", "web"), account("other", "web")}})

	assertLines(t, audited(report), []string{"ServiceAccount/other/web"})
	if report.Skipped != 2 {
		t.Errorf("Skipped = %d, want 2", report.Skipped)
	}
}

func TestAudit_FailsForANamedSubjectThatDoesNotExist(t *testing.T) {
	_, err := Audit(snapshot(serviceAccount(agent, nil)), nil, Options{Subjects: []Subject{agent, account("agents", "typo")}})
	if !errors.Is(err, ErrSubjectNotFound) {
		t.Fatalf("error = %v, want ErrSubjectNotFound", err)
	}
	if want := "subject not found: ServiceAccount/agents/typo"; err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
}

func TestAudit_SubjectsAreTheServiceAccountsAndEverySubjectOfABinding(t *testing.T) {
	snap := snapshot(serviceAccount(account("web", "default"), nil), clusterGrant(account("web", "no-object"), getPods),
		clusterGrant(user("alice"), getPods), clusterGrant(group("ops"), getPods), serviceAccount(account("api", "z"), nil))
	report := mustAudit(t, snap, Options{AllSubjects: true})
	assertLines(t, audited(report), []string{
		"ServiceAccount/api/z", "ServiceAccount/web/default", "ServiceAccount/web/no-object", "User/alice", "Group/ops",
	})
	if report.Skipped != 0 {
		t.Errorf("Skipped = %d, want 0", report.Skipped)
	}
}

func TestAudit_NamespaceLimitsServiceAccountsAndTheirGroupsOnly(t *testing.T) {
	snap := snapshot(serviceAccount(agent, nil), serviceAccount(account("other", "ai-agent"), nil),
		clusterGrant(group("system:serviceaccounts:agents"), getPods), clusterGrant(group("system:serviceaccounts:other"), getPods),
		clusterGrant(group("system:serviceaccounts"), getPods), clusterGrant(user("ci-bot"), getPods))
	for _, opts := range []Options{{Namespace: "agents"}, {Namespace: "agents", AllSubjects: true}} {
		report := mustAudit(t, snap, opts)
		assertLines(t, audited(report), []string{
			"ServiceAccount/agents/ai-agent", "User/ci-bot", "Group/system:serviceaccounts", "Group/system:serviceaccounts:agents",
		})
		if report.Skipped != 2 {
			t.Errorf("Skipped = %d, want 2", report.Skipped)
		}
	}
}

func TestAudit_AlwaysSelectsTheBroadIdentities(t *testing.T) {
	broad := []Subject{
		user("system:anonymous"), group("system:authenticated"), group("system:masters"), group("system:serviceaccounts"),
		group("system:serviceaccounts:web"), group("system:unauthenticated"),
	}
	opts := make([]option, 0, len(broad)+2)
	opts = append(opts, clusterGrant(group("system:nodes"), getPods), clusterGrant(group("ops"), getPods))
	want := make([]string, 0, len(broad))
	for _, s := range broad {
		opts = append(opts, clusterGrant(s, getPods))
		want = append(want, s.String())
	}
	assertLines(t, audited(mustAudit(t, snapshot(opts...), Options{})), want)
	assertLines(t, audited(mustAudit(t, snapshot(opts...), Options{AgentSelector: labels.Everything()})), want)
}

func TestAudit_AllSubjectsSkipsOnlyTheBootstrapIdentitiesOfKubernetes(t *testing.T) {
	bootstrap := func(binding, role string, subjects ...Subject) option {
		return func(s *kube.Snapshot) {
			clusterBinding(binding, role, subjects...)(s)
			s.ClusterRoleBindings[len(s.ClusterRoleBindings)-1].Labels = map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
		}
	}
	scheduler, dns := user("system:kube-scheduler"), account("kube-system", "kube-dns")
	tests := []struct {
		name  string
		opts  []option
		check Subject
		skip  bool
	}{
		{"a control-plane user", []option{bootstrap("system:kube-scheduler", "r", scheduler)}, scheduler, true},
		{"a control-plane ServiceAccount", []option{bootstrap("system:kube-dns", "r", dns)}, dns, true},
		{"a binding named with a dash", []option{bootstrap("addon-kube-dns", "r", dns)}, dns, true},
		{"an extra binding that is not labelled", []option{bootstrap("system:kube-dns", "r", dns), clusterBinding("more", "r", dns)}, dns, false},
		{"a labelled binding to cluster-admin", []option{clusterRole("cluster-admin"), bootstrap("system:kube-dns", "cluster-admin", dns)}, dns, false},
		{"a ServiceAccount added to a foreign default binding", []option{bootstrap("system:kube-scheduler", "r", dns)}, dns, false},
		{"a ServiceAccount outside kube-system", []option{bootstrap("system:ai-agent", "r", agent)}, agent, false},
		{"a user without the system prefix", []option{bootstrap("alice", "r", user("alice"))}, user("alice"), false},
		{"a broad identity", []option{bootstrap("system:discovery", "r", group("system:authenticated"))}, group("system:authenticated"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := mustAudit(t, snapshot(append(tt.opts, clusterRole("r", getPods))...), Options{AllSubjects: true})
			if got := !slices.Contains(audited(report), tt.check.String()); got != tt.skip {
				t.Errorf("skipped = %v, want %v", got, tt.skip)
			}
		})
	}
}

func TestAudit_AllSubjectsTrustsTheBootstrapLabelOnlyInACluster(t *testing.T) {
	subjects := []Subject{account("kube-system", "helper"), user("system:helper"), group("system:nodes")}
	build := func(isOffline bool) *kube.Snapshot {
		snap := snapshot(clusterRole("evil", fullWildcard), clusterBinding("addon-helper", "evil", subjects...))
		snap.ClusterRoleBindings[0].Labels = map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
		snap.Offline = isOffline
		return snap
	}
	fromFiles := mustAudit(t, build(true), Options{AllSubjects: true})
	for _, s := range subjects {
		if findingOf(fromFiles.Findings, "AG003", s) == nil {
			t.Errorf("offline: %s hides behind a label that its own manifest sets", s)
		}
	}
	live := mustAudit(t, build(false), Options{AllSubjects: true})
	if len(live.Subjects) != 0 || live.Skipped != len(subjects) {
		t.Errorf("live: subjects = %v, skipped = %d, want all skipped", audited(live), live.Skipped)
	}
}

func TestAudit_AgentSelectorMatchesServiceAccountAndWorkloadLabels(t *testing.T) {
	ai := map[string]string{"team": "ai"}
	snap := snapshot(
		serviceAccount(account("a", "labelled"), labelled(ai)),
		serviceAccount(account("a", "runs-labelled"), nil), workload("Deployment", "x", account("a", "runs-labelled"), nil, ai),
		serviceAccount(account("a", "ai-agent"), nil),
		clusterGrant(user("ai-agent"), getPods),
	)
	selector, err := labels.Parse("team=ai")
	if err != nil {
		t.Fatal(err)
	}
	report := mustAudit(t, snap, Options{AgentSelector: selector})
	assertLines(t, audited(report), []string{"ServiceAccount/a/labelled", "ServiceAccount/a/runs-labelled"})
	if report.Skipped != 2 {
		t.Errorf("Skipped = %d, want 2", report.Skipped)
	}
}

func TestAudit_KeywordHeuristicsFindAgentsByNamesAndLabels(t *testing.T) {
	plain := account("shop", "web")
	tests := []struct {
		name string
		opts []option
		of   Subject
		want bool
	}{
		{"nothing matches", []option{serviceAccount(plain, labelled(map[string]string{"app": "web"}))}, plain, false},
		{"name token", []option{serviceAccount(account("shop", "my-ai-sa"), nil)}, account("shop", "my-ai-sa"), true},
		{"name in upper case", []option{clusterGrant(user("CI"), getPods)}, user("CI"), true},
		{"token inside a word", []option{serviceAccount(account("shop", "mailer"), nil)}, account("shop", "mailer"), false},
		{"token ci inside a word", []option{serviceAccount(account("shop", "pricing"), nil)}, account("shop", "pricing"), false},
		{"substring keyword inside a word", []option{serviceAccount(account("shop", "reagents"), nil)}, account("shop", "reagents"), true},
		{"namespace", []option{serviceAccount(account("llm", "web"), nil)}, account("llm", "web"), true},
		{"label value", []option{serviceAccount(plain, labelled(map[string]string{"app": "langchain"}))}, plain, true},
		{"last segment of a label key", []option{serviceAccount(plain, labelled(map[string]string{"example.com/mcp": "true"}))}, plain, true},
		{"label key without a prefix", []option{serviceAccount(plain, labelled(map[string]string{"copilot": "true"}))}, plain, true},
		{"prefix of a label key", []option{serviceAccount(plain, labelled(map[string]string{"github.com/tier": "web"}))}, plain, false},
		{"workload name", []option{serviceAccount(plain, nil), workload("CronJob", "n8n", plain, nil, nil)}, plain, true},
		{"workload label value", []option{serviceAccount(plain, nil), workload("Pod", "x", plain, nil, map[string]string{"app": "claude-code"})}, plain, true},
		{"workload label key", []option{serviceAccount(plain, nil), workload("Pod", "x", plain, nil, map[string]string{"agent": "no"})}, plain, false},
		{"workload of another ServiceAccount", []option{serviceAccount(plain, nil), workload("Pod", "agent", account("shop", "api"), nil, nil)}, plain, false},
		{"workload in another namespace", []option{serviceAccount(plain, nil), workload("Pod", "agent", account("other", "web"), nil, nil)}, plain, false},
		{"group", []option{clusterGrant(group("oidc:automation-team"), getPods)}, group("oidc:automation-team"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := slices.Contains(audited(mustAudit(t, snapshot(tt.opts...), Options{})), tt.of.String())
			if got != tt.want {
				t.Errorf("selected = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAudit_WarnsWhenTheSelectionFoundNoAgent(t *testing.T) {
	plain := snapshot(serviceAccount(account("shop", "web"), nil), serviceAccount(account("shop", "db"), nil), clusterGrant(group("system:authenticated"), getPods))
	heuristics := "no subject matched the AI/automation heuristics (2 skipped): use --all-subjects, --agent-label or --subject"
	nothing, _ := labels.Parse("team=ai")
	tests := []struct {
		name string
		snap *kube.Snapshot
		opts Options
		want []string
	}{
		{"only broad identities selected", plain, Options{}, []string{heuristics}},
		{"label matched nothing", plain, Options{AgentSelector: nothing}, []string{"no subject matched --agent-label (2 skipped): use --all-subjects or --subject"}},
		{"all subjects", plain, Options{AllSubjects: true}, []string{}},
		{"an agent was found", snapshot(serviceAccount(agent, nil), serviceAccount(account("shop", "web"), nil)), Options{}, []string{}},
		{"there is nobody else", snapshot(clusterGrant(group("system:authenticated"), getPods)), Options{}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assertLines(t, mustAudit(t, tt.snap, tt.opts).Warnings, tt.want) })
	}
}
