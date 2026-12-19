package render_test

import (
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

var ansiCode = regexp.MustCompile("\x1b\\[[0-9;]*m")

// hostile holds everything that could break a line, drive a terminal or confuse the table writer.
const hostile = "x\nkind: ClusterRoleBinding\r\x1b[2J\t\v\f\u202e\u2028\u0085\xff---"

func auditTable(t *testing.T, r *audit.Report, color bool) string {
	t.Helper()
	return capture(t, func(w io.Writer) error { return render.AuditTable(w, r, color) })
}

func explainTable(t *testing.T, e *audit.Explanation, color bool) string {
	t.Helper()
	return capture(t, func(w io.Writer) error { return render.ExplainTable(w, e, color) })
}

func TestAuditTable_MatchesGolden(t *testing.T) {
	assertGolden(t, "audit.table", auditTable(t, offlineReport(), false))
}

func TestAuditTable_WithoutFindingsMatchesGolden(t *testing.T) {
	assertGolden(t, "audit-clean.table", auditTable(t, cleanReport(), false))
}

func TestAuditTable_SummaryAgreesInNumber(t *testing.T) {
	subjects := func(n int) []audit.SubjectResult { return make([]audit.SubjectResult, n) }
	one, two := []audit.Finding{adminFinding()}, []audit.Finding{adminFinding(), iamFinding()}
	for want, r := range map[string]*audit.Report{
		"1 finding (1 critical, 0 high, 0 medium, 0 low) in 1 of 1 audited subject; 1 subject skipped\n":    {Findings: one, Subjects: subjects(1), Skipped: 1},
		"2 findings (1 critical, 1 high, 0 medium, 0 low) in 2 of 3 audited subjects; 0 subjects skipped\n": {Findings: two, Subjects: subjects(3)},
		"No findings in 1 audited subject; 2 subjects skipped\n":                                            {Subjects: subjects(1), Skipped: 2},
		"No findings in 0 audited subjects; 1 subject skipped\n":                                            {Skipped: 1},
	} {
		if out := auditTable(t, r, false); !strings.HasSuffix("\n"+out, "\n"+want) {
			t.Errorf("want the summary %q, got:\n%s", want, out)
		}
	}
}

func TestAuditTable_JoinsDistinctScopes(t *testing.T) {
	f := execFinding()
	f.Evidence = append(f.Evidence, audit.Evidence{Scope: "shared"}, audit.Evidence{Scope: "*"}, audit.Evidence{Scope: "shared"})
	out := auditTable(t, &audit.Report{Findings: []audit.Finding{f}}, false)
	if !strings.Contains(out, "  *,agents,shared  ") {
		t.Errorf("want the distinct scopes, sorted and comma-joined:\n%s", out)
	}
}

func TestAuditTable_HostileNamesStayOnOneLine(t *testing.T) {
	f := finding("AG003", audit.Subject{Kind: audit.KindUser, Name: hostile}, hostile, audit.Evidence{Scope: hostile})
	out := auditTable(t, &audit.Report{Findings: []audit.Finding{f, f}}, false)
	if lines := strings.Split(out, "\n"); len(lines) != 6 { // header, two rows, blank, summary, end
		t.Errorf("want one line per row, got %d lines:\n%q", len(lines), out)
	}
	assertNoControlCharacters(t, out)
}

func TestTables_ColorDoesNotShiftColumns(t *testing.T) {
	tables := map[string]func(color bool) string{
		"audit":   func(color bool) string { return auditTable(t, offlineReport(), color) },
		"explain": func(color bool) string { return explainTable(t, explanation(), color) },
	}
	for name, table := range tables {
		t.Run(name, func(t *testing.T) {
			colored, plain := table(true), table(false)
			if ansiCode.MatchString(plain) {
				t.Errorf("want no color codes with color off: %q", plain)
			}
			if !ansiCode.MatchString(colored) {
				t.Errorf("want color codes with color on: %q", colored)
			}
			if got := ansiCode.ReplaceAllString(colored, ""); got != plain {
				t.Errorf("color moved the columns:\n got:\n%s\nwant:\n%s", got, plain)
			}
		})
	}
}

func TestAuditTable_ColorsOnlyTheSeverityCell(t *testing.T) {
	low := automountFinding()
	low.Severity = audit.SeverityLow
	out := auditTable(t, &audit.Report{Findings: []audit.Finding{adminFinding(), iamFinding(), automountFinding(), low}}, true)
	lines := strings.Split(out, "\n")
	for i, prefix := range []string{
		"SEVERITY ", "\x1b[1;31mCRITICAL\x1b[0m ", "\x1b[31mHIGH\x1b[0m ", "\x1b[33mMEDIUM\x1b[0m ", "LOW ",
	} {
		rest, ok := strings.CutPrefix(lines[i], prefix)
		if !ok || strings.Contains(rest, "\x1b") {
			t.Errorf("line %d: want %q and nothing else colored, got %q", i, prefix, lines[i])
		}
	}
}

func TestExplainTable_MatchesGolden(t *testing.T) {
	assertGolden(t, "explain.table", explainTable(t, explanation(), false))
}

func TestExplainTable_SaysNoneForEmptySections(t *testing.T) {
	out := explainTable(t, &audit.Explanation{Subject: agent, BlastRadius: audit.SeverityLow}, false)
	for _, section := range []string{"Workloads", "Bindings", "Effective permissions", "Escalation paths", "Findings"} {
		if !strings.Contains(out, section+":\n  none\n") {
			t.Errorf("want section %q to say none:\n%s", section, out)
		}
	}
}

func TestExplainTable_ListsAChainOnceHoweverManyRulesItsRoleHas(t *testing.T) {
	out := explainTable(t, explanation(), false)
	const chain = "ServiceAccount/agents/ai-agent -> ClusterRoleBinding/agent-admin -> ClusterRole/cluster-admin  (scope *)\n"
	if n := strings.Count(out, chain); n != 1 {
		t.Errorf("want the chain once, got %d:\n%s", n, out)
	}
}

func TestExplainTable_MarksNonResourceURLs(t *testing.T) {
	e := &audit.Explanation{Subject: agent, Permissions: []audit.Permission{
		{Scope: "*", Binding: adminCRB, Role: adminRole, NonResourceURLs: []string{"/metrics", "/healthz"}, Verbs: []string{"get"}},
	}}
	out := explainTable(t, e, false)
	if row := regexp.MustCompile(` \* +- +nonResourceURLs:/metrics,/healthz +get +- +ClusterRole/cluster-admin\n`); !row.MatchString(out) {
		t.Errorf("want a row that matches %s:\n%s", row, out)
	}
}

func TestExplainTable_HostileNamesAddNoLines(t *testing.T) {
	build := func(s string) *audit.Explanation {
		ref := kube.ObjectRef{Kind: "Role", Namespace: s, Name: s}
		subject := audit.Subject{Kind: audit.KindUser, Name: s}
		list := []string{s, s}
		return &audit.Explanation{
			Subject: subject, BlastRadius: audit.SeverityHigh, Workloads: []kube.ObjectRef{ref},
			Permissions: []audit.Permission{
				{Scope: s, Binding: ref, Role: ref, Via: s, APIGroups: list, Resources: list, ResourceNames: list, Verbs: list},
				{Scope: s, Binding: ref, Role: ref, NonResourceURLs: list, Verbs: list},
			},
			EscalationPaths: []audit.EscalationPath{{
				Kind: "run-as", Scope: s, Description: s, Role: ref, Binding: ref,
				Targets: []audit.Target{{Subject: subject, BlastRadius: audit.SeverityHigh}},
			}},
			Findings: []audit.Finding{finding("AG005", subject, s, audit.Evidence{Scope: s})},
		}
	}
	harmless, out := explainTable(t, build("x"), false), explainTable(t, build(hostile), false)
	if got, want := strings.Count(out, "\n"), strings.Count(harmless, "\n"); got != want {
		t.Errorf("want %d lines, got %d:\n%q", want, got, out)
	}
	assertNoControlCharacters(t, out)
}

func assertNoControlCharacters(t *testing.T, out string) {
	t.Helper()
	for line := range strings.SplitSeq(out, "\n") {
		if line != render.Sanitize(line) {
			t.Errorf("control characters in the output: %q", line)
		}
	}
}

type failingWriter struct{}

var errDiskFull = errors.New("disk full")

func (failingWriter) Write([]byte) (int, error) { return 0, errDiskFull }

func TestWriters_ReturnTheErrorOfTheWriter(t *testing.T) {
	w := failingWriter{}
	errs := map[string]error{
		"AuditTable":   render.AuditTable(w, offlineReport(), false),
		"AuditJSON":    render.AuditJSON(w, offlineReport(), render.AuditMeta{}),
		"AuditYAML":    render.AuditYAML(w, offlineReport(), render.AuditMeta{}),
		"SARIF":        render.SARIF(w, offlineReport(), "v1"),
		"ExplainTable": render.ExplainTable(w, explanation(), false),
		"ExplainJSON":  render.ExplainJSON(w, explanation()),
		"ExplainYAML":  render.ExplainYAML(w, explanation()),
		"SuggestYAML":  render.SuggestYAML(w, suggestion()),
		"SuggestJSON":  render.SuggestJSON(w, suggestion()),
	}
	for name, err := range errs {
		if !errors.Is(err, errDiskFull) {
			t.Errorf("%s: want the write error, got %v", name, err)
		}
	}
}
