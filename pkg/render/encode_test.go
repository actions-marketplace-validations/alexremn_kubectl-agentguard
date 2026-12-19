package render_test

import (
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

var offlineMeta = render.AuditMeta{Mode: "offline", FailOn: audit.SeverityLow, Failed: true}

func TestAuditJSON_MatchesGolden(t *testing.T) {
	assertGolden(t, "audit.json", capture(t, func(w io.Writer) error { return render.AuditJSON(w, offlineReport(), offlineMeta) }))
}

func TestAuditYAML_MatchesGolden(t *testing.T) {
	assertGolden(t, "audit.yaml", capture(t, func(w io.Writer) error { return render.AuditYAML(w, offlineReport(), offlineMeta) }))
}

func TestExplainJSON_MatchesGolden(t *testing.T) {
	assertGolden(t, "explain.json", capture(t, func(w io.Writer) error { return render.ExplainJSON(w, explanation()) }))
}

func TestSuggestJSON_MatchesGolden(t *testing.T) {
	assertGolden(t, "suggest.json", capture(t, func(w io.Writer) error { return render.SuggestJSON(w, suggestion()) }))
}

func TestYAML_HasTheStructureOfTheJSON(t *testing.T) {
	cases := map[string]struct{ json, yaml func(io.Writer) error }{
		"audit": {
			func(w io.Writer) error { return render.AuditJSON(w, offlineReport(), offlineMeta) },
			func(w io.Writer) error { return render.AuditYAML(w, offlineReport(), offlineMeta) },
		},
		"explain": {
			func(w io.Writer) error { return render.ExplainJSON(w, explanation()) },
			func(w io.Writer) error { return render.ExplainYAML(w, explanation()) },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var fromJSON, fromYAML any
			if err := json.Unmarshal([]byte(capture(t, tc.json)), &fromJSON); err != nil {
				t.Fatal(err)
			}
			if err := yaml.Unmarshal([]byte(capture(t, tc.yaml)), &fromYAML); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(fromJSON, fromYAML) {
				t.Errorf("structures differ:\njson %v\nyaml %v", fromJSON, fromYAML)
			}
		})
	}
}

func TestStructuredOutput_WritesNilSlicesAsEmptyLists(t *testing.T) {
	findings := []audit.Finding{{RuleID: "AG003"}, {RuleID: "AG007", Evidence: []audit.Evidence{{IAM: &audit.IAMEvidence{}}}}}
	report := &audit.Report{Findings: findings}
	explained := &audit.Explanation{Findings: findings, Permissions: []audit.Permission{{}}}
	suggested := &audit.Suggestion{
		Roles:        []rbacv1.Role{{}, {Rules: []rbacv1.PolicyRule{{}}}},
		ClusterRoles: []rbacv1.ClusterRole{{}, {Rules: []rbacv1.PolicyRule{{}}}},
	}
	writers := map[string]func(io.Writer) error{
		"audit json":         func(w io.Writer) error { return render.AuditJSON(w, report, offlineMeta) },
		"audit json, empty":  func(w io.Writer) error { return render.AuditJSON(w, &audit.Report{}, offlineMeta) },
		"audit yaml":         func(w io.Writer) error { return render.AuditYAML(w, report, offlineMeta) },
		"explain json":       func(w io.Writer) error { return render.ExplainJSON(w, explained) },
		"explain json empty": func(w io.Writer) error { return render.ExplainJSON(w, &audit.Explanation{}) },
		"explain yaml":       func(w io.Writer) error { return render.ExplainYAML(w, explained) },
		"suggest json":       func(w io.Writer) error { return render.SuggestJSON(w, suggested) },
		"suggest json empty": func(w io.Writer) error { return render.SuggestJSON(w, &audit.Suggestion{}) },
		"sarif":              func(w io.Writer) error { return render.SARIF(w, &audit.Report{}, "dev") },
	}
	for name, write := range writers {
		if out := capture(t, write); strings.Contains(out, "null") {
			t.Errorf("%s: want no null:\n%s", name, out)
		}
	}
	if report.Warnings != nil || findings[0].Evidence != nil || findings[1].Evidence[0].IAM.Actions != nil {
		t.Error("want the report left as it was")
	}
}

func TestJSON_DoesNotEscapeHTMLAndEndsWithANewline(t *testing.T) {
	out := capture(t, func(w io.Writer) error { return render.AuditJSON(w, offlineReport(), offlineMeta) })
	if !strings.Contains(out, "ClusterRole <y>") || !strings.HasSuffix(out, "}\n") {
		t.Errorf("want literal <y> and a trailing newline:\n%s", out)
	}
}

func TestYAML_KeepsEveryCharacterOfAName(t *testing.T) {
	var name strings.Builder
	for r := rune(0); r <= 0x10400; r++ {
		if utf8.ValidRune(r) {
			name.WriteRune(r)
		}
	}
	want := []string{name.String(), "a\u0085---\u0085kind: Role", "a\u009b31m", "a\U000e0001\U000f0000b"}
	out := capture(t, func(w io.Writer) error { return render.AuditYAML(w, &audit.Report{Warnings: want}, offlineMeta) })
	var got struct{ Warnings []string }
	if err := yaml.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Warnings, want) {
		t.Error("want the names unchanged")
	}
}

func TestOutput_NeverHoldsARawInvisibleCharacter(t *testing.T) {
	for class, text := range invisible {
		name := ordinaryText + text + "31m"
		f := adminFinding()
		f.Subject = audit.Subject{Kind: audit.KindUser, Name: name}
		report := &audit.Report{Findings: []audit.Finding{f}}
		outputs := map[string]string{
			"table": auditTable(t, report, false),
			"json":  capture(t, func(w io.Writer) error { return render.AuditJSON(w, report, offlineMeta) }),
			"sarif": capture(t, func(w io.Writer) error { return render.SARIF(w, report, "v1") }),
		}
		for format, out := range outputs {
			if strings.ContainsAny(out, text) {
				t.Errorf("%s in %s: want no raw character: %q", class, format, out)
			}
			if !strings.Contains(out, ordinaryText) {
				t.Errorf("%s in %s: want ordinary text left as it is", class, format)
			}
		}
		var got audit.Report
		if err := json.Unmarshal([]byte(outputs["json"]), &got); err != nil {
			t.Fatal(err)
		}
		if got.Findings[0].Subject.Name != name {
			t.Errorf("%s: want the name unchanged in JSON, got %q", class, got.Findings[0].Subject.Name)
		}
	}
}
