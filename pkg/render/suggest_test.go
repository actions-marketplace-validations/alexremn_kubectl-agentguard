package render_test

import (
	"io"
	"reflect"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

func suggestYAML(t *testing.T, s *audit.Suggestion) string {
	t.Helper()
	return capture(t, func(w io.Writer) error { return render.SuggestYAML(w, s) })
}

// documents splits a manifest the way kubectl does, at lines that start with "---".
func documents(out string) []string { return strings.Split(out, "\n---\n") }

func TestSuggestYAML_MatchesGolden(t *testing.T) {
	assertGolden(t, "suggest.yaml", suggestYAML(t, suggestion()))
}

func TestSuggestYAML_IsAManifestOfTheSuggestedRoles(t *testing.T) {
	want := suggestion()
	docs := documents(suggestYAML(t, want))
	if len(docs) != 3 {
		t.Fatalf("want 3 documents, got %d", len(docs))
	}
	for i := range want.Roles {
		var got rbacv1.Role
		if err := yaml.UnmarshalStrict([]byte(docs[i]), &got); err != nil {
			t.Fatal(err)
		}
		want.Roles[i].TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}
		if !reflect.DeepEqual(got, want.Roles[i]) {
			t.Errorf("document %d: got %+v, want %+v", i, got, want.Roles[i])
		}
	}
	var got rbacv1.ClusterRole
	if err := yaml.UnmarshalStrict([]byte(docs[2]), &got); err != nil {
		t.Fatal(err)
	}
	want.ClusterRoles[0].TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}
	if !reflect.DeepEqual(got, want.ClusterRoles[0]) {
		t.Errorf("got %+v, want %+v", got, want.ClusterRoles[0])
	}
}

func TestSuggestYAML_HasNoCreationTimestamp(t *testing.T) {
	if out := suggestYAML(t, suggestion()); strings.Contains(out, "creationTimestamp") {
		t.Errorf("want no creationTimestamp:\n%s", out)
	}
}

func TestSuggestYAML_WithoutRolesIsCommentsOnly(t *testing.T) {
	s := suggestion()
	s.Roles, s.ClusterRoles = nil, nil
	assertCommentsOnly(t, suggestYAML(t, s))
}

func TestSuggestYAML_HostileTextCannotLeaveTheComments(t *testing.T) {
	for _, text := range []string{
		"x\nkind: ClusterRoleBinding", "x\n---\nkind: ClusterRoleBinding", "x\r---\rkind: Role", "\u2028---\u0085...", "---",
		"a\ufffeb\uffffc\ufeffd", hostile,
	} {
		list := []string{text}
		assertCommentsOnly(t, suggestYAML(t, &audit.Suggestion{
			Subject: audit.Subject{Kind: audit.KindUser, Name: text},
			Removed: []audit.Removal{{
				RuleID: text, Scope: text, APIGroups: list, Resources: list, Verbs: list, ResourceNames: list, Reason: text, Replacement: text,
			}},
			Notes: list,
		}))
	}
}

func assertCommentsOnly(t *testing.T, out string) {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		if line != "#" && !strings.HasPrefix(line, "# ") {
			t.Errorf("want a comment, got %q", line)
		}
	}
	var got any
	if err := yaml.Unmarshal([]byte(out), &got); err != nil || got != nil {
		t.Errorf("want YAML without a document, got %v, error %v, from %q", got, err, out)
	}
}

func TestSuggestYAML_HostileValuesStayValues(t *testing.T) {
	const name = "x\n---\nkind: ClusterRoleBinding\n"
	s := suggestion()
	s.ClusterRoles = nil
	s.Roles = s.Roles[:1]
	s.Roles[0].Rules = []rbacv1.PolicyRule{{
		APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{name, hostileUTF8}, Verbs: []string{"get"},
	}}
	docs := documents(suggestYAML(t, s))
	if len(docs) != 1 {
		t.Fatalf("want 1 document, got %d:\n%q", len(docs), docs)
	}
	var got rbacv1.Role
	if err := yaml.UnmarshalStrict([]byte(docs[0]), &got); err != nil {
		t.Fatal(err)
	}
	if names := got.Rules[0].ResourceNames; !reflect.DeepEqual(names, []string{name, hostileUTF8}) {
		t.Errorf("want the names unchanged, got %q", names)
	}
}

// hostileUTF8 is hostile without its invalid byte, which no YAML string can hold.
var hostileUTF8 = strings.ToValidUTF8(hostile, "")
