package eks

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func mustLoad(t *testing.T, dir string) *Inventory {
	t.Helper()
	inv, err := Load(dir)
	if err != nil {
		t.Fatalf("Load(%q): %v", dir, err)
	}
	return inv
}

// writeFiles creates a directory with the given files (path -> content).
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// summary is a violation on one line: role policy sid actions missing trust file:line.
func summary(v *Violation) string {
	role := "-"
	if v.Role != nil {
		role = v.Role.Name + "(" + v.Role.Address + ")"
	}
	return fmt.Sprintf("%s %s sid=%s %s missing=%s trust=%s %s:%d", role, v.Policy, v.Sid,
		strings.Join(v.Actions, ","), strings.Join(v.Missing, ","), v.Trust, v.Source.File, v.Source.Line)
}

func summaries(violations []Violation) []string {
	out := make([]string, 0, len(violations))
	for i := range violations {
		out = append(out, summary(&violations[i]))
	}
	return out
}

const bothTags = "eks-cluster-name,kubernetes-namespace"

func TestLoadAndCheck_ReportTheUnpinnedStatementsOfEachFixture(t *testing.T) {
	tests := []struct {
		fixture  string
		want     []string
		warnings []string // substrings, in order; there must be no other warning
	}{
		{
			fixture: "pod-identity-unpinned",
			want: []string{
				"agent(aws_iam_role.agent) aws_iam_role_policy.deploy sid=PassRoles iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/pod-identity-unpinned/main.tf:23",
			},
		},
		{fixture: "pinned-by-policy"},
		{fixture: "pinned-by-variable"},
		{fixture: "pinned-by-trust"},
		{
			fixture: "one-tag-missing",
			want: []string{
				"agent(aws_iam_role.agent) aws_iam_role_policy.deploy sid= iam:PassRole missing=kubernetes-namespace trust=pod-identity testdata/one-tag-missing/policy.tf:2",
			},
		},
		{
			fixture: "irsa",
			want: []string{
				"any-namespace(aws_iam_role.any_namespace) aws_iam_policy.pass sid= iam:PassRole missing=" + bothTags + " trust=irsa testdata/irsa/main.tf:53",
				"- aws_iam_policy.pass sid= iam:PassRole missing=" + bothTags + " trust=none testdata/irsa/main.tf:53",
			},
			warnings: []string{"aws_iam_role_policy_attachment.both: role is not statically resolvable"},
		},
		{
			fixture: "other-trust",
			want: []string{
				"lambda(aws_iam_role.lambda) aws_iam_role.lambda sid= iam:PassRole missing=" + bothTags + " trust=other testdata/other-trust/main.tf:9",
			},
		},
		{
			fixture: "jsonencode",
			want: []string{
				"(aws_iam_role.worker) aws_iam_role_policy.references sid=Pass iam:PassRole missing=" + bothTags + " trust=none testdata/jsonencode/main.tf:8",
				"(aws_iam_role.worker) aws_iam_role_policy.heredoc sid=Heredoc iam:PassRole missing=" + bothTags + " trust=none testdata/jsonencode/main.tf:30",
			},
			warnings: []string{
				"main.tf:1: aws_iam_role.worker: policy is not statically resolvable (value is only known at plan time); not audited",
				"aws_iam_role_policy.broken_by_interpolation: policy is not statically resolvable (",
				"aws_iam_role_policy.from_file: policy is not statically resolvable (function file is not evaluated); not audited",
				"aws_iam_role_policy.from_local: policy is not statically resolvable (value is only known at plan time); not audited",
				"aws_iam_role_policy.references: statement 2 (UnknownAction): 1 of 1 Action entries not statically known; not audited",
				"aws_iam_role_policy.references: statement 3: not statically known; statement not audited",
			},
		},
		{
			fixture: "dynamic",
			want: []string{
				"- data.aws_iam_policy_document.mixed sid=Literal iam:PassRole missing=" + bothTags + " trust=none testdata/dynamic/main.tf:4",
			},
			warnings: []string{
				`data.aws_iam_policy_document.mixed: not statically resolvable: dynamic "condition", dynamic "statement", source_policy_documents; only the literal parts are audited`,
				"module.consumer: modules are not resolved",
			},
		},
		{
			fixture: "association",
			warnings: []string{
				"aws_eks_pod_identity_association.unknown_namespace: namespace or service_account is not statically resolvable",
				"aws_eks_pod_identity_association.unknown_role: role_arn does not name a role",
			},
		},
		{
			fixture: "attachments",
			want: []string{
				"- aws_iam_policy.unattached sid= iam:PassRole missing=" + bothTags + " trust=none testdata/attachments/main.tf:3",
				"- aws_iam_role_policy.unknown_role sid= iam:PassRole missing=" + bothTags + " trust=none testdata/attachments/main.tf:8",
			},
			warnings: []string{
				"aws_iam_role_policy_attachment.managed: policy_arn (arn:aws:iam::aws:policy/AdministratorAccess) does not name a policy",
				"aws_iam_role_policy.unknown_role: role is not statically resolvable",
			},
		},
		{
			fixture: "two-dirs",
			want: []string{
				"agent-a(aws_iam_role.agent) aws_iam_role_policy.agent sid= iam:PassRole missing=" + bothTags + " trust=other testdata/two-dirs/a/main.tf:8",
				"- aws_iam_role_policy.elsewhere sid= iam:PassRole missing=" + bothTags + " trust=none testdata/two-dirs/c/main.tf:3",
			},
			warnings: []string{"two-dirs/c/main.tf:1: aws_iam_role_policy.elsewhere: role is not statically resolvable"},
		},
		{
			fixture: "json-policy",
			want: []string{
				"- testdata/json-policy/policy.json#$ sid=Raw iam:PassRole missing=" + bothTags + " trust=none testdata/json-policy/policy.json:1",
			},
		},
		{
			fixture: "account-details",
			want: []string{
				"- testdata/account-details/details.json#$.Policies[0].PolicyVersionList[0].Document sid=Managed eks:CreatePodIdentityAssociation missing=" + bothTags + " trust=none testdata/account-details/details.json:1",
				"object-role() testdata/account-details/details.json#$.RoleDetailList[0].RolePolicyList[0].PolicyDocument sid=Object iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/account-details/details.json:1",
				"string-role() testdata/account-details/details.json#$.RoleDetailList[1].RolePolicyList[0].PolicyDocument sid=String iam:PassRole missing=" + bothTags + " trust=irsa testdata/account-details/details.json:1",
			},
		},
		{
			fixture: "plan",
			want: []string{
				"agent() testdata/plan/plan.json#$.planned_values.root_module.child_modules[0].resources[1].values.policy sid=Planned iam:PassRole missing=" + bothTags + " trust=pod-identity testdata/plan/plan.json:1",
			},
			warnings: []string{"aws_iam_policy.computed: policy is not statically resolvable"},
		},
		{fixture: "split-files"},
		{
			fixture: "policy-versions",
			want: []string{
				"- testdata/policy-versions/details.json#$.Policies[1].PolicyVersionList[0].Document sid=BrokenNow iam:PassRole missing=" + bothTags + " trust=none testdata/policy-versions/details.json:1",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			inv := mustLoad(t, filepath.Join("testdata", tt.fixture))

			if got := summaries(Check(inv)); !reflect.DeepEqual(got, append([]string{}, tt.want...)) {
				t.Errorf("violations:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(tt.want, "\n     "))
			}
			if len(inv.Warnings) != len(tt.warnings) {
				t.Fatalf("got %d warnings, want %d:\n%s", len(inv.Warnings), len(tt.warnings), strings.Join(inv.Warnings, "\n"))
			}
			for i, want := range tt.warnings {
				if !strings.Contains(inv.Warnings[i], want) {
					t.Errorf("warning %d = %q, want it to contain %q", i, inv.Warnings[i], want)
				}
			}
		})
	}
}

func TestCheck_ReportsThePinnedFixturesOnceTheirPinsAreGone(t *testing.T) {
	for _, fixture := range []string{"pinned-by-policy", "pinned-by-variable", "pinned-by-trust", "split-files"} {
		t.Run(fixture, func(t *testing.T) {
			inv := mustLoad(t, filepath.Join("testdata", fixture))
			for _, role := range inv.Roles {
				role.Trust = nil
				for _, policy := range role.Policies {
					for i := range policy.Statements {
						policy.Statements[i].Conditions, policy.Statements[i].Resources = nil, nil
					}
				}
			}

			if got := Check(inv); len(got) != 1 || got[0].Role == nil || got[0].Role.Name != "agent" {
				t.Errorf("violations = %q, want one of the role agent", summaries(got))
			}
		})
	}
}

func TestLoad_LinksPodIdentityAssociationsToTheirRoles(t *testing.T) {
	for fixture, want := range map[string][]string{
		"association": {"/agents/ai-agent agent", "prod/ops/deployer agent"},
		"plan":        {"prod/agents/ai-agent agent"},
	} {
		t.Run(fixture, func(t *testing.T) {
			inv := mustLoad(t, filepath.Join("testdata", fixture))

			var got []string
			for _, a := range inv.Associations {
				got = append(got, fmt.Sprintf("%s/%s/%s %s", a.ClusterName, a.Namespace, a.ServiceAccount, a.Role.Name))
				if a.Role != inv.Roles[0] {
					t.Errorf("association of %s does not point to the role of the inventory", a.ServiceAccount)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("associations = %q, want %q", got, want)
			}
		})
	}
}

func TestLoad_AuditsTheKnownActionsOfAPartlyKnownStatement(t *testing.T) {
	const unknownEntry = "statement 1 (S): 1 of 2 Action entries not statically known; not audited"
	hcl := func(attributes string) map[string]string {
		return map[string]string{"main.tf": "data \"aws_iam_policy_document\" \"p\" {\n  statement {\n    sid = \"S\"\n    resources = [\"*\"]\n" + attributes + "\n  }\n}\n"}
	}
	jsonPolicy := func(members string) map[string]string {
		return map[string]string{"p.json": `{"Statement": [{"Sid": "S", "Resource": "*", ` + members + `}]}`}
	}
	tests := []struct {
		name    string
		files   map[string]string
		want    []string // allowed dangerous actions
		warning string
	}{
		{"HCL, dangerous", hcl(`actions = ["iam:PassRole", var.x]`), []string{passRole}, unknownEntry},
		{"HCL, harmless", hcl(`actions = ["s3:GetObject", var.x]`), nil, unknownEntry},
		{"HCL, NotAction", hcl(`not_actions = ["s3:*", var.x]`), nil, "statement 1 (S): NotAction is not statically known; statement not audited"},
		{"HCL, Effect", hcl("actions = [\"iam:PassRole\"]\neffect = var.x"), nil, "statement 1 (S): the Effect is neither"},
		{"JSON, dangerous", jsonPolicy(`"Effect": "Allow", "Action": ["iam:PassRole", {"Ref": "X"}]`), []string{passRole}, unknownEntry},
		{"JSON, harmless", jsonPolicy(`"Effect": "Allow", "Action": [{"Ref": "X"}, "s3:GetObject"]`), nil, unknownEntry},
		{"JSON, NotAction", jsonPolicy(`"Effect": "Allow", "NotAction": ["s3:*", {"Ref": "X"}]`), nil, "statement 1 (S): NotAction is not statically known; statement not audited"},
		{"JSON, Effect", jsonPolicy(`"Effect": {"Ref": "X"}, "Action": "iam:PassRole"`), nil, "statement 1 (S): the Effect is neither"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := mustLoad(t, writeFiles(t, tt.files))

			var got []string
			for _, v := range Check(inv) {
				got = append(got, v.Actions...)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("actions = %q, want %q", got, tt.want)
			}
			if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], tt.warning) {
				t.Errorf("warnings = %q, want one with %q", inv.Warnings, tt.warning)
			}
		})
	}
}

func TestLoad_KeepsRolesOfFilesWithDifferentTrustPoliciesApart(t *testing.T) {
	role := func(condition string) string {
		return `{"RoleName": "agent",
			"AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole",
				"Principal": {"Service": "pods.eks.amazonaws.com"}, "Condition": ` + condition + `}},
			"RolePolicyList": [{"PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}}}]}`
	}
	dir := writeFiles(t, map[string]string{
		"dev.json":  role(`{"StringEquals": {"aws:RequestTag/kubernetes-namespace": "a", "aws:RequestTag/eks-cluster-name": "dev"}}`),
		"prod.json": role(`{}`),
	})

	got := Check(mustLoad(t, dir))

	if len(got) != 1 || filepath.Base(got[0].Source.File) != "prod.json" {
		t.Errorf("violations = %q, want only the one of prod.json", summaries(got))
	}
}

func TestLoad_FailsOnInputThatCannotBeAudited(t *testing.T) {
	big := writeFiles(t, map[string]string{"big.json": ""})
	if err := os.Truncate(filepath.Join(big, "big.json"), maxFileSize+1); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, dir, want string
	}{
		{"malformed JSON", "testdata/malformed-json", "testdata/malformed-json/bad.json"},
		{"malformed Terraform", "testdata/malformed-tf", "testdata/malformed-tf/bad.tf:4"},
		{"missing directory", "testdata/no-such-dir", "no-such-dir"},
		{"a file instead of a directory", "testdata/plan/plan.json", "not a directory"},
		{"empty directory", t.TempDir(), "no *.tf or *.json files"},
		{"only hidden directories", writeFiles(t, map[string]string{".terraform/x.json": "{}", "readme.txt": ""}), "no *.tf or *.json files"},
		{"oversized file", big, "big.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.dir)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoad_RejectsNestingThatWouldOverflowTheStack(t *testing.T) {
	const repeats = maxOperators + 1
	for _, nesting := range []string{"[", "(", "{a=", "f(", `"${`, "!", "-", "1+", "1?1:", `"%{if a}`} {
		t.Run(nesting, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{
				"main.tf": "resource \"aws_iam_policy\" \"p\" {\n  policy = " + strings.Repeat(nesting, repeats) + "1\n}\n",
			})
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "main.tf:2: nested too deeply") {
				t.Errorf("Load error = %.200v", err)
			}
		})
	}
}

func TestLoad_AcceptsALongOperatorChainBelowTheLimit(t *testing.T) {
	for _, chain := range []string{"!", "1+", "1?1:"} {
		dir := writeFiles(t, map[string]string{
			"main.tf": "resource \"aws_iam_policy\" \"p\" {\n  policy = " + strings.Repeat(chain, maxOperators-1) + "1\n}\n",
		})
		if inv := mustLoad(t, dir); len(inv.Warnings) != 1 {
			t.Errorf("%q: warnings = %.300q, want one for the policy", chain, inv.Warnings)
		}
	}
}

func TestLoad_NamesWhatAPlanLeavesUnknownUntilApply(t *testing.T) {
	dir := writeFiles(t, map[string]string{"plan.json": `{"planned_values": {"resources": [
		{"address": "aws_iam_role.nameless", "type": "aws_iam_role", "values": {"name_prefix": "agent-",
			"inline_policy": [{"policy": "{\"Statement\": {\"Effect\": \"Allow\", \"Action\": \"iam:PassRole\", \"Resource\": \"*\"}}"}]}},
		{"address": "aws_eks_pod_identity_association.a", "type": "aws_eks_pod_identity_association",
			"values": {"service_account": "a", "role_arn": "arn:aws:iam::123456789012:role/agent"}}
	]}}`})

	inv := mustLoad(t, dir)

	if got := Check(inv); len(got) != 1 || got[0].Role == nil || got[0].Role.Address != "aws_iam_role.nameless" {
		t.Errorf("violations = %q, want one of the role without a known name", summaries(got))
	}
	if len(inv.Associations) != 0 {
		t.Errorf("an association without a known namespace was kept: %+v", inv.Associations)
	}
	if len(inv.Warnings) != 2 ||
		!strings.Contains(inv.Warnings[0], "aws_iam_role.nameless: policy is not statically resolvable") ||
		!strings.Contains(inv.Warnings[1], "aws_eks_pod_identity_association.a: namespace or service_account is not statically resolvable") {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_AuditsTheFirstOfTwoDefinitionsAndWarns(t *testing.T) {
	policy := func(action string) string {
		return `resource "aws_iam_policy" "p" {
  policy = jsonencode({ Statement = { Effect = "Allow", Action = "` + action + `", Resource = "*" } })
}`
	}
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf": policy("iam:PassRole"), "override.tf": policy("s3:*")}))

	if got := Check(inv); len(got) != 1 || len(inv.Unattached) != 1 {
		t.Errorf("violations = %q", summaries(got))
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "override.tf:1: aws_iam_policy.p: defined more than once") {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_DoesNotFollowSymlinks(t *testing.T) {
	outside := writeFiles(t, map[string]string{"secret.json": `{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}`})
	dir := writeFiles(t, map[string]string{"empty.json": "{}"})
	for name, target := range map[string]string{"file.json": filepath.Join(outside, "secret.json"), "dir": outside} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}

	inv := mustLoad(t, dir)

	if len(inv.Unattached) != 0 {
		t.Errorf("a policy outside the directory was read: %+v", inv.Unattached[0])
	}
	if len(inv.Warnings) != 2 || !strings.Contains(inv.Warnings[0], "symlinks are not followed") {
		t.Errorf("warnings = %q, want one for each symlink", inv.Warnings)
	}
}

func TestLoad_WarnsThatTerraformJSONSyntaxIsNotRead(t *testing.T) {
	inv := mustLoad(t, writeFiles(t, map[string]string{"main.tf.json": `{"resource": {}}`}))

	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "main.tf.json: Terraform JSON syntax is not supported") {
		t.Errorf("warnings = %q", inv.Warnings)
	}
}

func TestLoad_DecodesEveryPartOfATerraformPolicyDocument(t *testing.T) {
	dir := writeFiles(t, map[string]string{"main.tf": `
resource "aws_iam_role" "r" {
  name               = "r-${var.env}"
  assume_role_policy = data.aws_iam_policy_document.d.json
}
data "aws_iam_policy_document" "d" {
  statement {
    not_actions   = ["iam:*"]
    not_resources = ["arn:x"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    principals {
      type        = "AWS"
      identifiers = var.accounts
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["a-&{aws:username}", "b-${var.x}"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["c"]
    }
  }
}`})

	role := mustLoad(t, dir).Roles[0]

	want := Statement{
		Effect:     "Allow",
		NotActions: []string{"iam:*"},
		Resources:  []string{},
		Principals: map[string][]string{"*": {"*"}, "AWS": {Unknown}},
		Conditions: []Condition{{Operator: "StringLike", Key: "aws:PrincipalArn", Values: []string{"a-${aws:username}", "b-" + Unknown, "c"}}},
		Source:     Source{File: filepath.ToSlash(filepath.Join(dir, "main.tf")), Line: 7},
	}
	if got := role.Trust.Statements[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("statement =\n%+v, want\n%+v", got, want)
	}
	if role.Name != "" {
		t.Errorf("a role name with an interpolation is not statically known, got %q", role.Name)
	}
}
