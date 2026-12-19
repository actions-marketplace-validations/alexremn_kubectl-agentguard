package eks

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

const dataPolicyDocument = "data.aws_iam_policy_document"

// terraformBlock is one resource or data block.
type terraformBlock struct {
	kind    string // "aws_iam_role", "data.aws_iam_policy_document"
	address string // kind.name
	source  Source
	body    *hclsyntax.Body
}

// terraform links the IAM blocks of one directory by their addresses.
type terraform struct {
	*scope
	documents map[string]policyDocument
	roles     map[string]*Role
	policies  map[string]*Document // nil when the policy is not resolvable
	used      map[string]bool      // addresses of documents and policies that another block refers to
}

func (s *scope) loadTerraform(files []string) error {
	blocks, err := s.terraformBlocks(files)
	if err != nil {
		return err
	}
	t := &terraform{
		scope:     s,
		documents: map[string]policyDocument{},
		roles:     map[string]*Role{},
		policies:  map[string]*Document{},
		used:      map[string]bool{},
	}
	// In this order every block finds what it refers to.
	for _, step := range []struct {
		kind string
		add  func(terraformBlock)
	}{
		{dataPolicyDocument, t.addDocument},
		{"aws_iam_role", t.addRole},
		{"aws_iam_policy", t.addPolicy},
		{"aws_iam_role_policy", t.addRolePolicy},
		{"aws_iam_role_policy_attachment", t.addAttachment},
		{"aws_eks_pod_identity_association", t.addAssociation},
	} {
		for _, b := range blocks {
			if b.kind == step.kind {
				step.add(b)
			}
		}
	}
	t.addUnattached(blocks)
	return nil
}

// terraformBlocks returns the resource and data blocks of the directory, one for each address.
func (s *scope) terraformBlocks(files []string) ([]terraformBlock, error) {
	var blocks []terraformBlock
	seen := map[string]bool{}
	for _, path := range files {
		if !isTerraform(path) {
			continue
		}
		found, err := s.parseTerraform(path)
		if err != nil {
			return nil, err
		}
		for _, b := range found {
			if seen[b.address] { // an override.tf file, or an invalid configuration
				s.inv.warnf("%s:%d: %s: defined more than once in this directory; only the first definition is audited",
					b.source.File, b.source.Line, b.address)
				continue
			}
			seen[b.address] = true
			blocks = append(blocks, b)
		}
	}
	return blocks, nil
}

// parseTerraform returns the resource and data blocks of one file.
func (s *scope) parseTerraform(path string) ([]terraformBlock, error) {
	content, err := readFile(path)
	if err != nil {
		return nil, err
	}
	name := displayPath(path)
	if err := checkDepth(content, name); err != nil {
		return nil, err
	}
	file, diags := hclsyntax.ParseConfig(content, name, hcl.InitialPos)
	for _, diag := range diags {
		if diag.Severity != hcl.DiagError {
			continue
		}
		line := 1
		if diag.Subject != nil {
			line = diag.Subject.Start.Line
		}
		return nil, fmt.Errorf("%s:%d: %s: %s", name, line, diag.Summary, diag.Detail)
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("%s: unexpected HCL body %T", name, file.Body)
	}
	var blocks []terraformBlock
	for _, b := range body.Blocks {
		source := Source{File: name, Line: b.TypeRange.Start.Line}
		switch {
		case b.Type == "module" && len(b.Labels) == 1:
			s.inv.warnf("%s:%d: module.%s: modules are not resolved; IAM objects it creates from outside the given directory are not audited",
				name, source.Line, b.Labels[0])
		case (b.Type == "resource" || b.Type == "data") && len(b.Labels) == 2:
			kind := b.Labels[0]
			if b.Type == "data" {
				kind = "data." + kind
			}
			blocks = append(blocks, terraformBlock{kind: kind, address: kind + "." + b.Labels[1], source: source, body: b.Body})
		}
	}
	return blocks, nil
}

const (
	maxNesting   = 1000   // open brackets and templates
	maxOperators = 100000 // in one file
)

// checkDepth rejects a file that nests so deeply that the recursive HCL parser and evaluator would overflow
// the stack, which ends the process and cannot be recovered from. Brackets nest until they are closed.
// Operators, index brackets and template directives can also nest one into the next without an end in sight,
// so their number is limited as a whole, far above that of any real file.
func checkDepth(content []byte, name string) error {
	tokens, _ := hclsyntax.LexConfig(content, name, hcl.InitialPos) // ParseConfig reports the diagnostics
	depth, operators := 0, 0
	for i := range tokens {
		switch tokens[i].Type {
		case hclsyntax.TokenOBrack, hclsyntax.TokenTemplateControl:
			depth++
			operators++
		case hclsyntax.TokenOBrace, hclsyntax.TokenOParen, hclsyntax.TokenOQuote, hclsyntax.TokenOHeredoc, hclsyntax.TokenTemplateInterp:
			depth++
		case hclsyntax.TokenCBrack, hclsyntax.TokenCBrace, hclsyntax.TokenCParen, hclsyntax.TokenCQuote, hclsyntax.TokenCHeredoc,
			hclsyntax.TokenTemplateSeqEnd:
			depth--
		case hclsyntax.TokenBang, hclsyntax.TokenMinus, hclsyntax.TokenPlus, hclsyntax.TokenStar, hclsyntax.TokenSlash,
			hclsyntax.TokenPercent, hclsyntax.TokenQuestion, hclsyntax.TokenAnd, hclsyntax.TokenOr, hclsyntax.TokenEqualOp,
			hclsyntax.TokenNotEqual, hclsyntax.TokenLessThan, hclsyntax.TokenLessThanEq, hclsyntax.TokenGreaterThan,
			hclsyntax.TokenGreaterThanEq:
			operators++
		}
		if depth > maxNesting || operators > maxOperators {
			return fmt.Errorf("%s:%d: nested too deeply", name, tokens[i].Range.Start.Line)
		}
	}
	return nil
}

func (t *terraform) warn(b terraformBlock, format string, args ...any) {
	t.inv.warnf("%s:%d: %s: %s", b.source.File, b.source.Line, b.address, fmt.Sprintf(format, args...))
}

// text returns the value of an attribute when it is a statically known string, else "".
func (b terraformBlock) text(attribute string) string {
	attr, ok := b.body.Attributes[attribute]
	if !ok {
		return ""
	}
	if text, ok := evaluate(attr.Expr).(string); ok && isKnown(text) {
		return text
	}
	return ""
}

// reference returns the address of the resource an attribute refers to, or "".
func (b terraformBlock) reference(attribute, resourceType string) string {
	if attr, ok := b.body.Attributes[attribute]; ok {
		return resourceReference(attr.Expr, resourceType)
	}
	return ""
}

func (t *terraform) addRole(b terraformBlock) {
	role := &Role{Name: b.text("name"), Address: b.address, Source: b.source}
	role.Trust = t.policyOf(b, b.body, "assume_role_policy")
	for _, inline := range b.body.Blocks {
		if inline.Type != "inline_policy" {
			continue
		}
		if document := t.policyOf(b, inline.Body, "policy"); document != nil {
			role.Policies = append(role.Policies, document)
		}
	}
	t.roles[b.address] = role
	t.scope.roles = append(t.scope.roles, role)
}

func (t *terraform) addPolicy(b terraformBlock) {
	t.policies[b.address] = t.policyOf(b, b.body, "policy")
}

func (t *terraform) addRolePolicy(b terraformBlock) {
	document := t.policyOf(b, b.body, "policy")
	if document == nil {
		return
	}
	roles := t.rolesOf(b)
	for _, role := range roles {
		role.Policies = append(role.Policies, document)
	}
	if len(roles) == 0 {
		t.inv.Unattached = append(t.inv.Unattached, document)
	}
}

func (t *terraform) addAttachment(b terraformBlock) {
	address := b.reference("policy_arn", "aws_iam_policy")
	document, ok := t.policies[address]
	if !ok {
		arn := ""
		if text := b.text("policy_arn"); text != "" {
			arn = " (" + text + ")"
		}
		t.warn(b, "policy_arn%s does not name a policy of this directory; not audited", arn)
		return
	}
	if document == nil { // addPolicy has warned about it
		return
	}
	roles := t.rolesOf(b)
	if len(roles) == 0 && !slices.Contains(t.inv.Unattached, document) {
		t.inv.Unattached = append(t.inv.Unattached, document) // even when another attachment links it to a role
	}
	t.used[address] = true
	for _, role := range roles {
		if !slices.Contains(role.Policies, document) {
			role.Policies = append(role.Policies, document)
		}
	}
}

// rolesOf returns the roles that the role attribute names, by reference or by name.
func (t *terraform) rolesOf(b terraformBlock) []*Role {
	if role := t.roles[b.reference("role", "aws_iam_role")]; role != nil {
		return []*Role{role}
	}
	roles := t.rolesNamed(b.text("role"))
	if len(roles) == 0 {
		t.warn(b, "role is not statically resolvable to a role of this directory; its policy is audited as unattached")
	}
	return roles
}

func (t *terraform) addAssociation(b terraformBlock) {
	association := namedAssociation{
		Association: Association{
			ClusterName:    b.text("cluster_name"),
			Namespace:      b.text("namespace"),
			ServiceAccount: b.text("service_account"),
			Source:         b.source,
		},
		roleName: RoleNameFromARN(b.text("role_arn")),
		label:    fmt.Sprintf("%s:%d: %s", b.source.File, b.source.Line, b.address),
	}
	if role := t.roles[b.reference("role_arn", "aws_iam_role")]; role != nil {
		association.Role = role
	}
	t.associations = append(t.associations, association)
}

// addUnattached keeps the identity policies that no role of this directory uses. A document that only a module
// or another resource uses is among them; a resource policy (one with principals) is not an identity policy.
func (t *terraform) addUnattached(blocks []terraformBlock) {
	for _, b := range blocks {
		if t.used[b.address] {
			continue
		}
		if document := t.policies[b.address]; document != nil {
			t.inv.Unattached = append(t.inv.Unattached, document)
		}
		if document, ok := t.documents[b.address]; ok && !document.hasPrincipal {
			t.inv.Unattached = append(t.inv.Unattached, &Document{Name: b.address, Statements: document.statements, Source: b.source})
		}
	}
}

// policyOf resolves the policy expression in an attribute of body. It warns and returns nil when it cannot.
func (t *terraform) policyOf(b terraformBlock, body *hclsyntax.Body, attribute string) *Document {
	attr, ok := body.Attributes[attribute]
	if !ok {
		t.warn(b, "policy is not statically resolvable (no %s attribute); not audited", attribute)
		return nil
	}
	source := Source{File: b.source.File, Line: attr.NameRange.Start.Line}
	if ref := reference(attr.Expr); len(ref) == 4 && ref[0]+"."+ref[1] == dataPolicyDocument && (ref[3] == "json" || ref[3] == "minified_json") {
		address := dataPolicyDocument + "." + ref[2]
		if document, ok := t.documents[address]; ok {
			t.used[address] = true
			return &Document{Name: b.address, Statements: document.statements, Source: source}
		}
		t.warn(b, "policy is not statically resolvable (%s is not defined in this directory); not audited", address)
		return nil
	}
	raw, err := embeddedPolicy(attr.Expr)
	if err != nil {
		t.warn(b, "policy is not statically resolvable (%v); not audited", err)
		return nil
	}
	policy := decodePolicy(raw, source)
	for _, problem := range policy.problems {
		t.warn(b, "%s", problem)
	}
	return &Document{Name: b.address, Statements: policy.statements, Source: source}
}

// embeddedPolicy returns the policy document in a jsonencode call or in a string that holds JSON.
func embeddedPolicy(expr hclsyntax.Expression) (map[string]any, error) {
	expr = unwrap(expr)
	if call, ok := expr.(*hclsyntax.FunctionCallExpr); ok {
		if call.Name != "jsonencode" || len(call.Args) != 1 || call.ExpandFinal {
			return nil, fmt.Errorf("function %s is not evaluated", call.Name)
		}
		if raw, ok := asPolicy(evaluate(call.Args[0])); ok {
			return raw, nil
		}
		return nil, errors.New("the argument of jsonencode is not a statically known policy document")
	}
	text, ok := evaluate(expr).(string)
	if !ok || text == Unknown {
		return nil, errors.New("value is only known at plan time")
	}
	// Interpolated values stay in the text as Unknown, which JSON needs escaped.
	text = strings.ReplaceAll(text, Unknown, `\u0000`+strings.TrimPrefix(Unknown, "\x00"))
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		return nil, fmt.Errorf("not valid JSON without its interpolated values: %w", err)
	}
	if raw, ok := asPolicy(value); ok {
		return raw, nil
	}
	return nil, errors.New("not a policy document")
}

// addDocument reads the literal parts of an aws_iam_policy_document and names the others in one warning.
func (t *terraform) addDocument(b terraformBlock) {
	var document policyDocument
	var unresolved []string
	for _, name := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if _, ok := b.body.Attributes[name]; ok {
			unresolved = append(unresolved, name)
		}
	}
	for _, sub := range b.body.Blocks {
		switch sub.Type {
		case "statement":
			statement, dynamic := rawStatement(sub.Body)
			unresolved = append(unresolved, dynamic...)
			document.add(statement, Source{File: b.source.File, Line: sub.TypeRange.Start.Line})
		case "dynamic":
			unresolved = append(unresolved, dynamicName(dynamicLabel(sub)))
		}
	}
	if len(unresolved) > 0 {
		slices.Sort(unresolved)
		t.warn(b, "not statically resolvable: %s; only the literal parts are audited", strings.Join(slices.Compact(unresolved), ", "))
	}
	for _, problem := range document.problems {
		t.warn(b, "%s", problem)
	}
	t.documents[b.address] = document
}
