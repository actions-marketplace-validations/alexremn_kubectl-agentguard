package eks

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// evaluate returns the static value of a Terraform expression in the shape encoding/json decodes to. Whatever
// Terraform would compute (references, function calls) becomes Unknown. A template keeps its literal text
// around the Unknown parts, because that text can matter by itself: "${local.oidc}:sub",
// "arn:aws:iam::${var.account}:role/$${aws:PrincipalTag/kubernetes-namespace}".
func evaluate(expr hclsyntax.Expression) any {
	switch e := expr.(type) {
	case *hclsyntax.ParenthesesExpr:
		return evaluate(e.Expression)
	case *hclsyntax.TemplateWrapExpr:
		return evaluate(e.Wrapped)
	case *hclsyntax.TemplateExpr:
		var text strings.Builder
		for _, part := range e.Parts {
			text.WriteString(scalar(evaluate(part)))
		}
		return text.String()
	case *hclsyntax.TupleConsExpr:
		list := make([]any, 0, len(e.Exprs))
		for _, item := range e.Exprs {
			list = append(list, evaluate(item))
		}
		return list
	case *hclsyntax.ObjectConsExpr:
		object := make(map[string]any, len(e.Items))
		for _, item := range e.Items {
			object[objectKey(item.KeyExpr)] = evaluate(item.ValueExpr)
		}
		return object
	default:
		return evaluateNative(expr)
	}
}

func objectKey(expr hclsyntax.Expression) string {
	if key, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		if name := hcl.ExprAsKeyword(key.Wrapped); name != "" && !key.ForceNonLiteral {
			return name
		}
		expr = key.Wrapped
	}
	return scalar(evaluate(expr))
}

// evaluateNative lets HCL evaluate expr without functions and with every variable unknown.
func evaluateNative(expr hclsyntax.Expression) any {
	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{}}
	for _, traversal := range expr.Variables() {
		ctx.Variables[traversal.RootName()] = cty.DynamicVal
	}
	value, diags := expr.Value(ctx)
	if diags.HasErrors() {
		return Unknown
	}
	return fromCty(value)
}

func fromCty(value cty.Value) any {
	if !value.IsKnown() {
		return Unknown
	}
	if value.IsNull() {
		return nil
	}
	switch t := value.Type(); {
	case t == cty.String:
		return value.AsString()
	case t == cty.Bool:
		return value.True()
	case t == cty.Number:
		number, _ := value.AsBigFloat().Float64()
		return number
	case t.IsTupleType(), t.IsListType(), t.IsSetType():
		list := make([]any, 0, value.LengthInt())
		for it := value.ElementIterator(); it.Next(); {
			_, item := it.Element()
			list = append(list, fromCty(item))
		}
		return list
	case t.IsObjectType(), t.IsMapType():
		object := map[string]any{}
		for it := value.ElementIterator(); it.Next(); {
			key, item := it.Element()
			object[key.AsString()] = fromCty(item)
		}
		return object
	default:
		return Unknown
	}
}

// unwrap removes parentheses and the legacy "${ }" around a whole expression.
func unwrap(expr hclsyntax.Expression) hclsyntax.Expression {
	for {
		switch e := expr.(type) {
		case *hclsyntax.ParenthesesExpr:
			expr = e.Expression
		case *hclsyntax.TemplateWrapExpr:
			expr = e.Wrapped
		default:
			return expr
		}
	}
}

// reference returns the names of a reference without its instance keys: aws_iam_role.agent[0].arn gives
// [aws_iam_role agent arn]. It returns nil for any other expression.
func reference(expr hclsyntax.Expression) []string {
	switch e := unwrap(expr).(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return append([]string{e.Traversal.RootName()}, attributeNames(e.Traversal)...)
	case *hclsyntax.RelativeTraversalExpr:
		if source := reference(e.Source); source != nil {
			return append(source, attributeNames(e.Traversal)...)
		}
	case *hclsyntax.IndexExpr:
		return reference(e.Collection)
	}
	return nil
}

func attributeNames(traversal hcl.Traversal) []string {
	var names []string
	for _, step := range traversal {
		if attribute, ok := step.(hcl.TraverseAttr); ok {
			names = append(names, attribute.Name)
		}
	}
	return names
}

// resourceReference returns the address of the resource of the given type that expr refers to by one of its
// attributes, or "".
func resourceReference(expr hclsyntax.Expression, resourceType string) string {
	const parts = 3 // type, name, attribute
	if ref := reference(expr); len(ref) == parts && ref[0] == resourceType {
		return ref[0] + "." + ref[1]
	}
	return ""
}
