package eks

import (
	"errors"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// Stub: keeps both dependencies direct until the loader is written.
var (
	_ = hclsyntax.ParseConfig
	_ = cty.DynamicVal
)

// Load reads the IAM roles, policies and Pod Identity associations defined in the *.tf and *.json files under dir.
func Load(dir string) (*Inventory, error) {
	return nil, errors.New("eks.Load: not implemented")
}
