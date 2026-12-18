package audit

import (
	"errors"

	"k8s.io/apimachinery/pkg/labels"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Options selects the subjects Audit looks at.
type Options struct {
	Namespace     string          // "" = all namespaces
	Subjects      []Subject       // --subject; non-empty replaces selection
	AgentSelector labels.Selector // --agent-label; nil = keyword heuristics
	AllSubjects   bool
}

// Audit evaluates every rule for the selected subjects of snap. iam may be nil.
func Audit(snap *kube.Snapshot, iam *eks.Inventory, opts Options) (*Report, error) {
	return nil, errors.New("audit.Audit: not implemented")
}
