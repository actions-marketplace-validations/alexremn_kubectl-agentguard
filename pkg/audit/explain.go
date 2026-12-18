package audit

import (
	"errors"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Explain returns everything one subject holds and what it could reach with it. iam may be nil. The error
// wraps ErrSubjectNotFound when snap does not contain the subject.
func Explain(snap *kube.Snapshot, iam *eks.Inventory, subject Subject) (*Explanation, error) {
	return nil, errors.New("audit.Explain: not implemented")
}
