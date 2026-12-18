package audit

import (
	"errors"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Suggest returns least-privilege roles that keep what the rules do not flag in the subject's direct grants.
// The error wraps ErrSubjectNotFound when snap does not contain the subject.
func Suggest(snap *kube.Snapshot, subject Subject) (*Suggestion, error) {
	return nil, errors.New("audit.Suggest: not implemented")
}
