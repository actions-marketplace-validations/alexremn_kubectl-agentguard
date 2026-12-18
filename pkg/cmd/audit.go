package cmd

import (
	"errors"

	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"
)

func newAuditCmd(_ *genericclioptions.ConfigFlags, _ *globalOptions, _ genericiooptions.IOStreams) *cobra.Command {
	return &cobra.Command{
		Use:   "audit",
		Short: "Report over-scoped permissions of AI agents and other non-human identities",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return errors.New("audit: not implemented")
		},
	}
}
