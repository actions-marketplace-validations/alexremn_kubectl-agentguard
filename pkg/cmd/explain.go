package cmd

import (
	"errors"

	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"
)

func newExplainCmd(_ *genericclioptions.ConfigFlags, _ *globalOptions, _ genericiooptions.IOStreams) *cobra.Command {
	return &cobra.Command{
		Use:   "explain <namespace/serviceaccount>",
		Short: "Show the effective permissions, escalation paths and blast radius of one subject",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, _ []string) error {
			return errors.New("explain: not implemented")
		},
	}
}
