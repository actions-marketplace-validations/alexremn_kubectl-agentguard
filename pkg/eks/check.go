package eks

// Check returns the statements of inv that allow iam:PassRole or eks:CreatePodIdentityAssociation without
// conditions on the EKS cluster and namespace session tags. Stub: not implemented, reports nothing.
func Check(inv *Inventory) []Violation {
	return nil
}
