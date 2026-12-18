package eks

import "testing"

func TestRoleNameFromARN_ReturnsTheNameOfRoleARNsOnly(t *testing.T) {
	tests := []struct {
		name, arn, want string
	}{
		{"role", "arn:aws:iam::123456789012:role/agent", "agent"},
		{"role with a path", "arn:aws:iam::123456789012:role/path/to/agent", "agent"},
		{"other partition", "arn:aws-us-gov:iam::123456789012:role/agent", "agent"},
		{"user", "arn:aws:iam::123456789012:user/agent", ""},
		{"policy", "arn:aws:iam::123456789012:policy/agent", ""},
		{"assumed-role session", "arn:aws:sts::123456789012:assumed-role/agent/session", ""},
		{"role without a name", "arn:aws:iam::123456789012:role/", ""},
		{"bare name", "agent", ""},
		{"unknown value", Unknown, ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RoleNameFromARN(tt.arn); got != tt.want {
				t.Errorf("RoleNameFromARN(%q) = %q, want %q", tt.arn, got, tt.want)
			}
		})
	}
}
