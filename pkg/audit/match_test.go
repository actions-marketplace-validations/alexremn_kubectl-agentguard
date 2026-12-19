package audit

import "testing"

func TestVerbMatches_IsTheWildcardOrTheExactVerb(t *testing.T) {
	tests := []struct {
		entry, requested string
		want             bool
	}{
		{"*", "get", true},
		{"*", "impersonate:user-info", true},
		{"get", "get", true},
		{"get", "list", false},
		{"GET", "get", false},
		{"impersonate:*", "impersonate:user-info", false},
		{"", "get", false},
	}
	for _, tt := range tests {
		if got := verbMatches(tt.entry, tt.requested); got != tt.want {
			t.Errorf("verbMatches(%q, %q) = %v, want %v", tt.entry, tt.requested, got, tt.want)
		}
	}
}

func TestAPIGroupMatches_IsTheWildcardOrTheExactGroup(t *testing.T) {
	tests := []struct {
		entry, requested string
		want             bool
	}{
		{"*", "", true},
		{"*", "apps", true},
		{"", "", true},
		{"", "apps", false},
		{"apps", "apps", true},
		{"apps", "", false},
		{"*.k8s.io", "networking.k8s.io", false},
	}
	for _, tt := range tests {
		if got := apiGroupMatches(tt.entry, tt.requested); got != tt.want {
			t.Errorf("apiGroupMatches(%q, %q) = %v, want %v", tt.entry, tt.requested, got, tt.want)
		}
	}
}

func TestResourceMatches_KnowsTheWildcardTheExactNameAndAnySubresource(t *testing.T) {
	tests := []struct {
		entry, requested string
		want             bool
	}{
		{"*", "pods", true},
		{"*", "pods/exec", true},
		{"pods", "pods", true},
		{"pods", "pods/exec", false},
		{"pods/exec", "pods/exec", true},
		{"pods/exec", "pods", false},
		{"*/exec", "pods/exec", true},
		{"*/exec", "pods", false},
		{"*/exec", "pods/attach", false},
		{"*/xec", "pods/exec", false},
		{"pods/*", "pods/exec", false},
		{"pods/*", "pods", false},
		{"*/*", "pods/exec", false},
		{"po*", "pods", false},
	}
	for _, tt := range tests {
		if got := resourceMatches(tt.entry, tt.requested); got != tt.want {
			t.Errorf("resourceMatches(%q, %q) = %v, want %v", tt.entry, tt.requested, got, tt.want)
		}
	}
}
