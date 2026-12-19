/*
Copyright 2018 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Ported from kubernetes/kubernetes pkg/apis/rbac/v1/evaluation_helpers.go at tag v1.38.0.
// Changed: each function tests one entry of a rule instead of the whole rule, because a finding names the entries
// that matched; resource names are handled in probe.go.

package audit

import (
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

func verbMatches(ruleVerb, requestedVerb string) bool {
	return ruleVerb == rbacv1.VerbAll || ruleVerb == requestedVerb
}

func apiGroupMatches(ruleGroup, requestedGroup string) bool {
	return ruleGroup == rbacv1.APIGroupAll || ruleGroup == requestedGroup
}

// resourceMatches takes the requested resource as "resource" or "resource/subresource".
func resourceMatches(ruleResource, requestedResource string) bool {
	if ruleResource == rbacv1.ResourceAll || ruleResource == requestedResource {
		return true
	}
	_, subresource, hasSubresource := strings.Cut(requestedResource, "/")
	return hasSubresource && ruleResource == "*/"+subresource
}
