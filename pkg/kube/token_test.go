package kube

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A pod that turns automounting off can still mount a token for the API server itself.
func TestNewWorkload_AProjectedTokenCountsAsMounted(t *testing.T) {
	no := false
	pod := func(volume, audience string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: "p"}, Spec: corev1.PodSpec{
			AutomountServiceAccountToken: &no,
			Volumes: []corev1.Volume{{Name: volume, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: audience, Path: "token"}}},
			}}}},
		}}
	}
	tests := []struct {
		name, volume, audience string
		want                   bool
	}{
		{"for the API server", "token", "", true},
		{"for another audience, such as AWS STS", "token", "sts.amazonaws.com", false},
		{"for the API server by its usual audience", "token", "https://kubernetes.default.svc", true},
		{"under the name that the API server gives to its own volume, which a pod that says no never gets", "kube-api-access-x2x4z", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := newWorkload(pod(tt.volume, tt.audience)).Automount; got == nil || *got != tt.want {
				t.Errorf("Automount = %v, want %v", got, tt.want)
			}
		})
	}
}

// The API server adds its own volume to live pods that make no choice. Such a pod must still look like its Deployment.
func TestNewWorkload_TheVolumeOfTheAPIServerIsNoChoiceOfThePod(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "kube-api-access-x2x4z", VolumeSource: corev1.VolumeSource{
		Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}}}},
	}}}}}
	w := newWorkload(pod)
	if w.Automount != nil {
		t.Errorf("Automount = %v, want nil", *w.Automount)
	}
	if !w.ProjectsToken {
		t.Error("ProjectsToken = false: the volume has a token, whoever added it")
	}
}
