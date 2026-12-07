/*
Copyright 2025.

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

package controller

import (
	"context"
	"errors"
	"testing"

	policyv1alpha1 "github.com/obsernetics/pahlevan/pkg/apis/policy/v1alpha1"
	"github.com/obsernetics/pahlevan/pkg/observability"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// errOnList wraps a fake client so that List returns errWant whenever match
// reports true for the list object handed to it, and otherwise behaves exactly
// like the underlying client. Used to exercise error-propagation branches that
// a real cluster could hit (an API server outage, a watch cache not yet
// synced) but that a happy-path fake client never produces on its own.
func errOnList(t testing.TB, match func(list client.ObjectList) bool, errWant error, objs ...client.Object) client.Client {
	t.Helper()
	base := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(
			&policyv1alpha1.PahlevanPolicy{},
			&policyv1alpha1.AttackSurface{},
		).
		Build()
	return interceptor.NewClient(base, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if match(list) {
				return errWant
			}
			return c.List(ctx, list, opts...)
		},
	})
}

// --------------------------------------------------------------------------
// PahlevanPolicyReconciler.getWorkloadContainers
// --------------------------------------------------------------------------

func TestPahlevanPolicy_GetWorkloadContainers_AllWorkloadTypes(t *testing.T) {
	podLabels := map[string]string{"app": "web"}
	runningPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default", Labels: podLabels},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{ContainerID: "containerd://abc123"},
				// An empty ContainerID means the container has not started yet
				// (CreateContainerConfigError, pending pull, ...) and must not be
				// reported as a running container.
				{ContainerID: ""},
			},
		},
	}
	pendingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-2", Namespace: "default", Labels: podLabels},
		Status:     corev1.PodStatus{Phase: corev1.PodPending},
	}

	selector := &metav1.LabelSelector{MatchLabels: podLabels}

	tests := []struct {
		name     string
		workload metav1.Object
	}{
		{"Deployment", &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
			Spec:       appsv1.DeploymentSpec{Selector: selector},
		}},
		{"StatefulSet", &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
			Spec:       appsv1.StatefulSetSpec{Selector: selector},
		}},
		{"DaemonSet", &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
			Spec:       appsv1.DaemonSetSpec{Selector: selector},
		}},
		{"ReplicaSet", &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
			Spec:       appsv1.ReplicaSetSpec{Selector: selector},
		}},
		{"NilSelector/Deployment", &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
			Spec:       appsv1.DeploymentSpec{Selector: nil},
		}},
		{"EmptyMatchLabels/Deployment", &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
			Spec:       appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{}},
		}},
		{"UnknownType falls back to listing the whole namespace", &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newFakeClient(t, runningPod, pendingPod)
			r := &PahlevanPolicyReconciler{Client: c, Scheme: testScheme(t)}

			ids, err := r.getWorkloadContainers(context.Background(), tt.workload)
			if err != nil {
				t.Fatalf("getWorkloadContainers: %v", err)
			}
			if len(ids) != 1 || ids[0] != "containerd://abc123" {
				t.Fatalf("expected exactly the one running, started container id, got %+v", ids)
			}
		})
	}
}

func TestPahlevanPolicy_GetWorkloadContainers_NoMatchingPods(t *testing.T) {
	// A selector that matches nothing in the namespace (e.g. the Deployment's
	// pods have not been created yet) must return an empty, non-erroring slice.
	dep := sampleDeployment("web", "default", map[string]string{"app": "web"})
	other := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "other-1", Namespace: "default", Labels: map[string]string{"app": "other"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	c := newFakeClient(t, dep, other)
	r := &PahlevanPolicyReconciler{Client: c, Scheme: testScheme(t)}

	ids, err := r.getWorkloadContainers(context.Background(), dep)
	if err != nil {
		t.Fatalf("getWorkloadContainers: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("expected no containers, got %+v", ids)
	}
}

func TestPahlevanPolicy_GetWorkloadContainers_ListError(t *testing.T) {
	wantErr := errors.New("boom: pod list failed")
	dep := sampleDeployment("web", "default", map[string]string{"app": "web"})
	c := errOnList(t, func(list client.ObjectList) bool {
		_, ok := list.(*corev1.PodList)
		return ok
	}, wantErr, dep)
	r := &PahlevanPolicyReconciler{Client: c, Scheme: testScheme(t)}

	_, err := r.getWorkloadContainers(context.Background(), dep)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected the List error to propagate, got %v", err)
	}
}

// --------------------------------------------------------------------------
// PahlevanPolicyReconciler.discoverTargetWorkloads
// --------------------------------------------------------------------------

func TestPahlevanPolicy_DiscoverTargetWorkloads_MatchesEveryWorkloadKind(t *testing.T) {
	labels := map[string]string{"app": "web"}
	policy := samplePolicy("p1", "default", labels)
	dep := sampleDeployment("web-dep", "default", labels)
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "web-sts", Namespace: "default", Labels: labels}}
	ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "web-ds", Namespace: "default", Labels: labels}}
	nonMatching := sampleDeployment("other", "default", map[string]string{"app": "other"})

	c := newFakeClient(t, policy, dep, sts, ds, nonMatching)
	r := &PahlevanPolicyReconciler{Client: c, Scheme: testScheme(t)}

	workloads, err := r.discoverTargetWorkloads(context.Background(), policy)
	if err != nil {
		t.Fatalf("discoverTargetWorkloads: %v", err)
	}
	if len(workloads) != 3 {
		t.Fatalf("expected the 3 matching workloads (one per kind), got %d: %+v", len(workloads), workloads)
	}
}

func TestPahlevanPolicy_DiscoverTargetWorkloads_NoMatches(t *testing.T) {
	policy := samplePolicy("p1", "default", map[string]string{"app": "web"})
	nonMatching := sampleDeployment("other", "default", map[string]string{"app": "other"})
	c := newFakeClient(t, policy, nonMatching)
	r := &PahlevanPolicyReconciler{Client: c, Scheme: testScheme(t)}

	workloads, err := r.discoverTargetWorkloads(context.Background(), policy)
	if err != nil {
		t.Fatalf("discoverTargetWorkloads: %v", err)
	}
	if len(workloads) != 0 {
		t.Fatalf("expected no matches, got %+v", workloads)
	}
}

func TestPahlevanPolicy_DiscoverTargetWorkloads_ListErrors(t *testing.T) {
	wantErr := errors.New("boom: list failed")
	policy := samplePolicy("p1", "default", map[string]string{"app": "web"})

	tests := []struct {
		name  string
		match func(client.ObjectList) bool
	}{
		{"DeploymentList", func(l client.ObjectList) bool { _, ok := l.(*appsv1.DeploymentList); return ok }},
		{"StatefulSetList", func(l client.ObjectList) bool { _, ok := l.(*appsv1.StatefulSetList); return ok }},
		{"DaemonSetList", func(l client.ObjectList) bool { _, ok := l.(*appsv1.DaemonSetList); return ok }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := errOnList(t, tt.match, wantErr, policy)
			r := &PahlevanPolicyReconciler{Client: c, Scheme: testScheme(t)}

			_, err := r.discoverTargetWorkloads(context.Background(), policy)
			if !errors.Is(err, wantErr) {
				t.Fatalf("expected the %s error to propagate, got %v", tt.name, err)
			}
		})
	}
}

// --------------------------------------------------------------------------
// AttackSurfaceAnalyzerReconciler.exportAnalysisResults / analyzeWorkloads
// --------------------------------------------------------------------------

func TestAttackSurface_ExportAnalysisResults_NonNilManager(t *testing.T) {
	m, err := observability.NewManager("")
	if err != nil {
		t.Fatalf("observability.NewManager: %v", err)
	}
	r := &AttackSurfaceAnalyzerReconciler{ObservabilityManager: m}
	// Must not panic and must reach the manager rather than short-circuiting
	// on the nil guard, which TestAttackSurface_PerformClusterAnalysis_NilAnalyzer
	// already covers separately.
	r.exportAnalysisResults(context.Background())
}

func TestAttackSurface_AnalyzeWorkloads_PoliciesListError(t *testing.T) {
	wantErr := errors.New("boom: policy list failed")
	c := errOnList(t, func(l client.ObjectList) bool {
		_, ok := l.(*policyv1alpha1.PahlevanPolicyList)
		return ok
	}, wantErr)
	r := &AttackSurfaceAnalyzerReconciler{Client: c, Scheme: testScheme(t)}

	err := r.analyzeWorkloads(context.Background())
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected the PahlevanPolicyList error to propagate, got %v", err)
	}
}

func TestAttackSurface_AnalyzeWorkloads_GetTargetWorkloadsErrorIsSkippedNotFatal(t *testing.T) {
	// getTargetWorkloads failing for one policy (e.g. a transient API server
	// error while listing Deployments) must not abort analysis of the rest of
	// the cluster: analyzeWorkloads logs it and moves on.
	policy := samplePolicy("p1", "default", map[string]string{"app": "web"})
	wantErr := errors.New("boom: deployment list failed")
	c := errOnList(t, func(l client.ObjectList) bool {
		_, ok := l.(*appsv1.DeploymentList)
		return ok
	}, wantErr, policy)
	r := &AttackSurfaceAnalyzerReconciler{Client: c, Scheme: testScheme(t)}

	if err := r.analyzeWorkloads(context.Background()); err != nil {
		t.Fatalf("expected the per-policy error to be swallowed, got %v", err)
	}
}
