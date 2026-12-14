package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/obsernetics/pahlevan/pkg/netidentity"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// fakeManager satisfies manager.Manager by embedding a nil Manager and
// overriding only GetCache. watchIdentities calls nothing else on mgr, so
// every other method staying nil is never exercised.
type fakeManager struct {
	manager.Manager
	c cache.Cache
}

func (f *fakeManager) GetCache() cache.Cache { return f.c }

func TestWatchIdentities_RegistersAllFourKinds(t *testing.T) {
	fi := &informertest.FakeInformers{Scheme: scheme}
	mgr := &fakeManager{c: fi}
	idx := netidentity.New(netidentity.Options{})

	if err := watchIdentities(context.Background(), mgr, idx); err != nil {
		t.Fatalf("watchIdentities returned error: %v", err)
	}

	for _, obj := range []runtime.Object{&corev1.Pod{}, &corev1.Service{}, &corev1.Node{}, &corev1.Namespace{}} {
		gvks, _, err := fi.Scheme.ObjectKinds(obj)
		if err != nil {
			t.Fatalf("ObjectKinds(%T): %v", obj, err)
		}
		if _, ok := fi.InformersByGVK[gvks[0]]; !ok {
			t.Errorf("no informer registered for %T", obj)
		}
	}
}

func TestWatchIdentities_PartialSchemeIsPartialError(t *testing.T) {
	// A scheme that only knows Pod and Node mimics a half-wired cache: the
	// two known kinds must still register while the two unknown kinds are
	// reported, rather than one failure aborting the whole set.
	partial := runtime.NewScheme()
	partial.AddKnownTypes(corev1.SchemeGroupVersion, &corev1.Pod{}, &corev1.PodList{}, &corev1.Node{}, &corev1.NodeList{})

	fi := &informertest.FakeInformers{Scheme: partial}
	mgr := &fakeManager{c: fi}
	idx := netidentity.New(netidentity.Options{})

	err := watchIdentities(context.Background(), mgr, idx)
	if err == nil {
		t.Fatal("expected an error naming the unregistered kinds")
	}
	for _, want := range []string{"Service", "Namespace"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing substring %q", err.Error(), want)
		}
	}
	for _, unwanted := range []string{"*v1.Pod:", "*v1.Node:"} {
		if strings.Contains(err.Error(), unwanted) {
			t.Errorf("error %q unexpectedly reports %q as failed", err.Error(), unwanted)
		}
	}

	for _, obj := range []runtime.Object{&corev1.Pod{}, &corev1.Node{}} {
		gvks, _, err := partial.ObjectKinds(obj)
		if err != nil {
			t.Fatalf("ObjectKinds(%T): %v", obj, err)
		}
		if _, ok := fi.InformersByGVK[gvks[0]]; !ok {
			t.Errorf("no informer registered for %T despite a known scheme entry", obj)
		}
	}
}

func TestWatchIdentities_AllInformersFail(t *testing.T) {
	wantErr := errors.New("boom")
	fi := &informertest.FakeInformers{Scheme: scheme, Error: wantErr}
	mgr := &fakeManager{c: fi}
	idx := netidentity.New(netidentity.Options{})

	err := watchIdentities(context.Background(), mgr, idx)
	if err == nil {
		t.Fatal("expected an aggregated error, got nil")
	}
	for _, want := range []string{"Pod", "Service", "Node", "Namespace", "boom"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing substring %q", err.Error(), want)
		}
	}
}

func TestWatchIdentities_DefaultSchemeWhenUnset(t *testing.T) {
	// FakeInformers falls back to the client-go default scheme when its own
	// Scheme field is left nil, so this still succeeds against the real
	// corev1 types without us setting one explicitly.
	fi := &informertest.FakeInformers{}
	mgr := &fakeManager{c: fi}
	idx := netidentity.New(netidentity.Options{})

	if err := watchIdentities(context.Background(), mgr, idx); err != nil {
		t.Fatalf("watchIdentities returned error: %v", err)
	}
}
