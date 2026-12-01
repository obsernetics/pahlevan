package main

import (
	"context"
	"errors"
	"flag"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

func TestParseOperatorFlags_Defaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f := parseOperatorFlags(fs, nil)

	assert.Equal(t, ":8080", f.metricsAddr)
	assert.Equal(t, ":8081", f.probeAddr)
	assert.True(t, f.enableLeaderElection)
	assert.Equal(t, "prometheus,otel", f.observabilityExports)
	assert.True(t, f.zapOpts.Development)
}

func TestParseOperatorFlags_Overrides(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f := parseOperatorFlags(fs, []string{
		"-metrics-bind-address", ":9090",
		"-health-probe-bind-address", ":9091",
		"-leader-elect=false",
		"-observability-exports", "otel",
	})

	assert.Equal(t, ":9090", f.metricsAddr)
	assert.Equal(t, ":9091", f.probeAddr)
	assert.False(t, f.enableLeaderElection)
	assert.Equal(t, "otel", f.observabilityExports)
}

func TestParseOperatorFlags_EmptyArgs(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f := parseOperatorFlags(fs, []string{})

	assert.Equal(t, ":8080", f.metricsAddr)
}

// fakeRunnableManager is a minimal runnableManager test double: it records
// registration calls and lets a test force any of them to fail, without
// starting a real controller-runtime manager.
type fakeRunnableManager struct {
	runnables []manager.Runnable

	addErr          error
	healthzCheckErr error
	readyzCheckErr  error

	healthzRegistered bool
	readyzRegistered  bool

	client client.Client
}

func (f *fakeRunnableManager) Add(r manager.Runnable) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.runnables = append(f.runnables, r)
	return nil
}

func (f *fakeRunnableManager) AddHealthzCheck(name string, check healthz.Checker) error {
	if f.healthzCheckErr != nil {
		return f.healthzCheckErr
	}
	f.healthzRegistered = true
	return nil
}

func (f *fakeRunnableManager) AddReadyzCheck(name string, check healthz.Checker) error {
	if f.readyzCheckErr != nil {
		return f.readyzCheckErr
	}
	f.readyzRegistered = true
	return nil
}

func (f *fakeRunnableManager) GetClient() client.Client {
	return f.client
}

func TestRegisterRunnables_Success(t *testing.T) {
	m := &fakeRunnableManager{client: fake.NewClientBuilder().Build()}

	err := registerRunnables(m, logr.Discard())

	require.NoError(t, err)
	assert.Len(t, m.runnables, 2)
	assert.True(t, m.healthzRegistered)
	assert.True(t, m.readyzRegistered)
}

func TestRegisterRunnables_AdmissionRunnableExecutes(t *testing.T) {
	m := &fakeRunnableManager{client: fake.NewClientBuilder().Build()}
	require.NoError(t, registerRunnables(m, logr.Discard()))
	require.Len(t, m.runnables, 2)

	// The admission runnable is a one-shot: it must return nil immediately,
	// regardless of whether the underlying ensure succeeded.
	assert.NoError(t, m.runnables[0].Start(context.Background()))
}

func TestRegisterRunnables_DerivedAdmissionRunnableStopsOnCancel(t *testing.T) {
	savedInterval := derivedAdmissionInterval
	derivedAdmissionInterval = time.Millisecond
	t.Cleanup(func() { derivedAdmissionInterval = savedInterval })

	m := &fakeRunnableManager{client: fake.NewClientBuilder().Build()}
	require.NoError(t, registerRunnables(m, logr.Discard()))
	require.Len(t, m.runnables, 2)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() { done <- m.runnables[1].Start(ctx) }()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("derived admission runnable did not return after context cancellation")
	}
}

func TestRegisterRunnables_DerivedAdmissionRunnableReconcilesOnTick(t *testing.T) {
	savedInterval := derivedAdmissionInterval
	derivedAdmissionInterval = 5 * time.Millisecond
	t.Cleanup(func() { derivedAdmissionInterval = savedInterval })

	m := &fakeRunnableManager{client: fake.NewClientBuilder().Build()}
	require.NoError(t, registerRunnables(m, logr.Discard()))
	require.Len(t, m.runnables, 2)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.runnables[1].Start(ctx) }()

	// Let the ticker fire at least once, then stop the runnable.
	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("derived admission runnable did not return after context cancellation")
	}
}

func TestRegisterRunnables_AddAdmissionRunnableFails(t *testing.T) {
	wantErr := errors.New("add failed")
	m := &fakeRunnableManager{addErr: wantErr}

	err := registerRunnables(m, logr.Discard())

	require.Error(t, err)
	assert.ErrorIs(t, err, wantErr)
	assert.Contains(t, err.Error(), "unable to add admission runnable")
}

// failAfterNAdds fails the Nth and every later call to Add, so a test can
// target the second registration (the derived-admission runnable) without
// also failing the first.
type failAfterNAdds struct {
	fakeRunnableManager
	failFrom int
	calls    int
}

func (f *failAfterNAdds) Add(r manager.Runnable) error {
	f.calls++
	if f.calls >= f.failFrom {
		return errors.New("add failed")
	}
	return f.fakeRunnableManager.Add(r)
}

func TestRegisterRunnables_AddDerivedAdmissionRunnableFails(t *testing.T) {
	m := &failAfterNAdds{failFrom: 2}

	err := registerRunnables(m, logr.Discard())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to add derived admission runnable")
}

func TestSetupObservability(t *testing.T) {
	m, err := setupObservability("console")

	require.NoError(t, err)
	require.NotNil(t, m)
	assert.NoError(t, m.Shutdown())
}

func TestSetupObservability_EmptyExports(t *testing.T) {
	m, err := setupObservability("")

	require.NoError(t, err)
	require.NotNil(t, m)
	assert.NoError(t, m.Shutdown())
}

func TestNewFatalHandler(t *testing.T) {
	var shutdownCalled bool
	var exitCode int
	var exitCalled bool

	h := newFatalHandler(logr.Discard(),
		func() error { shutdownCalled = true; return nil },
		func(code int) { exitCalled = true; exitCode = code },
	)

	h(errors.New("boom"), "something failed")

	assert.True(t, shutdownCalled)
	assert.True(t, exitCalled)
	assert.Equal(t, 1, exitCode)
}

func TestNewFatalHandler_ShutdownErrorDoesNotPreventExit(t *testing.T) {
	var exitCalled bool

	h := newFatalHandler(logr.Discard(),
		func() error { return errors.New("shutdown also failed") },
		func(code int) { exitCalled = true },
	)

	assert.NotPanics(t, func() {
		h(errors.New("boom"), "something failed")
	})
	assert.True(t, exitCalled)
}

func TestBuildManagerOptions(t *testing.T) {
	f := &operatorFlags{
		metricsAddr:          ":9090",
		probeAddr:            ":9091",
		enableLeaderElection: true,
	}

	opts := buildManagerOptions(f)

	assert.Equal(t, ":9090", opts.Metrics.BindAddress)
	assert.Equal(t, ":9091", opts.HealthProbeBindAddress)
	assert.True(t, opts.LeaderElection)
	assert.True(t, opts.LeaderElectionReleaseOnCancel)
	assert.Equal(t, "pahlevan-operator-lock", opts.LeaderElectionID)
	assert.Same(t, scheme, opts.Scheme)
}

func TestBuildManagerOptions_LeaderElectionDisabled(t *testing.T) {
	f := &operatorFlags{enableLeaderElection: false}

	opts := buildManagerOptions(f)

	assert.False(t, opts.LeaderElection)
}

func TestRegisterRunnables_HealthzCheckFails(t *testing.T) {
	wantErr := errors.New("healthz failed")
	m := &fakeRunnableManager{healthzCheckErr: wantErr, client: fake.NewClientBuilder().Build()}

	err := registerRunnables(m, logr.Discard())

	require.Error(t, err)
	assert.ErrorIs(t, err, wantErr)
	assert.Contains(t, err.Error(), "unable to set up health check")
}

func TestRegisterRunnables_ReadyzCheckFails(t *testing.T) {
	wantErr := errors.New("readyz failed")
	m := &fakeRunnableManager{readyzCheckErr: wantErr, client: fake.NewClientBuilder().Build()}

	err := registerRunnables(m, logr.Discard())

	require.Error(t, err)
	assert.ErrorIs(t, err, wantErr)
	assert.Contains(t, err.Error(), "unable to set up ready check")
}
