package main

import (
	"errors"
	"flag"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/obsernetics/pahlevan/pkg/export"
)

func TestParseAgentFlags_Defaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f := parseAgentFlags(fs, nil)

	assert.Equal(t, ":8080", f.metricsAddr)
	assert.Equal(t, ":8081", f.probeAddr)
	assert.Equal(t, 5*time.Minute, f.learningWindowDur)
	assert.Equal(t, 30*time.Second, f.enforcementDelay)
	assert.Equal(t, "prometheus,otel", f.observabilityExports)
	assert.Equal(t, "basic", f.metricsDetail)
	assert.Equal(t, "/var/lib/kubelet/seccomp", f.seccompRoot)
	assert.True(t, f.exportDenialsOnly)
	assert.True(t, f.otlpInsecure)
	assert.False(t, f.traceShells)
	assert.False(t, f.grpcInsecure)
	assert.Equal(t, "error", f.pagerDutySeverity)
	assert.Equal(t, export.DefaultDedupeWindow, f.notifyDedupe)
	assert.False(t, f.teardownPins)
	assert.True(t, f.restoreFromProfiles)
	assert.True(t, f.zapOpts.Development)
}

func TestParseAgentFlags_Overrides(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f := parseAgentFlags(fs, []string{
		"-node-name", "node-a",
		"-metrics-bind-address", ":9999",
		"-grpc-bind-address", ":9090",
		"-grpc-insecure",
		"-trace-shell-commands",
		"-teardown-pinned-state",
		"-restore-from-profiles=false",
		"-learning-window", "1h",
	})

	assert.Equal(t, "node-a", f.nodeName)
	assert.Equal(t, ":9999", f.metricsAddr)
	assert.Equal(t, ":9090", f.grpcAddr)
	assert.True(t, f.grpcInsecure)
	assert.True(t, f.traceShells)
	assert.True(t, f.teardownPins)
	assert.False(t, f.restoreFromProfiles)
	assert.Equal(t, time.Hour, f.learningWindowDur)
}

func TestParseAgentFlags_EmptyArgs(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f := parseAgentFlags(fs, []string{})

	assert.Equal(t, ":8080", f.metricsAddr)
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

func TestHandleTeardown_EmptyRootFails(t *testing.T) {
	// An empty pin root is rejected by ebpf.PurgePinnedState before it ever
	// touches bpffs, so this is deterministic without a privileged kernel.
	err := handleTeardown("", logr.Discard())

	require.Error(t, err)
}

func TestHandleTeardown_RootOutsideNamespaceFails(t *testing.T) {
	// ebpf.PurgePinnedState refuses to purge a root that is not under the
	// Pahlevan pin namespace, again without touching bpffs.
	err := handleTeardown("/tmp/not-a-pahlevan-root", logr.Discard())

	require.Error(t, err)
}

func TestHandleTeardown_NonexistentRootUnderNamespaceSucceeds(t *testing.T) {
	// Purging only removes a directory tree (os.RemoveAll); a root that does
	// not exist yet is a no-op success, exercisable without bpffs or root.
	root := filepath.Join(t.TempDir(), "pahlevan", "default")

	err := handleTeardown(root, logr.Discard())

	assert.NoError(t, err)
}

func TestBuildGRPCAuth_InsecureAllowed(t *testing.T) {
	f := &agentFlags{grpcInsecure: true}

	auth, err := buildGRPCAuth(f)

	require.NoError(t, err)
	assert.True(t, auth.AllowInsecure)
}

func TestBuildGRPCAuth_PlaintextWithoutInsecureFlagIsRejected(t *testing.T) {
	f := &agentFlags{}

	_, err := buildGRPCAuth(f)

	assert.Error(t, err)
}

func TestBuildGRPCAuth_TokenWithoutTLSIsRejected(t *testing.T) {
	f := &agentFlags{grpcInsecure: true, grpcToken: "secret"}

	_, err := buildGRPCAuth(f)

	assert.Error(t, err)
}

func TestBuildGRPCAuth_TLSFieldsArePropagated(t *testing.T) {
	f := &agentFlags{
		grpcTLSCert:  "/etc/certs/tls.crt",
		grpcTLSKey:   "/etc/certs/tls.key",
		grpcClientCA: "/etc/certs/ca.crt",
	}

	auth, err := buildGRPCAuth(f)

	require.NoError(t, err)
	assert.Equal(t, "/etc/certs/tls.crt", auth.TLS.CertFile)
	assert.Equal(t, "/etc/certs/tls.key", auth.TLS.KeyFile)
	assert.Equal(t, "/etc/certs/ca.crt", auth.TLS.ClientCAFile)
}
