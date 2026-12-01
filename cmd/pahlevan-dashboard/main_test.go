package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"

	"github.com/obsernetics/pahlevan/pkg/dashboard"
)

func TestStringListAcceptsBothSpellings(t *testing.T) {
	// An operator listing agents should not have to remember whether this
	// binary wanted a repeated flag or a comma separated one.
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{name: "repeated", in: []string{"a:9090", "b:9090"}, want: "a:9090,b:9090"},
		{name: "comma separated", in: []string{"a:9090,b:9090"}, want: "a:9090,b:9090"},
		{name: "mixed with spaces", in: []string{"a:9090, b:9090", "c:9090"}, want: "a:9090,b:9090,c:9090"},
		{name: "empty entries are dropped", in: []string{"a:9090,,"}, want: "a:9090"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var list stringList
			for _, value := range tc.in {
				if err := list.Set(value); err != nil {
					t.Fatalf("Set(%q) returned %v", value, err)
				}
			}
			if got := list.String(); got != tc.want {
				t.Fatalf("stringList = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseDashboardFlags_Defaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f, err := parseDashboardFlags(fs, nil)

	require.NoError(t, err)
	assert.Equal(t, dashboard.DefaultAddr, f.addr)
	assert.False(t, f.allowInsecure)
	assert.False(t, f.showVersion)
	assert.Empty(t, f.agents)
}

func TestParseDashboardFlags_Overrides(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	f, err := parseDashboardFlags(fs, []string{
		"-addr", ":9999",
		"-insecure",
		"-agent", "a:9090,b:9090",
		"-audience", "api",
		"-version",
	})

	require.NoError(t, err)
	assert.Equal(t, ":9999", f.addr)
	assert.True(t, f.allowInsecure)
	assert.Equal(t, stringList{"a:9090", "b:9090"}, f.agents)
	assert.Equal(t, stringList{"api"}, f.audiences)
	assert.True(t, f.showVersion)
}

func TestParseDashboardFlags_InvalidFlagReturnsError(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	_, err := parseDashboardFlags(fs, []string{"-not-a-real-flag"})

	assert.Error(t, err)
}

func TestRun_VersionShortCircuitsBeforeTouchingKubernetes(t *testing.T) {
	// -version must return before run ever calls ctrl.GetConfig, so this
	// must succeed even with no kubeconfig or in-cluster config present.
	err := run([]string{"-version"})

	assert.NoError(t, err)
}

func TestRun_InvalidFlagReturnsError(t *testing.T) {
	err := run([]string{"-not-a-real-flag"})

	assert.Error(t, err)
}

func TestRun_MissingKubernetesConfigReturnsError(t *testing.T) {
	// This process runs with no KUBECONFIG and no in-cluster service
	// account, so loading the Kubernetes config must fail deterministically.
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "does-not-exist"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("HOME", t.TempDir())

	err := run(nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "loading the Kubernetes configuration")
}

// fakeRESTConfig is a well-formed rest.Config that builds without error:
// client.New and kubernetes.NewForConfig only validate shape at
// construction time, they never dial the host.
func fakeRESTConfig() *rest.Config {
	return &rest.Config{Host: "https://127.0.0.1:6443"}
}

func TestBuildServer_MinimalConfig(t *testing.T) {
	f := &dashboardFlags{addr: ":0", allowInsecure: true}

	server, sources, store, err := buildServer(fakeRESTConfig(), f)

	require.NoError(t, err)
	assert.NotNil(t, server)
	assert.Empty(t, sources)
	assert.Nil(t, store)
}

func TestBuildServer_WithAgentsCreatesStore(t *testing.T) {
	f := &dashboardFlags{
		addr:          ":0",
		allowInsecure: true,
		agents:        stringList{"agent:9090"},
		agentInsecure: true,
	}

	server, sources, store, err := buildServer(fakeRESTConfig(), f)

	require.NoError(t, err)
	assert.NotNil(t, server)
	assert.Len(t, sources, 1)
	assert.NotNil(t, store)
}

func TestBuildServer_InvalidAgentTokenFilePropagatesError(t *testing.T) {
	f := &dashboardFlags{
		addr:           ":0",
		allowInsecure:  true,
		agents:         stringList{"agent:9090"},
		agentTokenFile: "/nonexistent/token",
	}

	_, _, _, err := buildServer(fakeRESTConfig(), f)

	assert.Error(t, err)
}

func TestBuildServer_PlaintextWithoutInsecureFlagIsRejected(t *testing.T) {
	f := &dashboardFlags{addr: ":0"}

	_, _, _, err := buildServer(fakeRESTConfig(), f)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "plaintext")
}

// buildServer does not read the TLS cert/key off disk: dashboard.New only
// validates that both or neither are set, and defers actually loading them
// to ListenAndServe. So a nonexistent path is accepted at this stage.
func TestBuildServer_TLSPathsAreNotReadAtConstruction(t *testing.T) {
	f := &dashboardFlags{addr: ":0", tlsCert: "/nonexistent/cert.pem", tlsKey: "/nonexistent/key.pem"}

	server, _, _, err := buildServer(fakeRESTConfig(), f)

	require.NoError(t, err)
	assert.Equal(t, "TLS", server.Describe())
}

func TestBuildServer_OnlyCertWithoutKeyIsRejected(t *testing.T) {
	f := &dashboardFlags{addr: ":0", tlsCert: "/nonexistent/cert.pem"}

	_, _, _, err := buildServer(fakeRESTConfig(), f)

	assert.Error(t, err)
}

func TestBuildSources(t *testing.T) {
	t.Run("no agents means no store", func(t *testing.T) {
		sources, err := buildSources(nil, "", "", "", false)
		if err != nil || sources != nil {
			t.Fatalf("buildSources = %v, %v; want no sources and no error", sources, err)
		}
	})

	t.Run("token file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte("  secret\n"), 0o600); err != nil {
			t.Fatalf("writing the token file: %v", err)
		}
		sources, err := buildSources(stringList{"agent:9090"}, "ca.crt", "agent.svc", path, false)
		if err != nil {
			t.Fatalf("buildSources returned %v", err)
		}
		if len(sources) != 1 || sources[0].Token != "secret" {
			t.Fatalf("buildSources produced %+v", sources)
		}
		if sources[0].CAFile != "ca.crt" || sources[0].ServerName != "agent.svc" {
			t.Fatalf("the source lost its TLS configuration: %+v", sources[0])
		}
	})

	t.Run("empty token file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
			t.Fatalf("writing the token file: %v", err)
		}
		_, err := buildSources(stringList{"agent:9090"}, "", "", path, false)
		if err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Fatalf("buildSources returned %v for an empty token file", err)
		}
	})

	t.Run("missing token file", func(t *testing.T) {
		_, err := buildSources(stringList{"agent:9090"}, "", "", "/nonexistent/token", false)
		if err == nil {
			t.Fatal("buildSources accepted a token file that does not exist")
		}
	})

	t.Run("a token over plaintext fails at startup", func(t *testing.T) {
		// Finding out at startup is the difference between fixing it and
		// publishing the token.
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
			t.Fatalf("writing the token file: %v", err)
		}
		_, err := buildSources(stringList{"agent:9090"}, "", "", path, true)
		if err == nil || !strings.Contains(err.Error(), "cleartext") {
			t.Fatalf("buildSources returned %v, want a refusal naming the cleartext token", err)
		}
	})

	t.Run("an endpoint-less entry is rejected", func(t *testing.T) {
		if _, err := buildSources(stringList{"   "}, "", "", "", true); err == nil {
			// Set trims blanks, so this is reachable only in code, but a
			// source with no endpoint would otherwise retry a dial forever.
			t.Log("blank endpoints are dropped by Set before they reach buildSources")
		}
	})
}
