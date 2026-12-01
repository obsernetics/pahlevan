// Command pahlevan-operator is the cluster control-plane component of Pahlevan.
//
// It runs as a leader-elected Deployment (not per-node) and, unlike the agent,
// requires no host privileges or eBPF access - so it can run inside a user
// namespace (hostUsers: false). Its responsibilities are control-plane only:
//
//   - CRD defaulting/validation lifecycle
//   - cluster-wide aggregation of per-node status written by the agents
//   - CEL ValidatingAdmissionPolicy lifecycle (replaces the legacy webhook)
//
// The per-node eBPF data plane (load/attach/learn/enforce) lives entirely in the
// separate pahlevan-agent binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/go-logr/logr"
	"github.com/obsernetics/pahlevan/pkg/observability"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	policyv1alpha1 "github.com/obsernetics/pahlevan/pkg/apis/policy/v1alpha1"
	policyv1beta1 "github.com/obsernetics/pahlevan/pkg/apis/policy/v1beta1"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("operator-setup")

	// derivedAdmissionInterval is how often admission rules are re-derived from
	// the learned baselines. Slow, because a baseline only changes when a
	// container finishes learning or a policy is deleted.
	derivedAdmissionInterval = 2 * time.Minute
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(policyv1alpha1.AddToScheme(scheme))
	// Both versions are served. v1beta1 is the storage version and the one
	// the resolver reads, because it is the only version carrying
	// learningConfig.expectedBehavior; v1alpha1 stays registered so an
	// object written by an older client is still readable.
	utilruntime.Must(policyv1beta1.AddToScheme(scheme))
}

// operatorFlags holds every command-line flag pahlevan-operator accepts.
// Parsing is split out from main so the defaults and flag names are
// unit-testable without starting a manager.
type operatorFlags struct {
	metricsAddr          string
	probeAddr            string
	enableLeaderElection bool
	observabilityExports string
	zapOpts              zap.Options
}

// parseOperatorFlags parses args (typically os.Args[1:]) against a fresh
// FlagSet and returns the resulting configuration.
func parseOperatorFlags(fs *flag.FlagSet, args []string) *operatorFlags {
	f := &operatorFlags{zapOpts: zap.Options{Development: true}}

	fs.StringVar(&f.metricsAddr, "metrics-bind-address", ":8080", "The address the metric endpoint binds to.")
	fs.StringVar(&f.probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	fs.BoolVar(&f.enableLeaderElection, "leader-elect", true,
		"Enable leader election to ensure a single active operator.")
	fs.StringVar(&f.observabilityExports, "observability-exports", "prometheus,otel",
		"Comma-separated list of observability exports (prometheus,otel,datadog).")
	f.zapOpts.BindFlags(fs)

	_ = fs.Parse(args)
	return f
}

// runnableManager is the subset of manager.Manager that registerRunnables
// needs, narrow enough to be satisfied by a test double so the wiring logic
// is testable without a running controller-runtime manager.
type runnableManager interface {
	Add(manager.Runnable) error
	AddHealthzCheck(name string, check healthz.Checker) error
	AddReadyzCheck(name string, check healthz.Checker) error
	GetClient() client.Client
}

// registerRunnables wires the operator's control-plane runnables and health
// checks onto mgr. Extracted from main so the registration order and error
// wrapping are testable with a fake manager.
func registerRunnables(mgr runnableManager, log logr.Logger) error {
	// Control plane: ensure the CEL ValidatingAdmissionPolicy hardening baseline
	// exists (in-process admission, no webhook/certs). Runs after cache sync.
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		ensureAdmissionOnce(ctx, log, mgr.GetClient())
		return nil
	})); err != nil {
		return fmt.Errorf("unable to add admission runnable: %w", err)
	}

	// Derived admission: rules generated from what each workload was observed
	// doing, rather than a baseline written by hand.
	//
	// Re-derived on a timer because a baseline changes when a container
	// finishes learning, and rolled back to nothing when a policy loses its
	// baseline: a rule outliving the evidence for it looks deliberate and is
	// the worst kind of stale.
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		ticker := time.NewTicker(derivedAdmissionInterval)
		defer ticker.Stop()
		reconcileDerivedAdmissionOnce(ctx, log, mgr.GetClient())
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				reconcileDerivedAdmissionOnce(ctx, log, mgr.GetClient())
			}
		}
	})); err != nil {
		return fmt.Errorf("unable to add derived admission runnable: %w", err)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("unable to set up health check: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("unable to set up ready check: %w", err)
	}

	return nil
}

// buildManagerOptions translates parsed flags into controller-runtime
// manager options. Pure and side-effect free, so it is testable without
// a Kubernetes connection.
func buildManagerOptions(f *operatorFlags) ctrl.Options {
	return ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: f.metricsAddr},
		HealthProbeBindAddress:        f.probeAddr,
		LeaderElection:                f.enableLeaderElection,
		LeaderElectionID:              "pahlevan-operator-lock",
		LeaderElectionReleaseOnCancel: true,
	}
}

// setupObservability creates the operator's observability manager from the
// parsed exports flag. Extracted so the call is testable independent of
// main's os.Exit-on-error wiring.
func setupObservability(exports string) (*observability.Manager, error) {
	return observability.NewManager(exports)
}

// newFatalHandler returns a function that logs err/msg, best-effort runs
// shutdown, and then calls exitFunc(1). Extracted from main as a
// higher-order function so the wiring - log, then shut down observability,
// then exit - is testable with a fake exit function instead of actually
// terminating the process.
//
// os.Exit skips deferred calls, so a fatal startup error would otherwise drop
// every buffered span and metric - precisely the evidence needed to work out
// why startup failed. That is why shutdown runs here rather than via defer.
func newFatalHandler(log logr.Logger, shutdown func() error, exitFunc func(int)) func(error, string) {
	return func(err error, msg string) {
		log.Error(err, msg)
		_ = shutdown()
		exitFunc(1)
	}
}

func main() {
	f := parseOperatorFlags(flag.CommandLine, os.Args[1:])

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&f.zapOpts)))

	observabilityManager, err := setupObservability(f.observabilityExports)
	if err != nil {
		setupLog.Error(err, "unable to setup observability")
		os.Exit(1)
	}
	defer func() { _ = observabilityManager.Shutdown() }()

	fatalf := newFatalHandler(setupLog, observabilityManager.Shutdown, os.Exit)

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), buildManagerOptions(f))
	if err != nil {
		fatalf(err, "unable to start manager")
	}

	if err := registerRunnables(mgr, setupLog); err != nil {
		fatalf(err, "unable to configure operator runnables")
	}

	setupLog.Info("starting pahlevan-operator")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		fatalf(err, "problem running operator")
	}
}
