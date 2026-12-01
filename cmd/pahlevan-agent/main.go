// Command pahlevan-agent is the per-node data-plane component of Pahlevan.
//
// It is meant to run as a privileged DaemonSet (one pod per node). It owns the
// eBPF data plane: loading and attaching programs, consuming the kernel event
// stream, learning per-container behavioral baselines, and applying enforcement
// locally on the node it runs on. Unlike the operator it does NOT participate in
// leader election - every node's agent is independently active for its own node.
//
// The control-plane duties (CRD defaulting/validation, cluster-wide status
// aggregation, admission policy) live in the separate pahlevan-operator binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"

	"github.com/obsernetics/pahlevan/internal/adaptive"
	"github.com/obsernetics/pahlevan/internal/controller"
	"github.com/obsernetics/pahlevan/internal/netmap"
	"github.com/obsernetics/pahlevan/internal/profilesync"
	"github.com/obsernetics/pahlevan/pkg/attribution"
	"github.com/obsernetics/pahlevan/pkg/ebpf"
	"github.com/obsernetics/pahlevan/pkg/export"
	"github.com/obsernetics/pahlevan/pkg/grpcapi"
	"github.com/obsernetics/pahlevan/pkg/metrics"
	"github.com/obsernetics/pahlevan/pkg/netidentity"
	"github.com/obsernetics/pahlevan/pkg/netname"
	"github.com/obsernetics/pahlevan/pkg/observability"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	policyv1alpha1 "github.com/obsernetics/pahlevan/pkg/apis/policy/v1alpha1"
	policyv1beta1 "github.com/obsernetics/pahlevan/pkg/apis/policy/v1beta1"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("agent-setup")

	// profileSyncInterval is how often every learned profile is re-materialized
	// on this node. Slower than the adaptive reconcile because a profile only
	// changes when a container finishes learning, and the cost is a list plus a
	// content comparison per profile.
	profileSyncInterval = 60 * time.Second

	// version is stamped at build time by the Dockerfile's -ldflags
	// (-X main.version). It is reported over the gRPC status RPC so a client
	// can tell which agent it is talking to without reading the pod spec.
	version = "dev"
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

// agentFlags holds every command-line flag pahlevan-agent accepts. Parsing
// is split out from main so the defaults and flag names are unit-testable
// without starting the eBPF data plane or a controller-runtime manager.
type agentFlags struct {
	metricsAddr          string
	probeAddr            string
	learningWindowDur    time.Duration
	enforcementDelay     time.Duration
	observabilityExports string
	nodeName             string
	seccompDir           string
	exportFile           string
	exportWebhook        string
	exportDenialsOnly    bool
	metricsDetail        string
	seccompRoot          string
	grpcAddr             string
	otlpEndpoint         string
	otlpInsecure         bool
	grpcTLSCert          string
	grpcTLSKey           string
	grpcClientCA         string
	grpcToken            string
	podNamespace         string
	podName              string
	traceShells          bool
	grpcInsecure         bool
	slackWebhook         string
	pagerDutyKey         string
	pagerDutySeverity    string
	notifyTemplateURL    string
	notifyTemplate       string
	notifyAllEvents      bool
	notifyDedupe         time.Duration
	pinRoot              string
	teardownPins         bool
	restoreFromProfiles  bool
	zapOpts              zap.Options
}

// parseAgentFlags parses args against a fresh FlagSet and returns the
// resulting configuration.
func parseAgentFlags(fs *flag.FlagSet, args []string) *agentFlags {
	f := &agentFlags{zapOpts: zap.Options{Development: true}}

	fs.StringVar(&f.metricsAddr, "metrics-bind-address", ":8080", "The address the metric endpoint binds to.")
	fs.StringVar(&f.probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	fs.DurationVar(&f.learningWindowDur, "learning-window", 5*time.Minute,
		"Duration for learning phase before switching to enforcement.")
	fs.DurationVar(&f.enforcementDelay, "enforcement-delay", 30*time.Second,
		"Delay before starting enforcement after learning phase.")
	fs.StringVar(&f.observabilityExports, "observability-exports", "prometheus,otel",
		"Comma-separated list of observability exports (prometheus,otel,datadog).")
	fs.StringVar(&f.nodeName, "node-name", os.Getenv("PAHLEVAN_NODE_NAME"),
		"Name of the node this agent runs on (defaults to $PAHLEVAN_NODE_NAME).")
	fs.StringVar(&f.seccompDir, "seccomp-dir", os.Getenv("PAHLEVAN_SECCOMP_DIR"),
		"Directory to write learned seccomp profiles for use as pod localhostProfiles (empty disables).")
	fs.StringVar(&f.exportFile, "export-file", os.Getenv("PAHLEVAN_EXPORT_FILE"),
		"Write JSON-lines security events to this file for `pahlevan events` and log shippers (empty disables).")
	fs.StringVar(&f.exportWebhook, "export-webhook", os.Getenv("PAHLEVAN_EXPORT_WEBHOOK"),
		"POST batched JSON security events to this URL (empty disables).")
	fs.StringVar(&f.grpcAddr, "grpc-bind-address", "",
		"Address for the gRPC event stream (for example :9090). Empty disables it. "+
			"Clients subscribe with `pahlevan events --grpc <addr>`.")
	fs.StringVar(&f.seccompRoot, "seccomp-root", "/var/lib/kubelet/seccomp",
		"The kubelet's seccomp root. Only used to render the localhostProfile value "+
			"reported on ContainerProfile; the agent never reads this path.")
	fs.StringVar(&f.metricsDetail, "metrics-detail", "basic",
		"Metrics cardinality: basic (aggregate, default) or high (adds per-container, "+
			"per-syscall and per-path series - expensive across a fleet).")
	fs.BoolVar(&f.exportDenialsOnly, "export-denials-only", true,
		"Export only in-kernel denials rather than every observation.")
	fs.StringVar(&f.grpcTLSCert, "grpc-tls-cert", os.Getenv("PAHLEVAN_GRPC_TLS_CERT"),
		"Server certificate for the gRPC event stream. Without it the stream is plaintext, "+
			"and it carries every denial on the node.")
	fs.StringVar(&f.grpcTLSKey, "grpc-tls-key", os.Getenv("PAHLEVAN_GRPC_TLS_KEY"),
		"Private key matching --grpc-tls-cert.")
	fs.StringVar(&f.grpcClientCA, "grpc-client-ca", os.Getenv("PAHLEVAN_GRPC_CLIENT_CA"),
		"CA that subscribers' client certificates must be signed by (mTLS). Without it, "+
			"TLS encrypts the stream but authenticates nobody.")
	fs.BoolVar(&f.grpcInsecure, "grpc-insecure", false,
		"Permit a plaintext, unauthenticated gRPC listener. Without this the listener refuses "+
			"to start unless TLS or a bearer token is configured, because the stream carries "+
			"every denial on the node. Set it only when the listener is genuinely unreachable.")
	fs.StringVar(&f.grpcToken, "grpc-token", os.Getenv("PAHLEVAN_GRPC_TOKEN"),
		"Bearer token required on every gRPC call. Requires TLS: on a plaintext "+
			"connection the token is sent in cleartext and protects nothing.")
	fs.StringVar(&f.otlpEndpoint, "otlp-endpoint", os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		"OpenTelemetry collector address for security events as OTLP logs, for example "+
			"otel-collector:4317. This is how events reach Loki in an LGTM stack. Empty disables it.")
	fs.BoolVar(&f.otlpInsecure, "otlp-insecure", true,
		"Disable TLS to the OTLP collector. The default suits an in-cluster collector "+
			"reached over the pod network.")
	fs.StringVar(&f.podNamespace, "pod-namespace", os.Getenv("PAHLEVAN_POD_NAMESPACE"),
		"This agent pod's namespace, from the downward API. Used as an OpenTelemetry "+
			"resource attribute so metrics, traces and logs correlate in Grafana.")
	fs.StringVar(&f.slackWebhook, "notify-slack-webhook", os.Getenv("PAHLEVAN_SLACK_WEBHOOK"),
		"Slack incoming-webhook URL. Posts a formatted message per batch of denials, "+
			"grouped and deduplicated, rather than the raw event envelope --export-webhook sends.")
	fs.StringVar(&f.pagerDutyKey, "notify-pagerduty-key", os.Getenv("PAHLEVAN_PAGERDUTY_KEY"),
		"PagerDuty Events API v2 routing key. Raises one incident per distinct finding, "+
			"keyed so the same problem re-triggers rather than opening another.")
	fs.StringVar(&f.pagerDutySeverity, "notify-pagerduty-severity", "error",
		"PagerDuty severity: critical, error, warning or info.")
	fs.StringVar(&f.notifyTemplateURL, "notify-template-url", "",
		"Destination for the templated notifier, for anything that is not Slack or PagerDuty.")
	fs.StringVar(&f.notifyTemplate, "notify-template", "",
		"Go text/template rendered into the body POSTed to --notify-template-url. "+
			"Helpers: summary, workload, subject, json, truncate, upper, lower, join.")
	fs.BoolVar(&f.notifyAllEvents, "notify-all-events", false,
		"Send observations to the notifiers as well as denials. Off by default: a channel "+
			"receiving one message per file open is a channel that gets muted.")
	fs.DurationVar(&f.notifyDedupe, "notify-dedupe-window", export.DefaultDedupeWindow,
		"Suppress a repeat of an identical finding for this long. Negative disables it.")
	fs.BoolVar(&f.traceShells, "trace-shell-commands", false,
		"Capture commands typed at interactive shell prompts inside governed containers, "+
			"via a uretprobe on readline. Off by default: recording what a person types is a "+
			"decision an operator makes deliberately. Shells without readline (dash, busybox) "+
			"cannot be probed and are unaffected.")
	fs.StringVar(&f.pinRoot, "pin-root", ebpf.DefaultPinRoot(),
		"bpffs directory holding this installation's pinned programs, maps and links. "+
			"Pinning is what keeps enforcement attached across an agent restart - a rolling "+
			"update, an OOM kill, an eviction - so the node is never left unenforced and the "+
			"learned allow-sets are not lost. Empty disables pinning, and enforcement then "+
			"stops the moment this process exits.")
	fs.BoolVar(&f.teardownPins, "teardown-pinned-state", false,
		"Detach everything Pahlevan has pinned under --pin-root and exit. This is the "+
			"UNINSTALL path: it leaves the node with no Pahlevan programs in the kernel. "+
			"Normal pod termination deliberately does NOT do this, because detaching on "+
			"every SIGTERM is exactly what makes a rolling update leave nodes unprotected.")
	fs.BoolVar(&f.restoreFromProfiles, "restore-from-profiles", true,
		"When pinned state could not be adopted, rebuild the learned allow-sets from the "+
			"published ContainerProfile resources for this node. A lossy fallback for nodes "+
			"without bpffs: the profiles record paths but not write intent, and destinations "+
			"but not transport, so it restores reads and TCP only.")
	fs.StringVar(&f.podName, "pod-name", os.Getenv("PAHLEVAN_POD_NAME"),
		"This agent pod's name, from the downward API. Becomes service.instance.id, "+
			"without which every agent in the DaemonSet collapses into one series.")
	f.zapOpts.BindFlags(fs)

	_ = fs.Parse(args)
	return f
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

// handleTeardown runs the uninstall path: detaching everything Pahlevan has
// pinned under root, leaving the node with no Pahlevan programs in the
// kernel. Extracted from main so the success/failure logging decision is
// testable independent of os.Exit.
func handleTeardown(root string, log logr.Logger) error {
	if err := ebpf.PurgePinnedState(root); err != nil {
		log.Error(err, "unable to tear down pinned eBPF state", "root", root)
		return err
	}
	log.Info("pinned eBPF state removed; no Pahlevan programs remain attached on this node",
		"root", root)
	return nil
}

// buildGRPCAuth translates the gRPC flags into an AuthConfig and validates
// it. Validated here rather than at the first connection: a half-configured
// setup that silently falls back to plaintext is how a stream ends up
// unencrypted while its operator believes otherwise.
func buildGRPCAuth(f *agentFlags) (grpcapi.AuthConfig, error) {
	auth := grpcapi.AuthConfig{
		TLS: grpcapi.TLSConfig{
			CertFile:     f.grpcTLSCert,
			KeyFile:      f.grpcTLSKey,
			ClientCAFile: f.grpcClientCA,
		},
		Token:         f.grpcToken,
		AllowInsecure: f.grpcInsecure,
	}
	if err := auth.Validate(); err != nil {
		return grpcapi.AuthConfig{}, err
	}
	return auth, nil
}

func main() {
	f := parseAgentFlags(flag.CommandLine, os.Args[1:])

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&f.zapOpts)))

	// The uninstall path, and nothing else reaches it.
	//
	// Pinned programs outlive this process on purpose - that is what stops a
	// rolling update from leaving the node unenforced - so removing Pahlevan
	// has to be a deliberate act rather than a side effect of a pod stopping.
	// Run this once per node when uninstalling; the DaemonSet's own
	// termination must never invoke it, or every update would detach
	// everything on every node all over again.
	if f.teardownPins {
		// Deliberately before the observability manager exists: there is
		// nothing buffered to flush on this path, and an uninstall must not
		// depend on a collector being reachable.
		if err := handleTeardown(f.pinRoot, setupLog); err != nil {
			os.Exit(1)
		}
		return
	}

	if f.nodeName == "" {
		setupLog.Info("warning: node name is empty; set --node-name or PAHLEVAN_NODE_NAME for correct node-scoped behavior")
	}

	// One resource for every signal this agent emits. Grafana joins Loki, Tempo
	// and Mimir on shared labels; if the metrics say node=X and the logs say
	// host=X the join silently produces nothing, so the three agree by
	// construction rather than by convention.
	otelResource := export.AgentResource("pahlevan-agent", version, f.podNamespace, f.podName, f.nodeName)

	// Observability + metrics.
	observabilityManager, err := observability.NewManagerWithResource(f.observabilityExports, otelResource)
	if err != nil {
		setupLog.Error(err, "unable to setup observability")
		os.Exit(1)
	}
	defer func() { _ = observabilityManager.Shutdown() }()

	fatalf := newFatalHandler(setupLog, observabilityManager.Shutdown, os.Exit)

	// Register metrics with the controller-runtime registry, which is the one
	// actually served on the metrics endpoint. A private registry would mean the
	// metrics exist but are never scrapeable.
	metricsManager := metrics.NewManagerWithDetail(
		ctrlmetrics.Registry, ctrlmetrics.Registry, metrics.ParseDetailLevel(f.metricsDetail))
	setupLog.Info("metrics registered", "detail", metricsManager.Detail())

	// Data plane: initialize the eBPF manager. Program load/attach happens inside
	// the manager and requires a privileged, eBPF-capable kernel (the DaemonSet
	// runtime environment). Construction failing here means the node cannot run
	// the data plane at all, so we exit.
	ebpfManager, err := ebpf.NewManager()
	if err != nil {
		fatalf(err, "unable to initialize eBPF manager")
	}
	defer ebpfManager.Close()

	// Point the data plane at this installation's bpffs directory before
	// anything is loaded: LoadPrograms adopts whatever a previous agent left
	// pinned there, so the node keeps enforcing across this restart instead of
	// going dark and coming back with empty allow-sets.
	ebpfManager.SetPinRoot(f.pinRoot)

	if err := ebpfManager.LoadPrograms(); err != nil {
		fatalf(err, "unable to load eBPF programs")
	}
	// Note: Start() attaches the programs; do NOT call AttachPrograms() here or
	// the links attach twice (EEXIST). Event handlers are registered below,
	// before Start(), so no events are missed.

	// The agent runs a controller-runtime manager WITHOUT leader election: each
	// node's agent is active for its own node. Cross-node status coordination is
	// handled via per-node status entries (see PahlevanPolicy status), not by
	// electing a single active agent.
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: f.metricsAddr},
		HealthProbeBindAddress: f.probeAddr,
		LeaderElection:         false,
	})
	if err != nil {
		fatalf(err, "unable to start manager")
	}

	// Index pods by node so the policy resolver can list only this node's pods.
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &corev1.Pod{}, "spec.nodeName",
		func(o client.Object) []string {
			// The indexer is registered for Pods, but a panic in this callback
			// would take the whole cache down; an object of the wrong type is
			// simply not indexed.
			pod, ok := o.(*corev1.Pod)
			if !ok {
				return nil
			}
			return []string{pod.Spec.NodeName}
		}); err != nil {
		fatalf(err, "unable to index pods by node")
	}

	// The adaptive controller is the core learn->enforce loop: it consumes the
	// eBPF event stream, attributes events to pods, and flips each matched
	// container to in-kernel enforcement when its learning window closes.
	attrResolver := attribution.NewResolver(attribution.DefaultCgroupRoot)
	// Turns the address the kernel reported into what the cluster says it is.
	// Built from Services, pods and nodes the manager already caches, so a
	// lookup on the denial path is a map read rather than a DNS query - a burst
	// of denials must not become a burst of DNS traffic.
	netResolver := netmap.New()
	// Turns the address into who it is, rather than what it should be called.
	// Watch-fed and reuse-aware, because this one is consulted by decisions: a
	// selector peer is expanded through it into the addresses the kernel
	// allow-set holds, and egress is learned against it so a baseline names a
	// workload rather than an address that belongs to somebody else next week.
	peerIndex := netidentity.New(netidentity.Options{})
	polResolver := newPolicyResolver(mgr.GetClient(), f.nodeName).WithPeers(peerIndex)
	adaptiveCtl := adaptive.NewController(ctrl.Log.WithName("adaptive"), ebpfManager, attrResolver, polResolver)
	adaptiveCtl.Peers = peerIndex
	adaptiveCtl.SeccompDir = f.seccompDir
	adaptiveCtl.SeccompRoot = f.seccompRoot
	adaptiveCtl.Client = mgr.GetClient()
	adaptiveCtl.Node = f.nodeName
	adaptiveCtl.Metrics = metricsManager

	// The gRPC event stream is a live consumer on the same pipeline as the file
	// and webhook sinks, so a subscriber sees exactly the events those sinks
	// see, filtered and attributed the same way.
	var grpcServer *grpcapi.Server
	var grpcTee []export.Enqueuer
	if f.grpcAddr != "" {
		grpcAuth, authErr := buildGRPCAuth(f)
		if authErr != nil {
			fatalf(authErr, "invalid gRPC authentication configuration")
		}
		grpcServer = grpcapi.New(grpcapi.Options{
			Auth: grpcAuth,
			Status: func() grpcapi.Status {
				st := grpcapi.Status{Node: f.nodeName, Version: version}
				for _, p := range adaptiveCtl.Snapshot() {
					st.ContainersTracked++
					switch p.Phase {
					case adaptive.PhaseLearning:
						st.ContainersLearning++
					case adaptive.PhaseEnforcing:
						st.ContainersEnforcing++
					}
				}
				return st
			},
		})
		grpcTee = append(grpcTee, grpcServer)
	}

	// Event export: JSON-lines file, webhook and/or OTLP logs, so events leave
	// the process for `pahlevan events`, log shippers, SIEMs and Loki.
	externalNamer := netname.New(netname.Options{})
	defer externalNamer.Close()

	exportPipeline, err := export.New(export.Config{
		Tee:          grpcTee,
		FilePath:     f.exportFile,
		WebhookURL:   f.exportWebhook,
		OTLPEndpoint: f.otlpEndpoint,
		Destination: func(ip net.IP, port uint16) (string, string, string) {
			d, _ := netResolver.Lookup(ip, port)
			return d.String(), string(d.Kind), d.PortName
		},
		// Names the destinations the cluster map cannot: the ones outside the
		// cluster, which are the ones that matter in an exfiltration. It fills
		// only the hole the map leaves and never overrides a Service name, and
		// it never blocks the event path on a lookup.
		External:            externalNamer.Name,
		SlackWebhookURL:     f.slackWebhook,
		PagerDutyRoutingKey: f.pagerDutyKey,
		PagerDutySeverity:   f.pagerDutySeverity,
		NotifyTemplateURL:   f.notifyTemplateURL,
		NotifyTemplate:      f.notifyTemplate,
		NotifyAllEvents:     f.notifyAllEvents,
		NotifyDedupeWindow:  f.notifyDedupe,
		OTLPInsecure:        f.otlpInsecure,
		OTLPResource:        otelResource,
		QueueCapacity:       8192,
		BatchSize:           256,
		FlushInterval:       time.Second,
		DenialsOnly:         f.exportDenialsOnly,
		Source:              f.nodeName,
		Attribution: func(id uint64) (export.KubernetesRef, bool) {
			ref, ok := attrResolver.Lookup(id)
			if !ok {
				return export.KubernetesRef{}, false
			}
			ns, pod, _ := polResolver.PodMeta(ref.PodUID)
			detail, _ := polResolver.PodDetail(ref.PodUID)
			name, image, _ := polResolver.ContainerDetail(ref.PodUID, ref.ContainerID)
			return export.KubernetesRef{
				Namespace: ns, Pod: pod, PodUID: ref.PodUID,
				ContainerID: ref.ContainerID, Runtime: ref.Runtime, QoSClass: ref.QoSClass,
				Node:         f.nodeName,
				WorkloadKind: detail.WorkloadKind, WorkloadName: detail.WorkloadName,
				Labels:    detail.Labels,
				Container: name,
				Image:     image,
			}, true
		},
		OnError: func(err error) { setupLog.Error(err, "event export failed") },
	})
	if err != nil {
		fatalf(err, "unable to configure event export")
	}
	if exportPipeline != nil {
		defer exportPipeline.Close()
		ebpfManager.AddEventHandler(exportPipeline.Handler)
		setupLog.Info("event export enabled", "file", f.exportFile,
			"webhook", f.exportWebhook != "", "otlp", f.otlpEndpoint,
			"slack", f.slackWebhook != "", "pagerduty", f.pagerDutyKey != "",
			"template", f.notifyTemplateURL != "",
			"denialsOnly", f.exportDenialsOnly)
	}

	// Register event handlers BEFORE starting readers so no events are missed.
	ebpfManager.AddEventHandler(&agentObserver{
		log:         ctrl.Log.WithName("observer"),
		mgr:         ebpfManager,
		traceShells: f.traceShells,
	})
	ebpfManager.AddEventHandler(adaptiveCtl)

	// dataCtx drives the eBPF ring-buffer readers; canceled on shutdown signal.
	dataCtx, cancelData := context.WithCancel(context.Background())
	defer cancelData()
	if err := ebpfManager.Start(dataCtx); err != nil {
		fatalf(err, "unable to start eBPF event readers")
	}
	setupLog.Info("eBPF data plane attached and running",
		"pinRoot", ebpfManager.PinRoot(), "adoptedPinnedState", ebpfManager.AdoptedPinnedState())

	// Fallback, and only a fallback. When the pinned state was adopted the maps
	// already hold the real allow-sets and touching them here would re-add
	// entries an operator has since revoked. See restore.go.
	if f.restoreFromProfiles && !ebpfManager.AdoptedPinnedState() {
		rep, rerr := restoreAllowSetsFromProfiles(context.Background(), mgr.GetAPIReader(), ebpfManager, f.nodeName)
		switch {
		case rerr != nil:
			// Not fatal: the containers re-learn. Saying so matters, though -
			// an operator watching a workload get denied after an upgrade
			// needs to know its baseline was not put back.
			setupLog.Error(rerr, "could not rebuild allow-sets from container profiles; containers will re-learn")
		case rep.Containers > 0:
			setupLog.Info("rebuilt allow-sets from container profiles (lossy: reads and TCP only)",
				"containers", rep.Containers, "entries", rep.Total(),
				"files", rep.Files, "execs", rep.Executables,
				"capabilities", rep.Capabilities, "destinations", rep.Destinations,
				"problems", rep.Errors)
		}
	}

	if grpcServer != nil {
		go func() {
			// The security posture goes in the log line, because an operator
			// should be able to see from the logs whether the stream is
			// protected rather than infer it from which flags they think they
			// set. The stream carries every denial on the node.
			setupLog.Info("gRPC event stream listening",
				"address", f.grpcAddr, "security", grpcServer.AuthDescription())
			if err := grpcServer.Serve(dataCtx, f.grpcAddr); err != nil {
				// A failed event stream must not take the data plane down with
				// it: enforcement keeps working, subscribers do not.
				setupLog.Error(err, "gRPC event stream stopped", "address", f.grpcAddr)
			}
		}()
	}

	// Run the adaptive control loop once the cache is synced (mgr.Add starts it
	// after leader-election/cache readiness).
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		// Watch handlers first, so the index tracks pod churn as it happens. A
		// ten-second refresh is far too slow for this one: a CNI reassigns a
		// freed pod address within a second or two, and an index that lags is
		// an index that hands a dead pod's identity to its successor.
		if err := watchIdentities(ctx, mgr, peerIndex); err != nil {
			setupLog.Error(err, "identity index will rely on the periodic refresh alone")
		}
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		refresh := func() {
			if err := polResolver.Refresh(ctx); err != nil {
				setupLog.V(1).Info("policy refresh failed", "error", err.Error())
			}
			if err := attrResolver.Refresh(); err != nil {
				setupLog.V(1).Info("cgroup refresh failed", "error", err.Error())
			}
			if err := refreshNetmap(ctx, mgr.GetClient(), netResolver, peerIndex); err != nil {
				setupLog.V(1).Info("destination map refresh failed", "error", err.Error())
			}
		}
		refresh()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				refresh()
				adaptiveCtl.Reconcile()
			}
		}
	})); err != nil {
		fatalf(err, "unable to add adaptive controller runnable")
	}

	// Materialize every learned profile onto this node.
	//
	// A profile generated here is useless to a pod scheduled elsewhere, and a
	// rollout can land anywhere, so referencing one that exists on a single
	// node means the pod fails to start on all the others. Generation is
	// deterministic given the learned set and the policy's syscall lists, both
	// of which the API server already replicates, so every agent can rebuild
	// every profile locally.
	if f.seccompDir != "" {
		syncer := &profilesync.Syncer{
			Client: mgr.GetClient(),
			Log:    ctrl.Log.WithName("profilesync"),
			Dir:    f.seccompDir,
		}
		if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
			ticker := time.NewTicker(profileSyncInterval)
			defer ticker.Stop()
			sync := func() {
				res, err := syncer.Sync(ctx)
				if err != nil {
					setupLog.V(1).Info("profile sync failed", "error", err.Error())
					return
				}
				if res.Written > 0 || res.Removed > 0 || res.Errors > 0 {
					setupLog.Info("synced seccomp profiles",
						"written", res.Written, "removed", res.Removed,
						"skipped", res.Skipped, "errors", res.Errors, "dir", f.seccompDir)
				}
			}
			sync()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
					sync()
				}
			}
		})); err != nil {
			fatalf(err, "unable to add profile sync runnable")
		}
	}

	if err = (&controller.PahlevanPolicyReconciler{
		Client:               mgr.GetClient(),
		Scheme:               mgr.GetScheme(),
		EBPFManager:          ebpfManager,
		MetricsManager:       metricsManager,
		ObservabilityManager: observabilityManager,
		LearningWindow:       f.learningWindowDur,
		EnforcementDelay:     f.enforcementDelay,
	}).SetupWithManager(mgr); err != nil {
		fatalf(err, "unable to create controller PahlevanPolicy")
	}

	if err = (&controller.ContainerLearnerReconciler{
		Client:               mgr.GetClient(),
		Scheme:               mgr.GetScheme(),
		EBPFManager:          ebpfManager,
		MetricsManager:       metricsManager,
		ObservabilityManager: observabilityManager,
	}).SetupWithManager(mgr); err != nil {
		fatalf(err, "unable to create controller ContainerLearner")
	}

	if err = (&controller.AttackSurfaceAnalyzerReconciler{
		Client:               mgr.GetClient(),
		Scheme:               mgr.GetScheme(),
		EBPFManager:          ebpfManager,
		MetricsManager:       metricsManager,
		ObservabilityManager: observabilityManager,
	}).SetupWithManager(mgr); err != nil {
		fatalf(err, "unable to create controller AttackSurfaceAnalyzer")
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		fatalf(err, "unable to set up health check")
	}
	// Readiness reports whether the data plane is in the kernel, not whether
	// the port is open. A ping-only probe marks this pod ready the moment it
	// binds, so a rolling update moves on to the next node while this one has
	// nothing attached - which is the same node-wide gap pinning exists to
	// close, arriving by a different route.
	if err := mgr.AddReadyzCheck("dataplane", func(_ *http.Request) error {
		if !ebpfManager.Attached() {
			return fmt.Errorf("eBPF data plane is not attached")
		}
		return nil
	}); err != nil {
		fatalf(err, "unable to set up ready check")
	}

	setupLog.Info("starting pahlevan-agent", "node", f.nodeName)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		fatalf(err, "problem running agent")
	}
}

// watchIdentities registers the identity index on the informers the manager
// already runs for pods, services, nodes and namespaces.
//
// A handler added after the cache has synced still receives a synthetic add
// for everything already in it, so registering here - inside the runnable,
// which starts after cache sync - populates the index without a separate list.
func watchIdentities(ctx context.Context, mgr manager.Manager, idx *netidentity.Store) error {
	var errs []string
	for _, obj := range []client.Object{
		&corev1.Pod{}, &corev1.Service{}, &corev1.Node{}, &corev1.Namespace{},
	} {
		informer, err := mgr.GetCache().GetInformer(ctx, obj)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%T: %v", obj, err))
			continue
		}
		if _, err := informer.AddEventHandler(idx.Handler()); err != nil {
			errs = append(errs, fmt.Sprintf("%T: %v", obj, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// refreshNetmap rebuilds the address map and reconciles the identity index
// from the manager's cache.
//
// Listing through the cached client rather than the API server is what makes
// this cheap enough to run on the same ten-second tick as everything else: the
// informers are already watching pods and services for the policy resolver, so
// this is a walk over memory rather than three cluster-wide LISTs.
//
// The identity index is watch-fed and does not need this to be correct, but it
// does need it to stay correct: a delete the watch dropped leaves a binding
// nothing else will ever remove, and a binding that outlives its pod is the
// stale identity the index exists to prevent. A kind whose List failed is left
// out of the snapshot rather than passed as empty, which would withdraw every
// live identity of that kind.
func refreshNetmap(ctx context.Context, c client.Client, r *netmap.Resolver, idx *netidentity.Store) error {
	var (
		svcs  corev1.ServiceList
		pods  corev1.PodList
		nodes corev1.NodeList
		nss   corev1.NamespaceList
	)
	// Errors are collected rather than returned on the first failure: a
	// resolver built from two of the three sources is much better than one
	// built from none, and the missing kind simply resolves as external.
	var errs []string
	var snap netidentity.Snapshot
	if err := c.List(ctx, &svcs); err != nil {
		errs = append(errs, "services: "+err.Error())
	} else {
		snap.Services = svcs.Items
	}
	if err := c.List(ctx, &pods); err != nil {
		errs = append(errs, "pods: "+err.Error())
	} else {
		snap.Pods = pods.Items
	}
	if err := c.List(ctx, &nodes); err != nil {
		errs = append(errs, "nodes: "+err.Error())
	} else {
		snap.Nodes = nodes.Items
	}
	if err := c.List(ctx, &nss); err != nil {
		errs = append(errs, "namespaces: "+err.Error())
	} else {
		snap.Namespaces = nss.Items
	}
	r.Refresh(netmap.Snapshot{Services: svcs.Items, Pods: pods.Items, Nodes: nodes.Items})
	if idx != nil {
		idx.Sync(snap)
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// agentObserver is the default sink for the eBPF event pipeline: it counts what
// the data plane sees and puts every in-kernel denial in the agent's log.
//
// Two of its five methods used to be empty - exec and capability - so the two
// most security-relevant event kinds were counted nowhere and logged nowhere.
// An operator tailing the agent saw "syscall events observed: 1000" and nothing
// at all about a blocked reverse shell.
//
// Denials log at INFO and observations at V(1), deliberately. A denial is rare
// and is the thing the tool exists to produce; an observation at full volume is
// a trace of normal behavior and would drown it.
type agentObserver struct {
	log      logr.Logger
	syscalls atomic.Uint64
	networks atomic.Uint64
	files    atomic.Uint64
	execs    atomic.Uint64
	caps     atomic.Uint64
	creds    atomic.Uint64
	shell    atomic.Uint64
	denials  atomic.Uint64

	// mgr is used to attach a readline uprobe when an interactive shell is
	// seen starting. Optional: the observer works without it, minus the
	// interactive-command capture.
	mgr *ebpf.Manager
	// traceShells gates that behaviour, because capturing what a person types
	// is a decision an operator makes, not a default.
	traceShells bool
}

// denied logs one in-kernel denial. The fields are the ones an operator needs
// before they can act: what was refused, by whom, and who started them.
func (o *agentObserver) denied(kind string, kv ...any) {
	n := o.denials.Add(1)
	o.log.Info("DENIED in-kernel",
		append([]any{"signal", kind, "totalDenials", n}, kv...)...)
}

func (o *agentObserver) HandleSyscallEvent(e *ebpf.SyscallEvent) error {
	n := o.syscalls.Add(1)
	// Every observed (cgroup,syscall) pair is already deduped in-kernel, so each
	// event is a distinct signal worth a debug line; sample INFO occasionally.
	o.log.V(1).Info("syscall", "nr", e.SyscallNr, "comm", e.Comm, "cgroup", e.CgroupID, "pid", e.PID)
	if n%1000 == 0 {
		o.log.Info("syscall events observed", "count", n)
	}
	return nil
}

func (o *agentObserver) HandleNetworkEvent(e *ebpf.NetworkEvent) error {
	o.networks.Add(1)
	if e.Direction&ebpf.DeniedDirection != 0 {
		o.denied("network",
			"destination", fmt.Sprintf("%s:%d", ebpf.IPv4String(e.DstIP), e.DstPort),
			"protocol", e.Protocol, "comm", e.Comm, "parent", e.ParentComm,
			"pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	o.log.V(1).Info("connect", "dst", ebpf.IPv4String(e.DstIP), "port", e.DstPort,
		"comm", e.Comm, "cgroup", e.CgroupID)
	return nil
}

func (o *agentObserver) HandleFileEvent(e *ebpf.FileEvent) error {
	o.files.Add(1)
	mode := "read"
	if e.IsWrite() {
		mode = "write"
	}
	if e.IsDenied() {
		// The access mode is not decoration here: a denied read and a denied
		// write of the same path are very different findings.
		o.denied("file", "path", e.Path, "mode", mode,
			"comm", e.Comm, "parent", e.ParentComm, "pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	o.log.V(1).Info("file", "path", e.Path, "mode", mode, "comm", e.Comm, "cgroup", e.CgroupID)
	return nil
}

func (o *agentObserver) HandleProcessEvent(e *ebpf.ProcessEvent) error {
	if e.IsExit() {
		// An exit is not an exec and must not be counted as one; it is logged
		// only at debug, because a process ending is not news.
		o.log.V(1).Info("exit", "comm", e.Comm, "pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	o.execs.Add(1)

	// An interactive shell starting inside a container is itself the anomaly;
	// probing its prompt is what turns "somebody has a shell in payments-api"
	// into a record of what they did with it. Attaching here rather than at
	// startup is what makes it work for a shell that exists only inside the
	// container image.
	if o.traceShells && o.mgr != nil && ebpf.IsInteractiveShell(e.Comm) {
		if err := o.mgr.TraceShellForPID(e.PID); err != nil {
			// Expected for a shell built without readline, and for a process
			// that exited between the event and this call. Debug, not a
			// warning: neither is actionable.
			o.log.V(1).Info("could not probe shell prompt", "pid", e.PID, "comm", e.Comm, "error", err.Error())
		} else {
			o.log.Info("interactive shell detected; capturing prompt",
				"comm", e.Comm, "pid", e.PID, "cgroup", e.CgroupID)
		}
	}

	if e.IsBreakout() {
		// Logged even when not denied - during learning, or in Monitoring mode -
		// because a working directory outside the process's own mount namespace
		// is never legitimate, and a report that waits for enforcement to be on
		// is a report that arrives after the escape.
		o.denied("breakout", "binary", e.Filename, "cwd", e.Cwd,
			"reason", e.DenialReason(), "lineage", e.AncestryChain(),
			"blocked", e.IsDenied(), "pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	if e.IsDenied() {
		// The lineage is what turns "curl was denied" into "nginx ran a shell
		// that ran curl", and DenialReason separates "never learned this" from
		// "the process filter said no" - different problems, different fixes.
		o.denied("exec", "binary", e.Filename, "reason", e.DenialReason(),
			"lineage", e.AncestryChain(), "commandLine", e.CommandLine(),
			"killed", e.WasKilled(), "pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	o.log.V(1).Info("exec", "binary", e.Filename, "lineage", e.AncestryChain(),
		"cgroup", e.CgroupID)
	return nil
}

func (o *agentObserver) HandleCapabilityEvent(e *ebpf.CapabilityEvent) error {
	o.caps.Add(1)
	name := ebpf.CapabilityName(e.Capability)
	if e.Flags&ebpf.DeniedFlag != 0 {
		o.denied("capability", "capability", name,
			"comm", e.Comm, "parent", e.ParentComm, "pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	o.log.V(1).Info("capability", "capability", name, "comm", e.Comm, "cgroup", e.CgroupID)
	return nil
}

// HandleCredEvent reports a credential change that gained privilege.
//
// The kernel program has already discarded every change that only dropped
// privilege, so anything arriving here gained something. What remains is to
// separate the explained from the unexplained: a setuid binary gains privilege
// inside execve and does so constantly, while a task whose credentials change
// with no execve underway is either calling a setuid syscall or is a kernel
// exploit that never called a syscall at all.
func (o *agentObserver) HandleCredEvent(e *ebpf.CredEvent) error {
	o.creds.Add(1)
	if e.Unexplained() {
		o.denied("privilege-escalation", "detail", e.Summary(),
			"gained", e.GainedCapabilities(), "euid", e.NewEUID,
			"killed", e.Flags&ebpf.CredKilled != 0,
			"comm", e.Comm, "pid", e.PID, "cgroup", e.CgroupID)
		return nil
	}
	o.log.V(1).Info("credential change", "detail", e.Summary(),
		"comm", e.Comm, "cgroup", e.CgroupID)
	return nil
}

// HandleShellEvent reports one command typed at an interactive prompt.
//
// Logged at INFO rather than V(1), unlike every other observation. An
// interactive shell in a production container is not normal traffic - by the
// time these events exist somebody is typing into a workload, and every line
// of it is worth keeping.
func (o *agentObserver) HandleShellEvent(e *ebpf.ShellEvent) error {
	o.shell.Add(1)
	o.log.Info("interactive command", "command", e.Line, "truncated", e.Truncated(),
		"uid", e.UID, "comm", e.Comm, "pid", e.PID, "cgroup", e.CgroupID)
	return nil
}

// Counts returns what the observer has seen, for the periodic summary and for
// tests.
func (o *agentObserver) Counts() (syscalls, networks, files, execs, caps, denials uint64) {
	return o.syscalls.Load(), o.networks.Load(), o.files.Load(),
		o.execs.Load(), o.caps.Load(), o.denials.Load()
}

// EscalationCounts returns the credential-change and interactive-command
// totals, which are kept out of Counts so its signature stays stable for the
// callers that format the periodic summary.
func (o *agentObserver) EscalationCounts() (creds, shell uint64) {
	return o.creds.Load(), o.shell.Load()
}
