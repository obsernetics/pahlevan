package learner

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/obsernetics/pahlevan/pkg/observability"
)

// recordSpans installs an in-memory recorder as the process tracer for one
// test, mirroring internal/controller's helper of the same name: the two
// packages cannot share it without an import cycle, since observability is
// the thing being exercised rather than a dependency either owns.
func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	observability.SetTracerProvider(tp)
	t.Cleanup(func() {
		observability.DisableTracing()
		_ = tp.Shutdown(context.Background())
	})
	return rec
}

func spansByName(rec *tracetest.SpanRecorder) map[string]sdktrace.ReadOnlySpan {
	out := map[string]sdktrace.ReadOnlySpan{}
	for _, s := range rec.Ended() {
		out[s.Name()] = s
	}
	return out
}

func spanAttrs(s sdktrace.ReadOnlySpan) map[string]string {
	m := map[string]string{}
	for _, a := range s.Attributes() {
		m[string(a.Key)] = a.Value.Emit()
	}
	return m
}

// TestStartLearning_EmitsSpanWithWorkloadIdentity asserts the span every
// learner trace starts from carries enough to answer "which container, which
// workload" without a separate log line.
func TestStartLearning_EmitsSpanWithWorkloadIdentity(t *testing.T) {
	rec := recordSpans(t)

	sl := newTestLearner()
	startContainer(t, sl, "c1")

	span, ok := spansByName(rec)[observability.SpanSyscallLearnerStart]
	if !ok {
		t.Fatalf("no %s span; got %v", observability.SpanSyscallLearnerStart, rec.Ended())
	}
	attrs := spanAttrs(span)
	if attrs[string(observability.AttrContainerID)] != "c1" {
		t.Fatalf("container id attribute = %q, want c1", attrs[string(observability.AttrContainerID)])
	}
	if attrs[string(observability.AttrWorkload)] != "web" {
		t.Fatalf("workload attribute = %q, want web", attrs[string(observability.AttrWorkload)])
	}
	if attrs[string(observability.AttrWorkloadKind)] != "Deployment" {
		t.Fatalf("workload kind attribute = %q, want Deployment", attrs[string(observability.AttrWorkloadKind)])
	}
}

// TestGenerateProfile_EmitsSpan asserts profile generation is traced whether
// it is reached through the public GenerateProfile or, as StopLearning does,
// through the locked helper directly.
func TestGenerateProfile_EmitsSpan(t *testing.T) {
	rec := recordSpans(t)

	sl := newTestLearner()
	startContainer(t, sl, "c1")

	if _, err := sl.GenerateProfile(context.Background(), "c1"); err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}

	span, ok := spansByName(rec)[observability.SpanSyscallLearnerProfile]
	if !ok {
		t.Fatalf("no %s span; got %v", observability.SpanSyscallLearnerProfile, rec.Ended())
	}
	if got := spanAttrs(span)[string(observability.AttrContainerID)]; got != "c1" {
		t.Fatalf("container id attribute = %q, want c1", got)
	}
}

// TestStopLearning_EmitsStopAndProfileSpans asserts the stop span and, since
// the container has no profile yet, the final profile generation it performs
// nested inside it.
func TestStopLearning_EmitsStopAndProfileSpans(t *testing.T) {
	rec := recordSpans(t)

	sl := newTestLearner()
	startContainer(t, sl, "c1")

	if err := sl.StopLearning(context.Background(), "c1"); err != nil {
		t.Fatalf("StopLearning: %v", err)
	}

	byName := spansByName(rec)
	stop, ok := byName[observability.SpanSyscallLearnerStop]
	if !ok {
		t.Fatalf("no %s span; got %v", observability.SpanSyscallLearnerStop, rec.Ended())
	}
	if got := spanAttrs(stop)[string(observability.AttrContainerID)]; got != "c1" {
		t.Fatalf("container id attribute = %q, want c1", got)
	}
	profile, ok := byName[observability.SpanSyscallLearnerProfile]
	if !ok {
		t.Fatalf("StopLearning did not trace its final profile generation; got %v", rec.Ended())
	}
	if profile.Parent().SpanID() != stop.SpanContext().SpanID() {
		t.Fatalf("profile span is not nested inside the stop span")
	}
}

// TestStopLearning_ErrorIsRecordedOnSpan asserts a stop on an unknown
// container marks its span failed rather than leaving it looking like every
// successful stop.
func TestStopLearning_ErrorIsRecordedOnSpan(t *testing.T) {
	rec := recordSpans(t)

	sl := newTestLearner()
	if err := sl.StopLearning(context.Background(), "missing"); err == nil {
		t.Fatal("expected error stopping an unknown container")
	}

	span, ok := spansByName(rec)[observability.SpanSyscallLearnerStop]
	if !ok {
		t.Fatalf("no %s span; got %v", observability.SpanSyscallLearnerStop, rec.Ended())
	}
	if span.Status().Code != codes.Error {
		t.Fatalf("span status = %v, want Error", span.Status().Code)
	}
}

// TestSchedulePhaseTransition_EmitsSpanAndPhaseEvent asserts a scheduled
// phase transition is traced as its own root span - it runs on a detached
// goroutine, so it cannot be a child of whatever triggered it - and records
// the transition as an event the way the enforcement engine's own lifecycle
// changes do.
func TestSchedulePhaseTransition_EmitsSpanAndPhaseEvent(t *testing.T) {
	rec := recordSpans(t)

	sl := newTestLearner()
	startContainer(t, sl, "c1")

	// Call the scheduler directly with no delay rather than waiting out
	// StartLearning's real 5 second bootstrap timer.
	sl.schedulePhaseTransition("c1", PhaseRuntime, 0)

	span, ok := spansByName(rec)[observability.SpanSyscallLearnerPhase]
	if !ok {
		t.Fatalf("no %s span; got %v", observability.SpanSyscallLearnerPhase, rec.Ended())
	}
	if span.Parent().SpanID().IsValid() {
		t.Fatalf("expected a root span for the detached phase-transition goroutine, got a child of %s", span.Parent().SpanID())
	}
	if got := spanAttrs(span)[string(observability.AttrContainerID)]; got != "c1" {
		t.Fatalf("container id attribute = %q, want c1", got)
	}
	if got := spanAttrs(span)[string(observability.AttrPhaseTo)]; got != string(PhaseRuntime) {
		t.Fatalf("phase.to attribute = %q, want %q", got, PhaseRuntime)
	}

	events := span.Events()
	if len(events) != 1 || events[0].Name != observability.EventPhaseTransition {
		t.Fatalf("expected one %s event, got %v", observability.EventPhaseTransition, events)
	}
	foundFrom, foundTo := false, false
	for _, a := range events[0].Attributes {
		switch string(a.Key) {
		case string(observability.AttrPhaseFrom):
			if a.Value.AsString() != string(PhaseInitializing) {
				t.Fatalf("phase.from = %q, want %q", a.Value.AsString(), PhaseInitializing)
			}
			foundFrom = true
		case string(observability.AttrPhaseTo):
			if a.Value.AsString() != string(PhaseRuntime) {
				t.Fatalf("phase.to = %q, want %q", a.Value.AsString(), PhaseRuntime)
			}
			foundTo = true
		}
	}
	if !foundFrom || !foundTo {
		t.Fatalf("phase transition event missing from/to attributes: %v", events[0].Attributes)
	}
}
