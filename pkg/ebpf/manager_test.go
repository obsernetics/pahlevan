package ebpf

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewManager(t *testing.T) {
	manager, err := NewManager()

	// Note: This might fail on systems without eBPF support
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}

	require.NoError(t, err)
	require.NotNil(t, manager)

	// Check that basic fields are initialized
	assert.NotNil(t, manager.stopCh)
	assert.Len(t, manager.counters, len(eventKinds))
	for _, k := range eventKinds {
		assert.NotNil(t, manager.counters[k].events, k)
		assert.NotNil(t, manager.counters[k].denials, k)
		assert.NotNil(t, manager.counters[k].decodeErrors, k)
	}
	assert.NotNil(t, manager.capabilities)
	assert.NotNil(t, manager.capabilityChecker)

	// Clean up
	manager.Close()
}

func TestManager_GetCapabilities(t *testing.T) {
	manager, err := NewManager()
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}
	defer manager.Close()

	caps := manager.GetCapabilities()
	require.NotNil(t, caps)
	assert.NotEmpty(t, caps.KernelVersion)
}

func TestManager_CheckCapabilities(t *testing.T) {
	manager, err := NewManager()
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}
	defer manager.Close()

	caps, err := manager.CheckCapabilities()
	require.NoError(t, err)
	require.NotNil(t, caps)
	assert.NotEmpty(t, caps.KernelVersion)
}

func TestManager_AddEventHandler(t *testing.T) {
	manager, err := NewManager()
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}
	defer manager.Close()

	// Create a mock event handler
	handler := &mockEventHandler{}

	// Add the handler
	manager.AddEventHandler(handler)

	// Verify it was added (we can't directly access the slice, but we can test it doesn't panic)
	assert.NotPanics(t, func() {
		manager.AddEventHandler(handler)
	})
}

func TestManager_StartStop(t *testing.T) {
	manager, err := NewManager()
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}
	defer manager.Close()

	// Test starting without loaded programs should fail
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	err = manager.Start(ctx)
	// This should fail because we haven't loaded programs
	assert.Error(t, err)

	// Test stopping when not running
	assert.NotPanics(t, func() {
		manager.Stop()
	})
}

// TestManager_StartFailureAllowsRetry guards against Start leaving the
// manager permanently marked as running after AttachPrograms fails. Before
// the fix, a failed Start never reset the flag, so every later Start call -
// even one made by a caller's own retry loop - returned "manager is already
// running" instead of attempting to attach again, with nothing actually
// running to show for it.
func TestManager_StartFailureAllowsRetry(t *testing.T) {
	manager, err := NewManager()
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}
	defer manager.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// No programs loaded, so AttachPrograms fails inside Start.
	err = manager.Start(ctx)
	require.Error(t, err)

	manager.mu.RLock()
	running := manager.running
	manager.mu.RUnlock()
	assert.False(t, running, "a failed Start must not leave the manager marked as running")

	// A caller retrying Start must get the same attach failure again, not
	// "manager is already running".
	err = manager.Start(ctx)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "already running")
}

func TestManager_UpdatePolicies(t *testing.T) {
	manager, err := NewManager()
	if err != nil {
		t.Skipf("Skipping test - system doesn't support eBPF: %v", err)
	}
	defer manager.Close()

	containerID := "test-container"

	// Test updating container policy without loaded collection
	containerPolicy := &ContainerPolicy{
		AllowedSyscalls:  map[uint64]bool{1: true, 2: true},
		LastUpdate:       time.Now(),
		LearningWindowMs: 5000,
		EnforcementMode:  1,
		SelfHealing:      true,
	}

	err = manager.UpdateContainerPolicy(containerID, containerPolicy)
	assert.Error(t, err, "Should fail when syscall collection not loaded")
}

// Mock event handler for testing
type mockEventHandler struct {
	syscallEvents []*SyscallEvent
	networkEvents []*NetworkEvent
	fileEvents    []*FileEvent
}

func (m *mockEventHandler) HandleSyscallEvent(event *SyscallEvent) error {
	m.syscallEvents = append(m.syscallEvents, event)
	return nil
}

func (m *mockEventHandler) HandleNetworkEvent(event *NetworkEvent) error {
	m.networkEvents = append(m.networkEvents, event)
	return nil
}

func (m *mockEventHandler) HandleFileEvent(event *FileEvent) error {
	m.fileEvents = append(m.fileEvents, event)
	return nil
}

func (m *mockEventHandler) HandleProcessEvent(event *ProcessEvent) error {
	return nil
}

func (m *mockEventHandler) HandleCapabilityEvent(event *CapabilityEvent) error {
	return nil
}

func TestEventStructures(t *testing.T) {
	// Test SyscallEvent
	syscallEvent := &SyscallEvent{
		PID:         1234,
		TGID:        1234,
		UID:         1000,
		GID:         1000,
		SyscallNr:   1,
		Timestamp:   uint64(time.Now().UnixNano()),
		Comm:        "test-process",
		ContainerID: "test-container",
		Phase:       1,
		Action:      0,
	}
	assert.Equal(t, uint32(1234), syscallEvent.PID)
	assert.Equal(t, "test-process", syscallEvent.Comm)

	// Test NetworkEvent
	networkEvent := &NetworkEvent{
		PID:         1234,
		TGID:        1234,
		SrcIP:       0x7f000001, // 127.0.0.1
		DstIP:       0x08080808, // 8.8.8.8
		SrcPort:     12345,
		DstPort:     80,
		Protocol:    6, // TCP
		Direction:   1, // Outgoing
		Action:      0, // Allow
		Timestamp:   uint64(time.Now().UnixNano()),
		ContainerID: "test-container",
	}
	assert.Equal(t, uint16(80), networkEvent.DstPort)
	assert.Equal(t, uint8(6), networkEvent.Protocol)

	// Test FileEvent
	fileEvent := &FileEvent{
		PID:         1234,
		TGID:        1234,
		UID:         1000,
		GID:         1000,
		Timestamp:   uint64(time.Now().UnixNano()),
		SyscallNr:   2, // open
		Flags:       0,
		Mode:        0644,
		Action:      0,
		Comm:        "test-process",
		ContainerID: "test-container",
		Path:        "/tmp/test-file",
	}
	assert.Equal(t, "/tmp/test-file", fileEvent.Path)
	assert.Equal(t, uint32(2), fileEvent.SyscallNr)
}

func TestPolicyStructures(t *testing.T) {
	// Test ContainerPolicy
	containerPolicy := &ContainerPolicy{
		AllowedSyscalls:  map[uint64]bool{1: true, 2: true, 3: false},
		LastUpdate:       time.Now(),
		LearningWindowMs: 5000,
		EnforcementMode:  1,
		SelfHealing:      true,
	}
	assert.True(t, containerPolicy.AllowedSyscalls[1])
	assert.False(t, containerPolicy.AllowedSyscalls[3])
	assert.True(t, containerPolicy.SelfHealing)
}

// TestManager_StopWaitsForEventLoopsBeforeReturning guards the invariant
// Stop() now provides: it does not return until every goroutine Start spawned
// has actually observed stopCh closing and exited. Before this, Stop closed
// the channel and returned immediately, with no guarantee a loop had reacted
// yet - harmless on process exit, but a race the moment anything, including a
// later Start, touched manager state Stop was still tearing down or fields
// those loops still read.
func TestManager_StopWaitsForEventLoopsBeforeReturning(t *testing.T) {
	m := &Manager{
		stopCh:  make(chan struct{}),
		running: true,
	}

	started := make(chan struct{})
	exited := make(chan struct{})
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer close(exited)
		close(started)
		<-m.stopCh
		// Simulate a loop that takes a moment to wind down after noticing
		// the stop signal, so a Stop that did not actually wait would very
		// likely win the race and return first.
		time.Sleep(20 * time.Millisecond)
	}()
	<-started

	m.Stop()

	select {
	case <-exited:
		// Good: the goroutine had already finished by the time Stop returned.
	default:
		t.Fatal("Stop returned before the event-loop goroutine it spawned via Start had exited")
	}
}

// TestManager_StartAlwaysGivesAFreshStopChannel guards against the restart
// bug this Start/Stop pair used to have: stopCh was created once, in
// NewManager, and never recreated. A Stop() closed it; a later Start() on the
// same Manager reused that already-closed channel for the event loops it
// spawned, so every one of them saw stopCh as already signalled on its very
// first check and returned immediately. Start reported success, but nothing
// it started ever processed anything - silently, since nothing about the
// returned error said so.
//
// Start() now makes a fresh stopCh on every call, including one that goes on
// to fail at AttachPrograms, so no code path can hand a later successful
// Start a channel some earlier Stop already closed.
func TestManager_StartAlwaysGivesAFreshStopChannel(t *testing.T) {
	m := &Manager{
		stopCh: make(chan struct{}),
	}
	close(m.stopCh) // as if an earlier Stop() already ran
	m.running = false
	oldCh := m.stopCh

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// No syscall collection is loaded, so AttachPrograms fails and Start
	// returns an error - but it must still have replaced stopCh first.
	err := m.Start(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to attach programs")

	m.mu.RLock()
	newCh := m.stopCh
	m.mu.RUnlock()

	assert.NotEqual(t, oldCh, newCh, "Start must replace stopCh with a new channel, not reuse the old one")

	select {
	case <-newCh:
		t.Fatal("the stopCh Start installs must not already be closed")
	default:
		// Good: a fresh channel, not yet signalled.
	}

	// A loop started against this fresh channel must not see it as already
	// stopped - the exact failure mode the bug produced.
	select {
	case <-newCh:
		t.Fatal("a loop reading the fresh stopCh must not exit immediately")
	default:
	}
}
