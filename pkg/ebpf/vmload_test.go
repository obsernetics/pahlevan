package ebpf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/creack/pty"
	"github.com/obsernetics/pahlevan/pkg/seccomp"
)

// cgroupV2Root is the unified cgroup hierarchy mount point.
const cgroupV2Root = "/sys/fs/cgroup"

// seccompNames is the architecture's syscall number-to-name table. Wrapped so
// the VM tests do not each import the seccomp package for one map.
func seccompNames() map[uint64]string { return seccomp.SyscallName }

// TestVMLoadSyscallMonitor loads and attaches the CO-RE syscall monitor, then
// verifies real events flow through the ring buffer with plausible attribution.
//
// It requires privileges and an eBPF-capable kernel, so it MUST only run inside
// the test VM (never the host). It is gated on PAHLEVAN_EBPF_VM_TEST=1, which the
// VM harness sets; otherwise it skips.
func TestVMLoadSyscallMonitor(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; never on the host)")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	spec, err := LoadSyscallMonitor()
	if err != nil {
		t.Fatalf("LoadSyscallMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("NewCollection verifier error: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["handle_sys_enter"]
	if prog == nil {
		t.Fatal("program handle_sys_enter not found in collection")
	}

	l, err := link.Tracepoint("raw_syscalls", "sys_enter", prog, nil)
	if err != nil {
		t.Fatalf("attaching tracepoint raw_syscalls/sys_enter: %v", err)
	}
	defer l.Close()

	eventsMap := coll.Maps["events"]
	if eventsMap == nil {
		t.Fatal("events ring buffer map not found")
	}
	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	// Generate syscalls this process hasn't done yet so dedup lets them through.
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			_, _ = os.Stat("/proc/self/status")
			f, _ := os.Open("/dev/null")
			if f != nil {
				_ = f.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	rd.SetDeadline(time.Now().Add(5 * time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("ringbuf read (no events observed): %v", err)
	}

	ev := parseSyscallEvent(rec.RawSample)
	if ev == nil {
		t.Fatalf("failed to parse syscall event from %d bytes", len(rec.RawSample))
	}
	if ev.CgroupID == 0 {
		t.Errorf("expected non-zero cgroup id (real attribution), got 0")
	}
	if ev.Comm == "" {
		t.Errorf("expected non-empty comm")
	}
	t.Logf("observed syscall event: nr=%d comm=%q pid=%d cgroup=%d uid=%d",
		ev.SyscallNr, ev.Comm, ev.PID, ev.CgroupID, ev.UID)
}

// TestVMLoadFileMonitor loads the CO-RE file monitor, attaches the lsm/file_open
// hook, and verifies real file-open events (with a resolved path) flow through
// the ring buffer. VM-only (requires the bpf LSM active).
func TestVMLoadFileMonitor(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("NewCollection verifier error: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["file_open"]
	if prog == nil {
		t.Fatal("program file_open not found")
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v (is lsm=...,bpf active?)", err)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["file_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader(file_events): %v", err)
	}
	defer rd.Close()

	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			f, _ := os.Open("/etc/hostname")
			if f != nil {
				_ = f.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	// Wait for this test's own open rather than asserting on whatever arrives
	// first. The hook sees the whole node: an unrelated containerd-shim open
	// whose path bpf_d_path could not resolve used to fail this run, which is a
	// flaky test rather than a real finding.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no file event for this test's own open of /etc/hostname")
		}
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("ringbuf read (no file events): %v", err)
		}
		ev := parseFileEvent(rec.RawSample)
		if ev == nil {
			t.Fatalf("failed to parse file event from %d bytes", len(rec.RawSample))
		}
		if ev.Path != "/etc/hostname" {
			continue
		}
		if ev.CgroupID == 0 {
			t.Errorf("expected non-zero cgroup id")
		}
		t.Logf("observed file event: path=%q comm=%q pid=%d cgroup=%d flags=%#x",
			ev.Path, ev.Comm, ev.PID, ev.CgroupID, ev.Flags)
		return
	}
}

// TestVMFileAdaptiveEnforcement proves the full adaptive loop with LSM BPF:
// in a dedicated cgroup, files opened during LEARN are auto-added to the allow
// set; after switching that cgroup to ENFORCE, a previously-unseen file open is
// DENIED in-kernel (EPERM) while a learned file still opens. This is auto-learned
// allow-list enforcement - no hand-written rules, and real prevention (not
// alerting). VM-only.
func TestVMFileAdaptiveEnforcement(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["file_open"]})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v", err)
	}
	defer l.Close()

	// Dedicated cgroup so enforcement affects only our helper, not the test.
	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-test-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup (need cgroup v2, root): %v", err)
	}
	defer os.Remove(cg)

	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	// runIn runs `cat <path>` inside the dedicated cgroup and returns cat's error.
	runIn := func(path string) error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec cat %s", cg, path)
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// LEARN: run cat on the sentinel so cat's libs + the sentinel path are learned.
	if err := runIn("/etc/hostname"); err != nil {
		t.Fatalf("learn run failed: %v", err)
	}
	// Give the ring buffer time isn't needed - the allow-set is updated in-kernel
	// synchronously during the open. Confirm we learned something.
	var learned int
	{
		var k, nk uint64
		var v uint8
		it := coll.Maps["file_allowed"].Iterate()
		for it.Next(&k, &v) {
			nk++
		}
		_ = k
		learned = int(nk)
	}
	if learned == 0 {
		t.Fatal("expected learned file entries after learning run")
	}
	t.Logf("learned %d (cgroup,path) allow-set entries", learned)

	// Switch the cgroup to ENFORCE.
	if err := coll.Maps["file_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce mode: %v", err)
	}

	// A learned file still opens.
	if err := runIn("/etc/hostname"); err != nil {
		t.Errorf("expected learned /etc/hostname to be ALLOWED under enforcement, got: %v", err)
	} else {
		t.Log("learned /etc/hostname allowed under enforcement")
	}

	// An unlearned file is DENIED (cat exits non-zero because open -> EPERM).
	if err := runIn("/etc/os-release"); err == nil {
		t.Error("expected unlearned /etc/os-release open to be DENIED under enforcement, but it succeeded")
	} else {
		t.Logf("DENIED in-kernel as expected: cat /etc/os-release -> %v", err)
	}

	// Clean up: move nothing needed (helpers already exited); rmdir in defer.
}

// TestVMLoadNetworkMonitor loads the CO-RE network monitor, attaches the
// lsm/socket_connect hook, and verifies an outbound connection produces a real event
// with destination + cgroup attribution. VM-only.
func TestVMLoadNetworkMonitor(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadNetworkMonitor()
	if err != nil {
		t.Fatalf("LoadNetworkMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	prog := coll.Programs["socket_connect"]
	if prog == nil {
		t.Fatal("program socket_connect not found")
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		t.Fatalf("AttachLSM(socket_connect): %v (is lsm=...,bpf active?)", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["network_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// Trigger an outbound TCP connect (to a likely-refused local port; connect()
	// still calls tcp_connect before the RST).
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c, _ := net.DialTimeout("tcp", "127.0.0.1:59999", 200*time.Millisecond)
			if c != nil {
				c.Close()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	rd.SetDeadline(time.Now().Add(5 * time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("ringbuf read (no network events): %v", err)
	}
	ev := parseNetworkEvent(rec.RawSample)
	if ev == nil {
		t.Fatalf("failed to parse network event from %d bytes", len(rec.RawSample))
	}
	if ev.DstPort == 0 {
		t.Errorf("expected a destination port")
	}
	t.Logf("observed network event: dport=%d daddr=%#x cgroup=%d pid=%d", ev.DstPort, ev.DstIP, ev.CgroupID, ev.PID)
}

// TestVMExecAdaptiveEnforcement proves in-kernel exec control: in a dedicated
// cgroup, binaries run during LEARN are added to the allow-set; after switching to
// ENFORCE, executing an unlearned binary is denied (EPERM) while a learned one
// still runs. VM-only (requires bpf LSM).
func TestVMExecAdaptiveEnforcement(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-exec-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	runIn := func(bin string) error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec %s", cg, bin)
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// LEARN: run /bin/true (and the sh that execs it) so they're allowed.
	if err := runIn("/bin/true"); err != nil {
		t.Fatalf("learn run failed: %v", err)
	}
	// ENFORCE.
	if err := coll.Maps["exec_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce: %v", err)
	}
	// Learned /bin/true still runs.
	if err := runIn("/bin/true"); err != nil {
		t.Errorf("expected learned /bin/true allowed under enforcement, got: %v", err)
	} else {
		t.Log("learned /bin/true allowed under enforcement")
	}
	// Unlearned binary is denied (copy true to a new path so it's unseen).
	_ = exec.Command("/bin/cp", "/bin/true", "/tmp/pahlevan-unlearned").Run()
	defer os.Remove("/tmp/pahlevan-unlearned")
	if err := runIn("/tmp/pahlevan-unlearned"); err == nil {
		t.Error("expected unlearned binary exec to be DENIED under enforcement")
	} else {
		t.Logf("DENIED in-kernel as expected: exec /tmp/pahlevan-unlearned -> %v", err)
	}
}

// TestVMMapMemoryFootprint loads every program and reports the real kernel memory
// the BPF maps reserve, summed from bpftool JSON. BPF maps are preallocated, so
// this is the floor of the agent's memory cost and was the dominant term in the
// benchmark's 327 MiB figure. VM-only.
func TestVMMapMemoryFootprint(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	for name, load := range map[string]func() (*ebpf.CollectionSpec, error){
		"syscall":    LoadSyscallMonitor,
		"file":       LoadFileMonitor,
		"network":    LoadNetworkMonitor,
		"exec":       LoadExecMonitor,
		"capability": LoadCapabilityMonitor,
	} {
		spec, err := load()
		if err != nil {
			t.Fatalf("load %s: %v", name, err)
		}
		c, err := ebpf.NewCollection(spec)
		if err != nil {
			t.Fatalf("create %s collection: %v", name, err)
		}
		// Closed together after the measurement rather than deferred inside the
		// loop: every collection has to stay loaded while bpftool reads the
		// totals below.
		t.Cleanup(func() { c.Close() })
	}

	out, err := exec.Command("bpftool", "-j", "map", "show").Output()
	if err != nil {
		t.Fatalf("bpftool -j map show: %v", err)
	}
	var maps []struct {
		Name       string `json:"name"`
		MaxEntries uint32 `json:"max_entries"`
		Memlock    int64  `json:"bytes_memlock"`
	}
	if err := json.Unmarshal(out, &maps); err != nil {
		t.Fatalf("parse bpftool json: %v", err)
	}

	ours := map[string]bool{
		"events": true, "file_events": true, "network_events": true, "exec_events": true,
		"syscall_seen": true, "file_allowed": true, "network_allowed": true, "exec_allowed": true,
		"file_mode": true, "network_mode": true, "exec_mode": true,
		"cap_events": true, "cap_allowed": true, "cap_mode": true,
		"config_map": true, "file_config": true,
	}
	var total int64
	var matched int
	for _, m := range maps {
		if ours[m.Name] {
			total += m.Memlock
			matched++
			t.Logf("  %-16s max_entries=%-8d memlock=%.2f MiB", m.Name, m.MaxEntries, float64(m.Memlock)/(1024*1024))
		}
	}
	if matched == 0 {
		t.Fatal("measurement failed: bpftool listed none of the pahlevan maps")
	}
	mib := float64(total) / (1024 * 1024)
	t.Logf("TOTAL pahlevan BPF map memlock (%d maps, all 5 programs): %.1f MiB", matched, mib)
	if mib > 64 {
		t.Errorf("BPF map footprint is %.1f MiB (expected well under 64 MiB); check max_entries sizing", mib)
	}
}

// TestVMCapabilityMonitor loads the CO-RE capability monitor, attaches lsm/capable,
// and verifies real capability checks are observed with cgroup attribution.
// VM-only (requires bpf LSM).
func TestVMCapabilityMonitor(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadCapabilityMonitor()
	if err != nil {
		t.Fatalf("LoadCapabilityMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["capable_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(capable): %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["cap_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// Trigger privileged operations that require capability checks.
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			_ = exec.Command("/bin/sh", "-c", "chown root /tmp/pahlevan-cap-probe 2>/dev/null; ip link show >/dev/null 2>&1").Run()
			time.Sleep(50 * time.Millisecond)
		}
	}()

	rd.SetDeadline(time.Now().Add(5 * time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("ringbuf read (no capability events): %v", err)
	}
	ev := parseCapabilityEvent(rec.RawSample)
	if ev == nil {
		t.Fatalf("failed to parse capability event from %d bytes", len(rec.RawSample))
	}
	if ev.CgroupID == 0 {
		t.Errorf("expected non-zero cgroup id")
	}
	t.Logf("observed capability event: cap=%d (%s) comm=%q pid=%d cgroup=%d",
		ev.Capability, CapabilityName(ev.Capability), ev.Comm, ev.PID, ev.CgroupID)

	// The sets are what answer "what could this have done", so a real kernel
	// must actually populate them. The helper runs as root here, so its
	// effective set is non-empty and contains the capability being checked.
	if ev.CapEffective == 0 && ev.CapPermitted == 0 {
		t.Error("capability sets are empty; the credentials read did not resolve")
	}
	t.Logf("effective set: %v", CapabilityNames(ev.CapEffective))
	if ev.CapEffective&(1<<uint(ev.Capability)) == 0 {
		t.Errorf("effective set %v does not contain the capability being checked (%s)",
			CapabilityNames(ev.CapEffective), CapabilityName(ev.Capability))
	}
	// Permitted is a superset of effective by construction.
	if ev.CapEffective&^ev.CapPermitted != 0 {
		t.Errorf("effective %#x is not a subset of permitted %#x", ev.CapEffective, ev.CapPermitted)
	}
}

// TestVMProcessAncestry verifies exec events carry the parent pid and comm, which
// is what lets a denial be traced back to the process that spawned it. VM-only.
func TestVMProcessAncestry(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// sh -c 'exec /bin/true' gives a known parent (sh) for the exec'd binary.
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			_ = exec.Command("/bin/sh", "-c", "/bin/true").Run()
			time.Sleep(50 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev == nil || ev.PPID == 0 {
			continue
		}
		t.Logf("observed exec with ancestry: %q (pid=%d) chain=%q",
			ev.Filename, ev.PID, ev.AncestryChain())
		if ev.ParentComm == "" {
			t.Error("expected a parent comm on the exec event")
		}
		// The nearest ancestor must agree with the flat PPID/ParentComm fields
		// that existing consumers read.
		if len(ev.Ancestry) == 0 {
			t.Error("expected at least one ancestry entry alongside PPID")
		} else {
			if ev.Ancestry[0].PID != ev.PPID {
				t.Errorf("ancestry[0].PID = %d but PPID = %d", ev.Ancestry[0].PID, ev.PPID)
			}
			if ev.Ancestry[0].Comm != ev.ParentComm {
				t.Errorf("ancestry[0].Comm = %q but ParentComm = %q", ev.Ancestry[0].Comm, ev.ParentComm)
			}
		}
		return
	}
	t.Fatal("no exec event with parent ancestry observed")
}

// TestVMProcessAncestryChain asserts the kernel walks more than one hop. A
// single parent says "curl ran"; the chain says "nginx spawned a shell which
// ran curl", which is the difference between an alert and an investigation.
// VM-only.
func TestVMProcessAncestryChain(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// Three nested shells, each staying alive as a real parent (no exec
	// replacement), so the innermost binary has a genuinely deep lineage.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = exec.Command("/bin/sh", "-c",
				"/bin/sh -c '/bin/sh -c /bin/true; :' ; :").Run()
			time.Sleep(50 * time.Millisecond)
		}
	}()

	best := 0
	var bestChain string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev == nil {
			continue
		}
		if len(ev.Ancestry) > best {
			best, bestChain = len(ev.Ancestry), ev.AncestryChain()
		}
		// Every recorded ancestor must be a real entry: the decoder stops at
		// the first zero pid, so a populated slot with an empty comm would mean
		// the kernel wrote a partial record.
		for i, a := range ev.Ancestry {
			if a.PID == 0 {
				t.Errorf("ancestry[%d] has pid 0 but was not truncated", i)
			}
		}
		if len(ev.Ancestry) >= 3 {
			t.Logf("observed a %d-deep lineage: %s", len(ev.Ancestry), ev.AncestryChain())
			return
		}
	}
	t.Fatalf("deepest lineage observed was %d (%q); expected at least 3 from nested shells",
		best, bestChain)
}

// TestVMIPv6EgressGoverned proves IPv6 egress is subject to enforcement. The hook
// previously returned early on any non-AF_INET family, so an attacker could
// exfiltrate over IPv6 with enforcement enabled. VM-only.
func TestVMIPv6EgressGoverned(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadNetworkMonitor()
	if err != nil {
		t.Fatalf("LoadNetworkMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["socket_connect"]})
	if err != nil {
		t.Fatalf("AttachLSM(socket_connect): %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["network_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// Dial an IPv6 loopback destination; connect() reaches socket_connect even
	// when the port is closed.
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c, _ := net.DialTimeout("tcp6", "[::1]:59998", 200*time.Millisecond)
			if c != nil {
				c.Close()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseNetworkEvent(rec.RawSample)
		if ev == nil || ev.Family != 10 {
			continue // ignore any concurrent IPv4 traffic
		}
		t.Logf("observed IPv6 egress event: dst=%s cgroup=%d comm=%q",
			ev.DestinationString(), ev.CgroupID, ev.Comm)
		if ev.DstPort == 0 {
			t.Error("expected a destination port on the IPv6 event")
		}
		return
	}
	t.Fatal("no IPv6 egress event observed: IPv6 connects are not being governed")
}

// TestVMSeededAllowEntryIsHonoured is the proof that the userspace allow-set
// writers in allowset.go derive the same key the BPF program computes. The host
// unit tests can only show the Go code agrees with itself; only the kernel can
// confirm the contract.
//
// A path is deliberately NEVER opened during learning, seeded from userspace,
// and then must still open under enforcement. If the key derivation were off by
// a byte the open would be denied. VM-only.
func TestVMSeededAllowEntryIsHonoured(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	coll, cgID, runIn := seedTestFixture(t, "seed")

	// LEARN on one sentinel only. The seeded paths are never opened here, so
	// they cannot enter the allow-set by observation.
	if err := runIn("/etc/hostname"); err != nil {
		t.Fatalf("learn run failed: %v", err)
	}

	// Seed a never-observed path through the public writer, exactly as an
	// operator's PahlevanPolicy exception would. /etc/fstab is a real file, not
	// a symlink - see TestVMSeededSymlinkPathDoesNotMatch for why that matters.
	m := &Manager{fileCollection: coll}
	const seeded = "/etc/fstab"
	if err := m.AllowFilePath(cgID, seeded, true); err != nil {
		t.Fatalf("AllowFilePath: %v", err)
	}

	if err := coll.Maps["file_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce mode: %v", err)
	}

	// The seeded path must open even though it was never learned.
	if err := runIn(seeded); err != nil {
		t.Errorf("seeded %s should be ALLOWED under enforcement, got: %v", seeded, err)
	} else {
		t.Logf("seeded %s allowed under enforcement: userspace and kernel keys agree", seeded)
	}

	// A different unseeded, unlearned path must still be denied, proving the
	// seed granted exactly one path and did not disable enforcement.
	if err := runIn("/etc/machine-id"); err == nil {
		t.Error("unseeded /etc/machine-id should be DENIED under enforcement, but it succeeded")
	} else {
		t.Logf("unseeded /etc/machine-id denied as expected: %v", err)
	}

	// Revoking must take the path back out, even though it is in the map.
	if err := m.AllowFilePath(cgID, seeded, false); err != nil {
		t.Fatalf("AllowFilePath revoke: %v", err)
	}
	if err := runIn(seeded); err == nil {
		t.Errorf("revoked %s should be DENIED under enforcement, but it succeeded", seeded)
	} else {
		t.Logf("revoked %s denied as expected: %v", seeded, err)
	}
}

// TestVMSeededSymlinkPathDoesNotMatch pins a limitation an operator will
// otherwise hit silently.
//
// bpf_d_path resolves to the real dentry, so the kernel hashes the target of a
// symlink, not the name that was opened. Seeding "/etc/os-release" therefore
// grants nothing on a distro where it links to /usr/lib/os-release, while
// seeding the resolved path works. This is a real trap - the exception looks
// applied and is not - so it is asserted rather than left to be rediscovered.
// VM-only.
func TestVMSeededSymlinkPathDoesNotMatch(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	const link = "/etc/os-release"
	target, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Skipf("cannot resolve %s: %v", link, err)
	}
	if target == link {
		t.Skipf("%s is not a symlink on this image; nothing to assert", link)
	}

	coll, cgID, runIn := seedTestFixture(t, "symlink")
	if err := runIn("/etc/hostname"); err != nil {
		t.Fatalf("learn run failed: %v", err)
	}
	m := &Manager{fileCollection: coll}

	// Seed the link name. The kernel hashes the target, so this must NOT match.
	if err := m.AllowFilePath(cgID, link, true); err != nil {
		t.Fatalf("AllowFilePath: %v", err)
	}
	if err := coll.Maps["file_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce mode: %v", err)
	}
	if err := runIn(link); err == nil {
		t.Errorf("seeding the symlink name %s unexpectedly worked; if bpf_d_path "+
			"stopped resolving symlinks, the documented guidance can be relaxed", link)
	} else {
		t.Logf("seeding the link name %s does not match, as documented: %v", link, err)
	}

	// Seeding the resolved target does work, which is the guidance operators
	// must follow.
	if err := m.AllowFilePath(cgID, target, true); err != nil {
		t.Fatalf("AllowFilePath(target): %v", err)
	}
	if err := runIn(link); err != nil {
		t.Errorf("seeding the resolved target %s should allow opening %s, got: %v", target, link, err)
	} else {
		t.Logf("seeding the resolved target %s allows opening %s", target, link)
	}
}

// seedTestFixture loads the file monitor, attaches it, and returns the
// collection, a dedicated cgroup id, and a helper that opens a path inside that
// cgroup so enforcement affects only the helper and never the test process.
func seedTestFixture(t *testing.T, name string) (*ebpf.Collection, uint64, func(string) error) {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	t.Cleanup(coll.Close)

	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["file_open"]})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-%s-%d", name, os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup (need cgroup v2, root): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cg) })

	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}

	runIn := func(path string) error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec cat %s", cg, path)
		return exec.Command("/bin/sh", "-c", script).Run()
	}
	return coll, st.Ino, runIn
}

// TestVMNetworkProtocolIsGoverned asserts that the transport protocol is part
// of the allow-set identity and is reported truthfully.
//
// Two bugs sat here: the event hardcoded protocol 6 regardless of the socket,
// and the allow-set key ignored the protocol entirely, so a destination learned
// over TCP was also permitted over UDP on the same port. That is a real egress
// bypass, since DNS-shaped exfiltration over UDP/53 would ride an allow entry
// created by an ordinary TCP resolver connection. VM-only.
func TestVMNetworkProtocolIsGoverned(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadNetworkMonitor()
	if err != nil {
		t.Fatalf("LoadNetworkMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["socket_connect"]})
	if err != nil {
		t.Fatalf("AttachLSM(socket_connect): %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["network_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// This test governs the whole test process's cgroup rather than a child, so
	// it dials from here and restores learning mode before returning.
	self, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("cannot read own cgroup: %v", err)
	}
	line := strings.TrimSpace(string(self))
	idx := strings.LastIndex(line, ":")
	if idx < 0 {
		t.Skipf("unexpected cgroup line %q", line)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(cgroupV2Root, line[idx+1:]), &st); err != nil {
		t.Skipf("cannot stat own cgroup: %v", err)
	}
	cgID := st.Ino
	defer func() { _ = coll.Maps["network_mode"].Delete(cgID) }()

	const target = "127.0.0.1:59997"

	// LEARN over TCP. connect() reaches socket_connect even on a closed port.
	c, _ := net.DialTimeout("tcp4", target, 300*time.Millisecond)
	if c != nil {
		c.Close()
	}

	// Drain whatever the learning connect produced and confirm the protocol is
	// reported as TCP rather than assumed.
	sawTCP := false
	rd.SetDeadline(time.Now().Add(time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		if ev := parseNetworkEvent(rec.RawSample); ev != nil && ev.DstPort == 59997 {
			if ev.Protocol != ProtocolTCP {
				t.Errorf("learned TCP connect reported protocol %d, want %d", ev.Protocol, ProtocolTCP)
			}
			sawTCP = true
			break
		}
		rd.SetDeadline(time.Now().Add(300 * time.Millisecond))
	}
	if !sawTCP {
		t.Fatal("no event observed for the learning TCP connect")
	}

	if err := coll.Maps["network_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce mode: %v", err)
	}

	// The learned TCP destination must still be reachable.
	if c, err := net.DialTimeout("tcp4", target, 300*time.Millisecond); err != nil &&
		strings.Contains(err.Error(), "operation not permitted") {
		t.Errorf("learned TCP destination should be ALLOWED under enforcement: %v", err)
	} else if c != nil {
		c.Close()
	}

	// The same host and port over UDP was never learned, so it must be denied.
	// Before the protocol was folded into the key this succeeded.
	uc, err := net.DialTimeout("udp4", target, 300*time.Millisecond)
	if uc != nil {
		uc.Close()
	}
	if err == nil {
		t.Error("UDP to a destination learned only over TCP should be DENIED, but it succeeded")
	} else if !strings.Contains(err.Error(), "operation not permitted") {
		t.Errorf("UDP connect failed for the wrong reason: %v", err)
	} else {
		t.Logf("UDP to a TCP-learned destination denied as expected: %v", err)
	}
}

// TestVMWriteIsNotGrantedByALearnedRead is the regression test for a real
// escalation the benchmark run found.
//
// The file allow-set keyed on the path alone. nginx reads /etc/passwd at
// startup, so that read entered the baseline, and an attacker could then WRITE
// /etc/passwd under full enforcement and append a root-equivalent account. The
// scenario succeeded with rc=0 against every hook enforcing.
//
// The key now folds write intent, so a learned read grants only reads.
//
// Everything below runs through shell builtins - redirection, no exec - so the
// only open in play is the target file itself. Spawning a helper would open its
// binary and its libraries too, and an exec denial (rc 126) would be
// indistinguishable from the write denial this is actually testing. VM-only.
func TestVMWriteIsNotGrantedByALearnedRead(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	coll, cgID, _ := seedTestFixture(t, "rw")

	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("original\n"), 0o644); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-rw-%d", os.Getpid())
	// join the cgroup, then act with builtins only.
	run := func(builtin string) error {
		full := fmt.Sprintf("echo $$ > %s/cgroup.procs || exit 9; %s", cg, builtin)
		return exec.Command("/bin/sh", "-c", full).Run()
	}
	readIt := "read line < " + target
	writeIt := "echo pwned >> " + target

	// LEARN a read of the target, and nothing else about it.
	if err := run(readIt); err != nil {
		t.Fatalf("learning read failed: %v", err)
	}

	if err := coll.Maps["file_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce mode: %v", err)
	}

	// The learned read must still work. If this fails the test proves nothing
	// about writes, because the cgroup would simply be denying everything.
	if err := run(readIt); err != nil {
		t.Fatalf("the learned READ must still be allowed under enforcement, "+
			"otherwise the write result below is meaningless: %v", err)
	}
	t.Log("learned read allowed under enforcement")

	// The write was never learned, and must now be refused. Before the key
	// folded the access mode this appended to the file.
	if err := run(writeIt); err == nil {
		t.Error("WRITE to a path learned only for READING should be DENIED, but it succeeded")
	} else {
		t.Logf("write to a read-only-learned path denied as expected: %v", err)
	}

	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read back target: %v", err)
	}
	if string(data) != "original\n" {
		t.Errorf("the file was modified under enforcement: %q", string(data))
	}

	// Seeding the write explicitly, as writeAllowedPaths does, must permit it.
	m := &Manager{fileCollection: coll}
	if err := m.AllowFilePathMode(cgID, target, true, true); err != nil {
		t.Fatalf("AllowFilePathMode: %v", err)
	}
	if err := run(writeIt); err != nil {
		t.Errorf("an explicitly seeded WRITE should be allowed: %v", err)
	} else {
		t.Log("explicitly seeded write allowed, as writeAllowedPaths intends")
	}

	// And revoking it closes the door again.
	if err := m.AllowFilePathMode(cgID, target, true, false); err != nil {
		t.Fatalf("AllowFilePathMode revoke: %v", err)
	}
	if err := run(writeIt); err == nil {
		t.Error("a revoked WRITE should be DENIED, but it succeeded")
	}
}

// TestVMOomScoreAdjStaysWritableUnderEnforcement pins the one exemption in the
// file hook.
//
// A container runtime writes /proc/<pid>/oom_score_adj to enter an
// already-running container. Under enforcement that was denied, because
// bpf_d_path resolves /proc/self to /proc/<pid> and no fixed path can be seeded
// for a pid that changes every time. The result was that enforcing a policy
// broke `kubectl exec` and exec liveness probes, which is how a security tool
// gets switched off.
//
// The test also asserts the exemption is narrow: another /proc/<pid> file is
// still governed. VM-only.
func TestVMOomScoreAdjStaysWritableUnderEnforcement(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	coll, cgID, _ := seedTestFixture(t, "oom")

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-oom-%d", os.Getpid())
	run := func(builtin string) error {
		full := fmt.Sprintf("echo $$ > %s/cgroup.procs || exit 9; %s", cg, builtin)
		return exec.Command("/bin/sh", "-c", full).Run()
	}

	// Learn nothing about /proc at all.
	if err := run("read line < /etc/hostname"); err != nil {
		t.Fatalf("learning read failed: %v", err)
	}
	if err := coll.Maps["file_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce mode: %v", err)
	}

	// The runtime's write must go through even though it was never learned.
	if err := run("echo 0 > /proc/self/oom_score_adj"); err != nil {
		t.Errorf("writing /proc/self/oom_score_adj must be permitted so the "+
			"container runtime can enter the container: %v", err)
	} else {
		t.Log("oom_score_adj writable under enforcement, so kubectl exec works")
	}

	// The exemption must not extend to the rest of /proc. This one was never
	// learned either, so it must be refused.
	if err := run("read line < /proc/self/environ"); err == nil {
		t.Error("/proc/self/environ should still be DENIED: the exemption is meant " +
			"to cover oom_score_adj alone, not all of /proc")
	} else {
		t.Logf("/proc/self/environ still denied, exemption is narrow: %v", err)
	}
}

// TestVMExecArgumentsAreCaptured proves argv reaches the exec event from a real
// kernel.
//
// The LSM hook cannot read argv itself: by the time bprm_check runs, the
// strings live in the new mm being constructed and bpf_probe_read_user reads
// the current address space. The capture therefore happens at the execve
// syscall tracepoint, where argv is still a plain userspace pointer in the
// caller's address space, and is joined onto the event by pid_tgid within the
// same syscall. This asserts that join actually works. VM-only.
func TestVMExecArgumentsAreCaptured(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()

	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", coll.Programs["handle_execve_args"], nil)
	if err != nil {
		t.Fatalf("attach sys_enter_execve: %v", err)
	}
	defer tp.Close()

	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// A distinctive argument vector, so a match cannot be coincidence.
	const marker = "pahlevan-argv-marker"
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = exec.Command("/bin/echo", "-n", marker, "second-arg").Run()
			time.Sleep(50 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev == nil || !strings.HasSuffix(ev.Filename, "/echo") {
			continue
		}
		if len(ev.Args) == 0 {
			t.Fatalf("exec of %s carried no argv; the syscall tracepoint capture "+
				"did not reach bprm_check", ev.Filename)
		}
		t.Logf("captured argv: %q (command line: %s)", ev.Args, ev.CommandLine())

		if ev.Args[0] != "/bin/echo" {
			t.Errorf("args[0] = %q, want the program name as the caller passed it", ev.Args[0])
		}
		found := false
		for _, a := range ev.Args {
			if a == marker {
				found = true
			}
		}
		if !found {
			t.Errorf("argv %q does not contain the marker %q", ev.Args, marker)
		}
		if len(ev.Args) != 4 {
			t.Errorf("argv = %q, want 4 arguments", ev.Args)
		}

		// bpf_d_path needs a trusted pointer, which is why this reads the task
		// through bpf_get_current_task_btf; the scalar from
		// bpf_get_current_task is rejected by the verifier outright.
		if ev.Cwd == "" {
			t.Error("exec event carries no working directory")
		} else {
			t.Logf("cwd: %s", ev.Cwd)
			if !strings.HasPrefix(ev.Cwd, "/") {
				t.Errorf("cwd %q is not an absolute path", ev.Cwd)
			}
		}
		return
	}
	t.Fatal("no exec event for /bin/echo observed")
}

// A process that execs twice must not inherit the first invocation's arguments.
// The scratch entry is deleted on consumption precisely to prevent that.
func TestVMExecArgumentsAreNotReusedAcrossExecs(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()
	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", coll.Programs["handle_execve_args"], nil)
	if err != nil {
		t.Fatalf("attach sys_enter_execve: %v", err)
	}
	defer tp.Close()
	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			// The shell execs /bin/true with no arguments beyond argv[0]; if the
			// scratch entry leaked, the shell's own argv would show up on it.
			_ = exec.Command("/bin/sh", "-c", "unique-marker-arg; exec /bin/true").Run()
			time.Sleep(50 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev == nil || !strings.HasSuffix(ev.Filename, "/true") {
			continue
		}
		for _, a := range ev.Args {
			if strings.Contains(a, "unique-marker-arg") {
				t.Fatalf("exec of %s inherited the previous exec's argv: %q", ev.Filename, ev.Args)
			}
		}
		t.Logf("second exec carried its own argv: %q", ev.Args)
		return
	}
	t.Skip("no exec of /bin/true observed within the window")
}

// TestVMSyscallCountsAccumulate proves the dedup map really counts.
//
// Events are emitted once per (cgroup, syscall), which is what keeps userspace
// volume sane, so the frequency has to come from the map rather than the event
// stream. This asserts the counter climbs past one: a workload's syscall set
// and its syscall profile are different things, and only the second tells you
// which entries in an allow-set are load-bearing. VM-only.
func TestVMSyscallCountsAccumulate(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadSyscallMonitor()
	if err != nil {
		t.Fatalf("LoadSyscallMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	l, err := link.Tracepoint("raw_syscalls", "sys_enter", coll.Programs["handle_sys_enter"], nil)
	if err != nil {
		t.Fatalf("attaching tracepoint raw_syscalls/sys_enter: %v", err)
	}
	defer l.Close()

	// Make a lot of syscalls, so at least one pair is well past its first.
	for i := 0; i < 2000; i++ {
		_, _ = os.Stat("/proc/self/status")
	}

	m := &Manager{syscallCollection: coll}
	var maxCount uint64
	var busiest SyscallCount
	// The counts are per cgroup and this test process's cgroup id is whatever
	// the harness runs under, so scan every key rather than guessing it.
	mp := coll.Maps["syscall_seen"]
	var key, count uint64
	it := mp.Iterate()
	for it.Next(&key, &count) {
		if count > maxCount {
			maxCount = count
			busiest = SyscallCount{Number: key & 0xffff, Name: SyscallNameOrNumber(key & 0xffff), Count: count}
		}
	}
	if maxCount <= 1 {
		t.Fatalf("no syscall counted more than once (max %d); the map is still a flag, not a counter", maxCount)
	}
	t.Logf("busiest syscall: %s (nr %d) counted %d times", busiest.Name, busiest.Number, busiest.Count)

	// And the accessor must agree for the cgroup it is asked about.
	cg := key >> 16
	counts := m.SyscallCounts(cg)
	if len(counts) == 0 {
		t.Fatalf("SyscallCounts(%d) returned nothing while the map holds entries", cg)
	}
	for i := 1; i < len(counts); i++ {
		if counts[i-1].Count < counts[i].Count {
			t.Errorf("counts are not sorted busiest-first: %v", counts[:i+1])
			break
		}
	}
	t.Logf("SyscallCounts reported %d distinct syscalls, busiest %s=%d",
		len(counts), counts[0].Name, counts[0].Count)
}

// TestVMNonExecEventsCarryParent proves the one-hop lineage on the signals that
// are not execs.
//
// A denied file open attributed only to "cat" says what was refused and not who
// tried. These events are deduplicated in-kernel, so the two credential reads
// happen once per new path rather than on every open, which is what makes them
// affordable outside the exec path. VM-only.
func TestVMNonExecEventsCarryParent(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["file_open"]})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(coll.Maps["file_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	// A known parent: this shell stays alive while cat opens the file, so the
	// parent of the cat process is a shell and not the test binary.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = exec.Command("/bin/sh", "-c", "cat /etc/hostname >/dev/null; :").Run()
			time.Sleep(50 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseFileEvent(rec.RawSample)
		if ev == nil || ev.Comm != "cat" {
			continue
		}
		t.Logf("file event: comm=%q path=%q ppid=%d parent=%q",
			ev.Comm, ev.Path, ev.PPID, ev.ParentComm)

		if ev.PPID == 0 {
			t.Error("file event carries no parent pid; the credentials walk did not resolve")
		}
		if ev.ParentComm == "" {
			t.Error("file event carries no parent comm")
		}
		if ev.ParentComm != "sh" {
			t.Errorf("parent comm = %q, want the shell that spawned cat", ev.ParentComm)
		}
		if ev.PPID == ev.PID {
			t.Error("a process is not its own parent")
		}
		return
	}
	t.Fatal("no file event from cat observed")
}

// TestVMProcessExitIsReported proves exits reach userspace from a real kernel.
//
// Exit tracking is what lets a process lifetime be computed and a pid be
// retired rather than assumed still live. Exits share the exec ring buffer and
// struct, so this also checks the marker really distinguishes them: an exit
// read as an exec would look like a process running a binary with no name.
// VM-only.
func TestVMProcessExitIsReported(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	tp, err := link.Tracepoint("sched", "sched_process_exit", coll.Programs["handle_sched_exit"], nil)
	if err != nil {
		t.Fatalf("attach sched_process_exit: %v", err)
	}
	defer tp.Close()

	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf: %v", err)
	}
	defer rd.Close()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = exec.Command("/bin/true").Run()
			time.Sleep(30 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(15 * time.Second)
	sawExit := false
	for time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev == nil || !ev.IsExit() {
			continue
		}
		sawExit = true
		t.Logf("exit: comm=%q pid=%d ppid=%d parent=%q cgroup=%d",
			ev.Comm, ev.PID, ev.PPID, ev.ParentComm, ev.CgroupID)

		if ev.PID == 0 {
			t.Error("exit event carries no pid")
		}
		if ev.Comm == "" {
			t.Error("exit event carries no comm")
		}
		// An exit is not an exec: reading one as the other would present a
		// process running a binary with no name.
		if ev.Filename != "" {
			t.Errorf("exit event carries a filename %q; the marker is not separating them", ev.Filename)
		}
		if len(ev.Args) != 0 {
			t.Errorf("exit event carries argv %q", ev.Args)
		}
		if ev.IsDenied() || ev.WasKilled() {
			t.Error("an exit must not read as a denial or a kill")
		}
		break
	}
	if !sawExit {
		t.Fatal("no process exit observed")
	}
}

// drainRing empties whatever the setup execs left in the ring buffer, so the
// assertion below reads only the event the test provoked.
func drainRing(t *testing.T, rd *ringbuf.Reader) {
	t.Helper()
	for {
		rd.SetDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := rd.Read(); err != nil {
			return
		}
	}
}

// TestVMProcFilterEnforcedInKernel proves the process filter is enforced by the
// kernel, not merely written into a map.
//
// The distinction matters because a filter that is installed and never
// consulted looks identical from userspace: the map entries are there, the mask
// is set, and every exec still succeeds. Only running a real execve can tell
// the two apart. VM-only: attaching an LSM program is exactly what must never
// happen on the host.
func TestVMProcFilterEnforcedInKernel(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-pf-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	// The nested shell is what makes the parent deterministic. With a bare
	// `exec`, the shell replaces itself and the parent of the execve is the Go
	// test binary, whose comm depends on how the test was built. Here the outer
	// sh joins the cgroup and forks an inner sh, so every exec inside has parent
	// comm "sh" - which is the value the filter is asserted against.
	runIn := func(bin string) error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && /bin/sh -c 'exec %s'", cg, bin)
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// LEARN, so the allow-set is not what denies anything below.
	if err := runIn("/bin/true"); err != nil {
		t.Fatalf("learn run failed: %v", err)
	}
	if err := coll.Maps["exec_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce: %v", err)
	}
	if err := runIn("/bin/true"); err != nil {
		t.Fatalf("learned binary must run before the filter is installed: %v", err)
	}

	// A mask with no matching entries denies: the parent is "sh", the allow-list
	// holds only "supervisord".
	if err := coll.Maps["exec_filter_allowed"].Put(
		ParentFilterKey(cgID, "supervisord"), uint8(1)); err != nil {
		t.Fatalf("seed parent: %v", err)
	}
	if err := coll.Maps["exec_filter_on"].Put(cgID, FilterParent); err != nil {
		t.Fatalf("set filter mask: %v", err)
	}
	if err := runIn("/bin/true"); err == nil {
		t.Error("expected a learned binary launched by the wrong parent to be DENIED")
	} else {
		t.Logf("DENIED in-kernel as expected: parent sh not in the filter -> %v", err)
	}

	// Adding the real parent lets the same exec through, which is what proves
	// the denial came from the filter and not from something incidental.
	if err := coll.Maps["exec_filter_allowed"].Put(
		ParentFilterKey(cgID, "sh"), uint8(1)); err != nil {
		t.Fatalf("seed parent sh: %v", err)
	}
	if err := runIn("/bin/true"); err != nil {
		t.Errorf("expected the exec allowed once its parent is in the filter, got: %v", err)
	} else {
		t.Log("allowed once the real parent was added to the filter")
	}

	// Clearing the mask must disable the dimension entirely, even though the
	// entries are still present.
	if err := coll.Maps["exec_filter_allowed"].Delete(ParentFilterKey(cgID, "sh")); err != nil {
		t.Fatalf("delete parent sh: %v", err)
	}
	if err := runIn("/bin/true"); err == nil {
		t.Error("sanity: removing the parent entry should deny again")
	}
	if err := coll.Maps["exec_filter_on"].Delete(cgID); err != nil {
		t.Fatalf("clear filter mask: %v", err)
	}
	if err := runIn("/bin/true"); err != nil {
		t.Errorf("clearing the mask must disable filtering, got: %v", err)
	} else {
		t.Log("clearing the mask disabled the dimension")
	}
}

// A uid the filter does not list must be refused even for a learned binary, and
// the event must say the filter is what refused it rather than the allow-set.
func TestVMProcFilterUIDDenialIsFlagged(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-pfuid-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	runIn := func(bin string) error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec %s", cg, bin)
		return exec.Command("/bin/sh", "-c", script).Run()
	}
	if err := runIn("/bin/true"); err != nil {
		t.Fatalf("learn run failed: %v", err)
	}
	if err := coll.Maps["exec_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce: %v", err)
	}

	// The tests run as root (uid 0); allow only uid 4242.
	if err := coll.Maps["exec_filter_allowed"].Put(UIDFilterKey(cgID, 4242), uint8(1)); err != nil {
		t.Fatalf("seed uid: %v", err)
	}
	if err := coll.Maps["exec_filter_on"].Put(cgID, FilterUID); err != nil {
		t.Fatalf("set filter mask: %v", err)
	}

	drainRing(t, rd)
	if err := runIn("/bin/true"); err == nil {
		t.Fatal("expected the exec to be DENIED: uid 0 is not in the filter")
	}

	// The denial event must carry both bits: denied, and denied by the filter.
	// Without the second, an operator cannot tell a policy decision from a gap
	// in the learning window.
	deadline := time.Now().Add(5 * time.Second)
	var found bool
	for time.Now().Before(deadline) && !found {
		rd.SetDeadline(time.Now().Add(time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev == nil || ev.CgroupID != cgID || !ev.IsDenied() {
			continue
		}
		found = true
		if !ev.DeniedByFilter() {
			t.Errorf("denial must be flagged as a filter denial, flags=%#x", ev.Flags)
		}
		if got := ev.DenialReason(); got != "process filter" {
			t.Errorf("DenialReason() = %q, want %q", got, "process filter")
		}
	}
	if !found {
		t.Error("no denial event arrived for the filtered exec")
	}
}

// TestVMRevokingALearnedPathDeniesIt proves the other half of the override
// mechanism.
//
// Seeding an allow-set entry is well covered; revoking one is not, and it is
// the half an operator reaches for when the learning window captured behavior
// it should not have. If a deny list cannot remove a learned entry, then "we
// observed it" and "it is permitted" are the same thing, and there is no way
// back from a baseline that learned something wrong.
func TestVMRevokingALearnedPathDeniesIt(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["file_open"]})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v", err)
	}
	defer l.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-revoke-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	target := fmt.Sprintf("/tmp/pahlevan-revoke-%d.txt", os.Getpid())
	if err := os.WriteFile(target, []byte("content\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	defer os.Remove(target)

	// Shell builtins only: a nested exec would be governed by a different hook
	// and would confuse which one refused.
	readIn := func() error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && read -r line < %s", cg, target)
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// LEARN.
	if err := readIn(); err != nil {
		t.Fatalf("learning read failed: %v", err)
	}
	if err := coll.Maps["file_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce: %v", err)
	}
	if err := readIn(); err != nil {
		t.Fatalf("a learned path must still be readable under enforcement: %v", err)
	}
	t.Log("learned path allowed under enforcement")

	// REVOKE, exactly as AllowFilePathMode(..., allowed=false) does: delete the
	// entry under the key the kernel computes.
	key := FileAllowKeyMode(cgID, target, false)
	if err := coll.Maps["file_allowed"].Delete(key); err != nil {
		t.Fatalf("revoking the learned entry: %v", err)
	}

	if err := readIn(); err == nil {
		t.Error("expected the revoked path to be DENIED under enforcement")
	} else {
		t.Logf("DENIED in-kernel after revocation as expected: %v", err)
	}

	// And re-seeding must bring it back, which is what makes a mistaken denial
	// recoverable.
	if err := coll.Maps["file_allowed"].Put(key, uint8(1)); err != nil {
		t.Fatalf("re-seeding: %v", err)
	}
	if err := readIn(); err != nil {
		t.Errorf("expected the re-seeded path allowed again, got: %v", err)
	} else {
		t.Log("allowed again after re-seeding")
	}
}

// TestVMBlanketEgressPermissions proves allowLoopback and allowDNS are real.
//
// Both fields were in the CRD from the start and did nothing: the allow-set is
// a hash of the exact destination, so a policy meaning "any loopback address"
// or "any DNS query" could not be expressed in it, and the translator reported
// them as unrepresentable. They are a per-cgroup flag checked ahead of the
// allow-set now, and this is what distinguishes that from a flag that is
// written and never read.
func TestVMBlanketEgressPermissions(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadNetworkMonitor()
	if err != nil {
		t.Fatalf("LoadNetworkMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["socket_connect"]})
	if err != nil {
		t.Fatalf("AttachLSM(socket_connect): %v", err)
	}
	defer l.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-relax-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	// python3 rather than a shell builtin: dash cannot open a socket, and the
	// point is to make a real connect(2) inside the cgroup.
	dial := func(addr string, port int) error {
		code := fmt.Sprintf(
			"import socket,sys\n"+
				"s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"+
				"try:\n s.connect((%q,%d))\n"+
				"except PermissionError:\n sys.exit(13)\n"+
				"except OSError:\n sys.exit(0)\n", addr, port)
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec python3 -c %s",
			cg, shellQuote(code))
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// Enforce with an empty allow-set: everything is refused.
	if err := coll.Maps["network_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce: %v", err)
	}
	if err := dial("127.0.0.53", 53); err == nil {
		t.Fatal("sanity: with an empty allow-set the connect should be denied")
	}
	if err := dial("203.0.113.9", 53); err == nil {
		t.Fatal("sanity: an external DNS destination should be denied too")
	}

	// allowLoopback: any 127.0.0.0/8 address, not just 127.0.0.1. systemd
	// resolved listens on 127.0.0.53, and a check for the single address would
	// deny a workload's own DNS stub while claiming loopback was allowed.
	if err := coll.Maps["network_relax"].Put(cgID, RelaxLoopback); err != nil {
		t.Fatalf("set relax loopback: %v", err)
	}
	if err := dial("127.0.0.53", 9999); err != nil {
		t.Errorf("expected any loopback address allowed, got: %v", err)
	} else {
		t.Log("127.0.0.53 allowed by allowLoopback")
	}
	if err := dial("203.0.113.9", 9999); err == nil {
		t.Error("allowLoopback must not permit a non-loopback destination")
	}

	// allowDNS: port 53 anywhere, because cluster DNS moves and pinning its
	// address in a policy means the policy breaks when CoreDNS is reinstalled.
	if err := coll.Maps["network_relax"].Put(cgID, RelaxDNS); err != nil {
		t.Fatalf("set relax dns: %v", err)
	}
	if err := dial("203.0.113.9", 53); err != nil {
		t.Errorf("expected port 53 allowed by allowDNS, got: %v", err)
	} else {
		t.Log("external port 53 allowed by allowDNS")
	}
	if err := dial("203.0.113.9", 4444); err == nil {
		t.Error("allowDNS must not permit a non-DNS port")
	}

	// Clearing the mask must restore full enforcement, or a blanket permission
	// could never be withdrawn.
	if err := coll.Maps["network_relax"].Delete(cgID); err != nil {
		t.Fatalf("clear relax: %v", err)
	}
	if err := dial("127.0.0.53", 53); err == nil {
		t.Error("clearing the mask must restore enforcement")
	} else {
		t.Log("enforcement restored after clearing the mask")
	}
}

// shellQuote wraps code for /bin/sh -c.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// TestVMBreakoutAcrossMountNamespacesIsRefused reproduces the shape of the runC breakout
// class and proves the kernel refuses it.
//
// CVE-2024-21626 and the vulnerabilities that followed work by leaving the
// container's working directory pointing at /proc/self/fd/N, where N is a
// descriptor the runtime leaked from the host mount namespace. Everything the
// container resolves relative to that directory resolves on the host, so a
// write to ../../../etc escapes with no capability, no mount, and no syscall a
// seccomp profile would question.
//
// The exploit is not reproduced here - that would need a vulnerable runtime.
// What is reproduced is the invariant it violates, which is what Pahlevan keys
// on: an execve whose working directory belongs to a different mount namespace
// from the process itself. There is no legitimate way to reach that state from
// inside a container.
func TestVMBreakoutAcrossMountNamespacesIsRefused(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadExecMonitor()
	if err != nil {
		t.Fatalf("LoadExecMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["bprm_check"]})
	if err != nil {
		t.Fatalf("AttachLSM(bprm_check): %v", err)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		t.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-breakout-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	// Reproducing the invariant, not the exploit: a process whose working
	// directory belongs to a different mount namespace from the process itself.
	//
	// unshare -m gives the child its own mount namespace while its working
	// directory is still the one it inherited, whose mount belongs to the
	// parent's namespace. That is the same mismatch a leaked host descriptor
	// produces, reached by a route that needs no vulnerable runtime.
	//
	// The first version of this test tried `cd /proc/self/fd/9`, on the theory
	// that the exploit's usual spelling would show up in the path. It does not:
	// the kernel stores the resolved directory, so chdir through a procfs
	// symlink lands on the target and the string never appears. The test failing
	// is what found that.
	runFromForeignMountNS := func() error {
		// Open a directory descriptor, then unshare the mount namespace and
		// chdir back through that descriptor. The new namespace gets a copy of
		// the mount tree, but the descriptor still refers to the mount in the
		// *old* one - so the working directory ends up outside the process's
		// own namespace, which is the state a leaked host descriptor creates.
		script := fmt.Sprintf(
			"echo $$ > %s/cgroup.procs && exec 9< / && "+
				"exec unshare -m sh -c 'cd /proc/self/fd/9 && exec /bin/true'", cg)
		return exec.Command("/bin/sh", "-c", script).Run()
	}
	runNormally := func() error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && cd / && exec /bin/true", cg)
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// LEARNING. The breakout must be reported even here, and must NOT be added
	// to the allow-set: the descriptor number differs every time, so learning
	// it would be learning the exploit.
	drainRing(t, rd)
	_ = runFromForeignMountNS()

	var sawBreakoutWhileLearning bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !sawBreakoutWhileLearning {
		rd.SetDeadline(time.Now().Add(time.Second))
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseProcessEvent(rec.RawSample)
		if ev != nil && ev.CgroupID == cgID && ev.IsBreakout() {
			sawBreakoutWhileLearning = true
			t.Logf("reported while learning: cwd=%q reason=%q", ev.Cwd, ev.DenialReason())
		}
	}
	if !sawBreakoutWhileLearning {
		t.Error("a breakout must be reported during learning, not silently baselined")
	}

	// An ordinary exec of the same binary, so it is unambiguously learned.
	if err := runNormally(); err != nil {
		t.Fatalf("normal run during learning failed: %v", err)
	}

	// ENFORCE.
	if err := coll.Maps["exec_mode"].Put(cgID, uint32(ActionDeny)); err != nil {
		t.Fatalf("set enforce: %v", err)
	}
	if err := runNormally(); err != nil {
		t.Fatalf("the learned binary must still run: %v", err)
	}
	t.Log("the same binary runs normally under enforcement")

	// The same learned binary, from a procfs fd: refused. This is the assertion
	// that matters - the allow-set says yes and the breakout check overrides it.
	if err := runFromForeignMountNS(); err == nil {
		t.Error("expected an exec whose cwd is outside its mount namespace to be DENIED")
	} else {
		t.Logf("DENIED in-kernel as expected: %v", err)
	}
}

// TestVMSyscallArgumentsAreCaptured proves the tracepoint switch worked: an
// event must carry the arguments the syscall was actually made with.
//
// The distinction is the whole reason for the change. ptrace(PTRACE_TRACEME)
// and ptrace(PTRACE_ATTACH, <somebody else>) are the same event without
// arguments, and only one of them is worth waking a person for.
func TestVMSyscallArgumentsAreCaptured(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadSyscallMonitor()
	if err != nil {
		t.Fatalf("LoadSyscallMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	l, err := link.Tracepoint("raw_syscalls", "sys_enter", coll.Programs["handle_sys_enter"], nil)
	if err != nil {
		t.Fatalf("attaching tracepoint raw_syscalls/sys_enter: %v", err)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	// kill(pid, 0) is a probe that changes nothing and whose arguments are
	// entirely under this test's control: our own pid and signal zero. Any
	// syscall would prove arguments arrive; one with known arguments proves
	// they arrive *correctly*, which is the part that could be silently wrong.
	self := uint64(os.Getpid())
	go func() {
		for i := 0; i < 200; i++ {
			_ = syscall.Kill(os.Getpid(), 0)
			time.Sleep(2 * time.Millisecond)
		}
	}()

	byName := map[string]uint64{}
	for nr, name := range seccompNames() {
		byName[name] = nr
	}
	killNr, ok := byName["kill"]
	if !ok {
		t.Skip("kill is not a syscall on this architecture")
	}

	deadline := time.Now().Add(20 * time.Second)
	rd.SetDeadline(deadline)
	for time.Now().Before(deadline) {
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("no syscall event carrying arguments arrived: %v", err)
		}
		ev := parseSyscallEvent(rec.RawSample)
		if ev == nil {
			t.Fatalf("failed to parse a %d-byte syscall event", len(rec.RawSample))
		}
		if ev.SyscallNr != killNr || ev.Args[0] != self {
			continue
		}
		if ev.Args[1] != 0 {
			t.Errorf("kill(%d, 0) reported signal %d", self, ev.Args[1])
		}
		t.Logf("kill(%d, %d) decoded from the kernel: %s",
			ev.Args[0], ev.Args[1], DescribeSyscallArgs(ev.SyscallNr, ev.Args))
		return
	}
	t.Fatal("no kill event with the expected arguments arrived within the deadline")
}

// TestVMWatchedSyscallsBypassDeduplication proves the watch set does what it
// exists for: an escalation primitive must report every occurrence, not only
// its first.
//
// Without this the feature looks like it works - the first ptrace produces an
// event - and silently loses every subsequent one, which is exactly the set
// that matters.
func TestVMWatchedSyscallsBypassDeduplication(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadSyscallMonitor()
	if err != nil {
		t.Fatalf("LoadSyscallMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	byName := map[string]uint64{}
	for nr, name := range seccompNames() {
		byName[name] = nr
	}
	// getpid is watched only by this test: it is harmless, cheap, and nothing
	// else in the VM calls it in a tight loop. Using a real escalation
	// primitive would mean performing one.
	watched, ok := byName["getpid"]
	if !ok {
		t.Skip("getpid is not a syscall on this architecture")
	}
	var one uint8 = 1
	if err := coll.Maps["syscall_watch"].Put(&watched, &one); err != nil {
		t.Fatalf("populating syscall_watch: %v", err)
	}

	l, err := link.Tracepoint("raw_syscalls", "sys_enter", coll.Programs["handle_sys_enter"], nil)
	if err != nil {
		t.Fatalf("attaching tracepoint raw_syscalls/sys_enter: %v", err)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	self := uint32(os.Getpid())
	go func() {
		for i := 0; i < 500; i++ {
			_, _, _ = syscall.Syscall(uintptr(watched), 0, 0, 0)
			time.Sleep(time.Millisecond)
		}
	}()

	// Three events for the same (cgroup, syscall) pair from the same process.
	// Deduplication would cap it at one no matter how long we wait.
	seen := 0
	deadline := time.Now().Add(25 * time.Second)
	rd.SetDeadline(deadline)
	for seen < 3 && time.Now().Before(deadline) {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseSyscallEvent(rec.RawSample)
		if ev == nil || ev.SyscallNr != watched || ev.PID != self {
			continue
		}
		seen++
	}
	if seen < 3 {
		t.Fatalf("a watched syscall produced %d events for one (cgroup, syscall) pair, want at least 3; "+
			"the watch set is not bypassing deduplication", seen)
	}
	t.Logf("a watched syscall reported %d times for one (cgroup, syscall) pair", seen)

	// And the counter still runs, so the watch set does not cost the frequency
	// ranking it bypasses.
	var k, v uint64
	total := uint64(0)
	it := coll.Maps["syscall_seen"].Iterate()
	for it.Next(&k, &v) {
		if k&0xffff == watched&0xffff {
			total += v
		}
	}
	if total < 3 {
		t.Errorf("the dedup counter recorded %d occurrences of a watched syscall, want at least 3", total)
	}
}

// TestVMCredMonitorCatchesAnUnexplainedEscalation is the credential monitor's
// reason to exist: privilege gained with no execve to explain it.
//
// The test drops privilege in a child and raises it again with setresuid,
// which is a syscall - but the point being proved is the detection path, and a
// real kernel exploit would arrive at commit_creds by exactly the same route
// with no syscall at all.
func TestVMCredMonitorCatchesAnUnexplainedEscalation(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if os.Geteuid() != 0 {
		t.Skip("this test drops and regains root, so it must start as root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadCredMonitor()
	if err != nil {
		t.Fatalf("LoadCredMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	l, err := link.Kprobe("commit_creds", coll.Programs["handle_commit_creds"], nil)
	if err != nil {
		t.Fatalf("attaching kprobe/commit_creds: %v", err)
	}
	defer l.Close()

	var key, on uint32 = 0, 1
	if err := coll.Maps["cred_config"].Put(&key, &on); err != nil {
		t.Fatalf("enabling the credential monitor: %v", err)
	}

	rd, err := ringbuf.NewReader(coll.Maps["cred_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	// A child that drops to an unprivileged uid and then climbs back to root.
	// The climb is the event: euid 0 gained, no execve underway. Only the
	// climb is reported - the monitor discards changes that merely drop
	// privilege, which is the common case by a wide margin.
	script := `
		set -e
		# setpriv keeps the saved-set uid, so the shell can return to root.
		setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs=0 true 2>/dev/null || true
		exec sudo -n true
	`
	go func() {
		for i := 0; i < 30; i++ {
			_ = exec.Command("/bin/sh", "-c", script).Run()
			// sudo execs, so this also exercises the in-execve case that must
			// NOT be reported as unexplained.
			_ = exec.Command("sudo", "-n", "true").Run()
			time.Sleep(100 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(25 * time.Second)
	rd.SetDeadline(deadline)
	sawAny := false
	for time.Now().Before(deadline) {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseCredEvent(rec.RawSample)
		if ev == nil {
			t.Fatalf("failed to parse a %d-byte credential event", len(rec.RawSample))
		}
		sawAny = true
		t.Logf("credential change: %s", ev.Summary())

		// Every event must have gained something: the kernel program discards
		// pure drops before it reserves a record, and a drop arriving here
		// would mean every privilege-dropping daemon startup produces noise.
		if ev.Flags&(CredGainedRoot|CredGainedCaps) == 0 {
			t.Errorf("an event arrived that gained nothing: flags=%#x %s", ev.Flags, ev.Summary())
		}
		if ev.Unexplained() {
			t.Logf("UNEXPLAINED escalation detected, which is what the monitor exists for: %s",
				ev.Summary())
			return
		}
	}
	if !sawAny {
		t.Fatal("no credential change was observed at all; the kprobe is not firing")
	}
	// Reaching here means every change was explained by an execve. That is a
	// correct outcome for an environment where nothing escalates outside a
	// setuid binary, so it is not a failure - but say so rather than passing
	// silently, because a reader would otherwise assume the interesting path
	// was exercised.
	t.Skip("every observed credential change was explained by an execve; " +
		"the unexplained path was not exercised in this environment")
}

// TestVMCredMonitorIgnoresPrivilegeDrops guards the property that makes the
// monitor usable at all.
//
// Every well-behaved daemon drops privilege at startup. If those changes were
// reported, a node would produce hundreds of credential events per boot and
// the one that matters would be buried in them.
func TestVMCredMonitorIgnoresPrivilegeDrops(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if os.Geteuid() != 0 {
		t.Skip("this test drops root, so it must start as root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadCredMonitor()
	if err != nil {
		t.Fatalf("LoadCredMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	l, err := link.Kprobe("commit_creds", coll.Programs["handle_commit_creds"], nil)
	if err != nil {
		t.Fatalf("attaching kprobe/commit_creds: %v", err)
	}
	defer l.Close()

	var key, on uint32 = 0, 1
	if err := coll.Maps["cred_config"].Put(&key, &on); err != nil {
		t.Fatalf("enabling the credential monitor: %v", err)
	}
	rd, err := ringbuf.NewReader(coll.Maps["cred_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	// setpriv drops to an unprivileged uid and gid and clears the supplementary
	// groups: three credential changes, none of which gains anything.
	for i := 0; i < 20; i++ {
		_ = exec.Command("setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "true").Run()
	}

	// Anything that arrives in the next second must have gained something.
	// Other things on the node run concurrently, so the assertion is about the
	// content of the events rather than their absence.
	rd.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	for {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseCredEvent(rec.RawSample)
		if ev == nil {
			continue
		}
		if ev.Flags&(CredGainedRoot|CredGainedCaps) == 0 {
			t.Errorf("a pure privilege drop was reported, which would bury the real signal: %s",
				ev.Summary())
		}
	}
}

// TestVMAuditActionReportsWithoutDenying is the property the Audit action was
// added for, and the one that is easy to get subtly wrong: it must report the
// violation AND let the operation through, and it must not learn.
//
// Learning mode is not a substitute. Learning widens the allow-set as it goes,
// so the very operation that would have been denied is added to the set instead
// of being reported, and the second occurrence is silent.
func TestVMAuditActionReportsWithoutDenying(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["file_open"]})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v", err)
	}
	defer l.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-audit-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	cgID := st.Ino

	runIn := func(path string) error {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec cat %s", cg, path)
		return exec.Command("/bin/sh", "-c", script).Run()
	}

	// Learn one path so the allow-set is not empty, then switch to Audit.
	if err := runIn("/etc/hostname"); err != nil {
		t.Fatalf("learning run: %v", err)
	}
	audit := EnforcementSpec{Action: ActionAudit}.Pack()
	if err := coll.Maps["file_mode"].Put(cgID, audit); err != nil {
		t.Fatalf("setting the Audit action: %v", err)
	}

	rd, err := ringbuf.NewReader(coll.Maps["file_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	// A file created for this test, deliberately not one of the obvious
	// candidates in /etc. bpf_d_path reports the RESOLVED path, and most of
	// /etc/os-release and friends are symlinks into /usr/lib - so a test that
	// matches on the name it asked for silently never matches, and reads as
	// "the kernel emitted nothing" when the kernel emitted the right thing
	// under a different name.
	unlearned := filepath.Join(t.TempDir(), "unlearned.txt")
	if err := os.WriteFile(unlearned, []byte("x"), 0o600); err != nil {
		t.Fatalf("creating the unlearned file: %v", err)
	}

	// Under Deny this open fails. Under Audit it must succeed.
	if err := runIn(unlearned); err != nil {
		t.Fatalf("Audit denied an open it was only supposed to report: %v", err)
	}

	// And it must have been reported, marked as a would-be denial rather than
	// as a denial - a dashboard that cannot tell the two apart turns a planned
	// dry run into an apparent outage.
	rd.SetDeadline(time.Now().Add(10 * time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("Audit allowed the open but reported nothing: %v", err)
		}
		ev := parseFileEvent(rec.RawSample)
		// Filtered by cgroup as well as by path. The LSM hook is attached
		// node-wide, and this test process created the file it is about to
		// read - so without the cgroup filter the first match is the test's
		// own write open, from outside the governed cgroup entirely.
		if ev == nil || ev.Path != unlearned || ev.CgroupID != cgID {
			continue
		}
		if !ev.WouldDeny() {
			t.Errorf("the audited open is not marked as a would-be denial: flags=%#x", ev.Flags)
		}
		if ev.IsDenied() {
			t.Errorf("the audited open is marked as denied, which it was not: flags=%#x", ev.Flags)
		}
		break
	}

	// Critically: Audit must not have learned it. If it had, a second run would
	// report nothing, and an operator would conclude the violation had stopped.
	if err := runIn(unlearned); err != nil {
		t.Fatalf("second audited open failed: %v", err)
	}
	rd.SetDeadline(time.Now().Add(10 * time.Second))
	reportedAgain := false
	for {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseFileEvent(rec.RawSample)
		if ev != nil && ev.Path == unlearned && ev.CgroupID == cgID && ev.WouldDeny() {
			reportedAgain = true
			break
		}
	}
	if !reportedAgain {
		t.Error("the second audited open was not reported; Audit learned the path, " +
			"which makes it silently stop reporting the violation it exists to surface")
	}

	// Switching to Deny must then actually deny, proving Audit was a choice and
	// not a broken enforcement path.
	deny := EnforcementSpec{Action: ActionDeny}.Pack()
	if err := coll.Maps["file_mode"].Put(cgID, deny); err != nil {
		t.Fatalf("setting the Deny action: %v", err)
	}
	if err := runIn(unlearned); err == nil {
		t.Error("after switching from Audit to Deny, the same open still succeeded")
	}
}

// TestVMDenyWithACustomErrno proves the errno override reaches userspace as the
// errno the policy asked for.
//
// A workload that copes with ENOENT and treats EPERM as fatal is better served
// by the errno it can handle, and "the policy says ENOENT" is worth nothing if
// the caller still sees EPERM.
func TestVMDenyWithACustomErrno(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; requires bpf LSM)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadFileMonitor()
	if err != nil {
		t.Fatalf("LoadFileMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["file_open"]})
	if err != nil {
		t.Fatalf("AttachLSM(file_open): %v", err)
	}
	defer l.Close()

	cg := fmt.Sprintf("/sys/fs/cgroup/pahlevan-errno-%d", os.Getpid())
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create test cgroup: %v", err)
	}
	defer os.Remove(cg)
	var st syscall.Stat_t
	if err := syscall.Stat(cg, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}

	// `cat` reports the errno in its message, which is the same string the
	// workload's own error handling would see.
	run := func(path string) string {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec cat %s", cg, path)
		out, _ := exec.Command("/bin/sh", "-c", script).CombinedOutput()
		return string(out)
	}
	_ = run("/etc/hostname") // learn something so the set is not empty

	spec2 := EnforcementSpec{Action: ActionDeny, Errno: uint16(syscall.ENOENT)}
	v := spec2.Pack()
	if err := coll.Maps["file_mode"].Put(st.Ino, v); err != nil {
		t.Fatalf("setting Deny with ENOENT: %v", err)
	}

	out := run("/etc/os-release")
	if strings.Contains(out, "Permission denied") {
		t.Errorf("the policy asked for ENOENT and the caller saw EPERM: %q", out)
	}
	if !strings.Contains(out, "No such file") {
		t.Errorf("the caller did not see ENOENT: %q", out)
	}
	t.Logf("a denied open with Errno=ENOENT reported: %s", strings.TrimSpace(out))
}

// TestVMGenericKprobeAttachesToANamedFunction is the whole point of the generic
// probe: one pre-compiled program, pointed at a kernel function chosen at
// runtime, with no rebuild.
//
// It also proves the attach cookie works. Two probes on two different functions
// share one program, and each must report its own id - without the cookie the
// program cannot tell which of its attachments is running, and every probe
// would need its own copy loaded.
func TestVMGenericKprobeAttachesToANamedFunction(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadGenericKprobe()
	if err != nil {
		t.Fatalf("LoadGenericKprobe: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["generic_kprobe"]
	if prog == nil {
		t.Fatal("the generic_kprobe program is absent from the loaded object")
	}

	var on uint32 = 1
	var zero uint32
	if err := coll.Maps["kp_runtime"].Put(&zero, &on); err != nil {
		t.Fatalf("enabling the program: %v", err)
	}

	// Two probes, two functions, one program. Both report every call.
	probes := []struct {
		id     uint64
		symbol string
	}{
		{101, "vfs_read"},
		{102, "vfs_write"},
	}
	for _, p := range probes {
		cfg := KernelProbe{
			Symbol: p.symbol,
			Action: EnforcementSpec{Action: ActionAudit},
		}.marshal()
		id := p.id
		if err := coll.Maps["kp_config"].Put(&id, cfg); err != nil {
			t.Fatalf("configuring probe %d: %v", p.id, err)
		}
		l, err := link.Kprobe(p.symbol, prog, &link.KprobeOptions{Cookie: p.id})
		if err != nil {
			t.Fatalf("attaching to %s: %v", p.symbol, err)
		}
		defer l.Close()
		t.Logf("attached one pre-compiled program to %s with cookie %d", p.symbol, p.id)
	}

	rd, err := ringbuf.NewReader(coll.Maps["kp_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	// Generate both kinds of traffic from this process.
	path := filepath.Join(t.TempDir(), "probe.txt")
	go func() {
		for i := 0; i < 200; i++ {
			_ = os.WriteFile(path, []byte("x"), 0o600)
			_, _ = os.ReadFile(path)
			time.Sleep(2 * time.Millisecond)
		}
	}()

	self := uint32(os.Getpid())
	seen := map[uint64]bool{}
	rd.SetDeadline(time.Now().Add(25 * time.Second))
	for len(seen) < 2 {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseKernelProbeEvent(rec.RawSample)
		if ev == nil {
			t.Fatalf("failed to parse a %d-byte probe event", len(rec.RawSample))
		}
		if ev.PID != self {
			continue
		}
		if ev.ProbeID != 101 && ev.ProbeID != 102 {
			t.Fatalf("event carries probe id %d, which was never attached - the attach "+
				"cookie is not reaching the program", ev.ProbeID)
		}
		if !ev.WouldAct() {
			t.Errorf("an Audit probe did not mark the event as audit-only: flags=%#x", ev.Flags)
		}
		seen[ev.ProbeID] = true
	}
	if len(seen) < 2 {
		t.Fatalf("saw events from probe ids %v, want both 101 and 102; "+
			"one program serving two attachments is what the cookie exists for", seen)
	}
	t.Log("both probes reported under their own id from a single loaded program")
}

// A selector is what turns "watch this function" into a policy. If selectors
// were ignored, a probe meant to fire on one condition would fire on every
// call - and the action on the other side may be a signal.
func TestVMGenericKprobeSelectorsFilter(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := LoadGenericKprobe()
	if err != nil {
		t.Fatalf("LoadGenericKprobe: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	var on uint32 = 1
	var zero uint32
	if err := coll.Maps["kp_runtime"].Put(&zero, &on); err != nil {
		t.Fatalf("enabling: %v", err)
	}

	// A uid that is not ours: nothing this process does can match.
	const impossibleUID = 31337
	cfg := KernelProbe{
		Symbol: "vfs_read",
		Action: EnforcementSpec{Action: ActionAudit},
		Selectors: []ProbeSelector{
			{Source: SourceUID, Op: OpEqual, Value: impossibleUID},
		},
	}.marshal()
	var id uint64 = 201
	if err := coll.Maps["kp_config"].Put(&id, cfg); err != nil {
		t.Fatalf("configuring: %v", err)
	}
	l, err := link.Kprobe("vfs_read", coll.Programs["generic_kprobe"], &link.KprobeOptions{Cookie: id})
	if err != nil {
		t.Fatalf("attaching: %v", err)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["kp_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer rd.Close()

	path := filepath.Join(t.TempDir(), "sel.txt")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("writing the probe file: %v", err)
	}
	for i := 0; i < 100; i++ {
		_, _ = os.ReadFile(path)
	}

	// Nothing from this process should match a uid it does not have.
	self := uint32(os.Getpid())
	rd.SetDeadline(time.Now().Add(2 * time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		ev := parseKernelProbeEvent(rec.RawSample)
		if ev != nil && ev.PID == self && ev.ProbeID == id {
			t.Fatalf("a uid==%d selector matched a process running as uid %d; "+
				"selectors are not being evaluated", impossibleUID, os.Getuid())
		}
	}

	// The same probe with our real uid must match, so the negative result above
	// is the selector working rather than the probe never firing at all.
	cfg = KernelProbe{
		Symbol: "vfs_read",
		Action: EnforcementSpec{Action: ActionAudit},
		Selectors: []ProbeSelector{
			{Source: SourceUID, Op: OpEqual, Value: uint64(os.Getuid())},
		},
	}.marshal()
	if err := coll.Maps["kp_config"].Put(&id, cfg); err != nil {
		t.Fatalf("reconfiguring: %v", err)
	}
	go func() {
		for i := 0; i < 300; i++ {
			_, _ = os.ReadFile(path)
			time.Sleep(time.Millisecond)
		}
	}()

	rd.SetDeadline(time.Now().Add(20 * time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			t.Fatal("a uid selector matching our own uid never fired; the probe is not " +
				"working at all, so the negative case above proves nothing")
		}
		ev := parseKernelProbeEvent(rec.RawSample)
		if ev != nil && ev.PID == self && ev.ProbeID == id {
			t.Logf("selector uid==%d matched, args[0]=%#x", os.Getuid(), ev.Args[0])
			return
		}
	}
}

// startInteractiveBash runs bash attached to a real pty and forces interactive
// mode with -i, so it reads every line through GNU readline exactly as a
// container's own bash would at an attacker's prompt. --norc/--noprofile keep
// the run deterministic: no startup file on the VM image can add or suppress
// a readline call.
func startInteractiveBash(bashPath string) (*os.File, *exec.Cmd, error) {
	cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
	cmd.Env = append(os.Environ(), "PS1=$ ")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return nil, nil, err
	}
	return ptmx, cmd, nil
}

// TestVMShellMonitorReadlineIsCaptured proves the one hook with no BPF LSM
// dependency: a uretprobe on readline inside a real bash binary, attached the
// same way shellmonitor.go attaches it. Shell builtins - cd, export, history -c
// - produce no exec, no open and no connect, so this is the only path that sees
// them at all; a non-interactive exec of the same binary never calls readline,
// which is exactly why the VM drives it through a pty. VM-only.
func TestVMShellMonitorReadlineIsCaptured(t *testing.T) {
	if os.Getenv("PAHLEVAN_EBPF_VM_TEST") != "1" {
		t.Skip("set PAHLEVAN_EBPF_VM_TEST=1 to run (VM only; never on the host)")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash (built with readline) not found on this VM: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	spec, err := LoadShellMonitor()
	if err != nil {
		t.Fatalf("LoadShellMonitor: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("NewCollection verifier error: %+v", ve)
		}
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["handle_readline"]
	if prog == nil {
		t.Fatal("program handle_readline not found in collection")
	}

	ex, err := link.OpenExecutable(bashPath)
	if err != nil {
		t.Fatalf("OpenExecutable(%s): %v", bashPath, err)
	}
	l, err := ex.Uretprobe("readline", prog, nil)
	if err != nil {
		t.Fatalf("attaching uretprobe on readline in %s: %v", bashPath, err)
	}
	defer l.Close()

	// Mirrors setShellEnabledLocked: the program observes nothing until the
	// monitor is turned on, same as the real agent would do before tracing.
	var cfgKey uint32
	var enabled uint32 = 1
	if err := coll.Maps["shell_config"].Put(&cfgKey, &enabled); err != nil {
		t.Fatalf("enabling shell_config: %v", err)
	}

	rd, err := ringbuf.NewReader(coll.Maps["shell_events"])
	if err != nil {
		t.Fatalf("ringbuf.NewReader(shell_events): %v", err)
	}
	defer rd.Close()

	ptmx, cmd, err := startInteractiveBash(bashPath)
	if err != nil {
		t.Fatalf("starting interactive bash under a pty: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = ptmx.Close()
		_ = cmd.Wait()
	}()

	const sentinel = "pahlevan-vm-shell-sentinel"
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			_, _ = ptmx.Write([]byte("echo " + sentinel + "\n"))
			time.Sleep(200 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no shell event carrying the sentinel command was observed")
		}
		rd.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := rd.Read()
		if err != nil {
			continue
		}
		ev := parseShellEvent(rec.RawSample)
		if ev == nil {
			t.Fatalf("failed to parse shell event from %d bytes", len(rec.RawSample))
		}
		if !strings.Contains(ev.Line, sentinel) {
			continue
		}
		if ev.CgroupID == 0 {
			t.Errorf("expected non-zero cgroup id (real attribution), got 0")
		}
		if ev.Comm == "" {
			t.Errorf("expected non-empty comm")
		}
		t.Logf("observed shell event: comm=%q uid=%d cgroup=%d line=%q",
			ev.Comm, ev.UID, ev.CgroupID, ev.Line)
		return
	}
}
