// SPDX-License-Identifier: Apache-2.0
package enforcer

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/samyxo-bv/ringwall/internal/config"
	"github.com/samyxo-bv/ringwall/internal/model"
)

type mockSignaler struct {
	calls []struct {
		pid       int
		startTime uint64
		sig       syscall.Signal
	}
}

func (m *mockSignaler) SignalVerified(pid int, startTime uint64, sig syscall.Signal) error {
	m.calls = append(m.calls, struct {
		pid       int
		startTime uint64
		sig       syscall.Signal
	}{pid: pid, startTime: startTime, sig: sig})
	return nil
}

type mockFirewall struct {
	blocked []netip.Addr
}

func (m *mockFirewall) BlockIP(ip netip.Addr) error {
	m.blocked = append(m.blocked, ip)
	return nil
}

func TestEnforcerModesAgentAncestorFreezeAndNFTValidation(t *testing.T) {
	ms := &mockSignaler{}
	mf := &mockFirewall{}
	enf := New(config.ModeInteractive, config.EnforcerConfig{EnableSignals: true, EnableNFTables: true}, ms, mf)

	// Protected PID 1 and self PID must NEVER be signaled.
	enf.Apply(model.Event{PID: 1}, model.ActionKill)
	enf.Apply(model.Event{PID: os.Getpid()}, model.ActionKill)
	if len(ms.calls) != 0 {
		t.Fatalf("expected 0 signals to protected PIDs, got %d", len(ms.calls))
	}

	// Interactive mode freezes both offending child AND AI-agent ancestor with starttime bound.
	ev := model.Event{
		PID:       4242,
		StartTime: 99901,
		Ancestry:  []model.ProcessInfo{{PID: 4200, StartTime: 99800, Comm: "claude"}},
	}
	status, _, _ := enf.Apply(ev, model.ActionKill)
	if status != model.StatusFrozen || len(ms.calls) != 2 {
		t.Fatalf("expected child + agent ancestor frozen, got status=%s calls=%+v", status, ms.calls)
	}
	if ms.calls[0].pid != 4242 || ms.calls[0].startTime != 99901 || ms.calls[1].pid != 4200 || ms.calls[1].startTime != 99800 {
		t.Fatalf("expected starttime-verified signals, got %+v", ms.calls)
	}

	// BlockEgress freezes PID and blocks public IP.
	status, _, _ = enf.Apply(model.Event{PID: 4243, DstIP: "203.0.113.5"}, model.ActionBlockEgress)
	if status != model.StatusBlocked || len(mf.blocked) != 1 || mf.blocked[0].String() != "203.0.113.5" {
		t.Fatalf("expected blocked egress, got status=%s blocked=%+v", status, mf.blocked)
	}

	// nftFirewall rejects zoned IPv6 and private/loopback addresses.
	fw := nftFirewall{table: "inet ringwall"}
	if err := fw.BlockIP(netip.MustParseAddr("fe80::1%eth0")); err == nil {
		t.Fatalf("expected zoned IPv6 to be rejected")
	}
	if err := fw.BlockIP(netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatalf("expected loopback IP to be rejected")
	}

	// osSignaler MUST refuse unverified PIDs with StartTime == 0 (prevents recycled-PID SIGKILL).
	if err := (osSignaler{}).SignalVerified(999999, 0, syscall.SIGSTOP); err != ErrMissingStartTime {
		t.Fatalf("expected ErrMissingStartTime when startTime==0, got %v", err)
	}

	// Strict mode executes SIGKILL directly.
	msStrict := &mockSignaler{}
	enfStrict := New(config.ModeStrict, config.EnforcerConfig{EnableSignals: true}, msStrict, mf)
	status, _, _ = enfStrict.Apply(model.Event{PID: 5000, StartTime: 555}, model.ActionKill)
	if status != model.StatusKilled || len(msStrict.calls) != 1 || msStrict.calls[0].sig != syscall.SIGKILL {
		t.Fatalf("expected strict SIGKILL, got status=%s calls=%+v", status, msStrict.calls)
	}
}

func TestBlockIPRefusesProtectedCIDRsAndResolvConfNameservers(t *testing.T) {
	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolv, []byte("# c\nnameserver 9.9.9.9\nnameserver 2620:fe::fe\nsearch example.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.EnforcerConfig{EnableSignals: true, EnableNFTables: true, NFTTable: "inet ringwall", ProtectedCIDRs: []string{"203.0.113.0/24", "2001:db8::/32"}}

	fw := newNFTFirewall(cfg)
	fw.resolvConfPaths = []string{resolv}
	for _, ip := range []string{"203.0.113.77", "2001:db8::5", "9.9.9.9", "2620:fe::fe"} {
		if err := fw.BlockIP(netip.MustParseAddr(ip)); err == nil || !strings.Contains(err.Error(), "protected") {
			t.Fatalf("expected protected refusal for %s, got %v", ip, err)
		}
	}

	// The Enforcer itself must refuse before ever calling the firewall.
	mf := &mockFirewall{}
	enf := New(config.ModeInteractive, cfg, &mockSignaler{}, mf)
	enf.resolvConfPaths = []string{resolv}
	for _, ip := range []string{"203.0.113.77", "9.9.9.9"} {
		enf.Apply(model.Event{PID: 4300, StartTime: 1, DstIP: ip}, model.ActionBlockEgress)
	}
	if len(mf.blocked) != 0 {
		t.Fatalf("protected addresses must never reach the firewall: %v", mf.blocked)
	}
	enf.Apply(model.Event{PID: 4301, StartTime: 1, DstIP: "198.51.100.9"}, model.ActionBlockEgress)
	if len(mf.blocked) != 1 {
		t.Fatalf("unprotected public IP should still be blocked")
	}
}

func TestNFTablesAllowsReplyTrafficBeforeBlockedSetDrops(t *testing.T) {
	b, err := os.ReadFile("../../packaging/nftables.conf")
	if err != nil {
		t.Fatal(err)
	}
	conf := string(b)
	out := conf[strings.Index(conf, "chain output"):]
	reply := strings.Index(out, "ct direction reply accept")
	v4 := strings.Index(out, "@blocked_v4")
	v6 := strings.Index(out, "@blocked_v6")
	if reply < 0 || v4 < 0 || v6 < 0 || reply > v4 || reply > v6 {
		t.Fatalf("output chain must accept ct direction reply before blocked set drops:\n%s", out)
	}
}

// On systemd-resolved hosts /etc/resolv.conf only lists the loopback stub; the real upstream
// resolvers live in /run/systemd/resolve/resolv.conf (or NetworkManager's file). All must be protected.
func TestBlockIPProtectsUpstreamResolversBehindStubResolvConf(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "resolv.conf")
	upstream := filepath.Join(dir, "upstream-resolv.conf")
	nm := filepath.Join(dir, "nm-resolv.conf")
	missing := filepath.Join(dir, "does-not-exist")
	if err := os.WriteFile(stub, []byte("nameserver 127.0.0.53\noptions edns0 trust-ad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("nameserver 185.12.64.1\nnameserver 2606:4700:4700::1111\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nm, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := []string{stub, missing, upstream, nm}
	cfg := config.EnforcerConfig{EnableSignals: true, EnableNFTables: true, NFTTable: "inet ringwall"}

	fw := newNFTFirewall(cfg)
	fw.resolvConfPaths = paths
	for _, ip := range []string{"185.12.64.1", "2606:4700:4700::1111", "1.1.1.1"} {
		if err := fw.BlockIP(netip.MustParseAddr(ip)); err == nil || !strings.Contains(err.Error(), "protected") {
			t.Fatalf("expected protected refusal for upstream resolver %s, got %v", ip, err)
		}
	}

	mf := &mockFirewall{}
	enf := New(config.ModeInteractive, cfg, &mockSignaler{}, mf)
	enf.resolvConfPaths = paths
	enf.Apply(model.Event{PID: 4400, StartTime: 1, DstIP: "185.12.64.1"}, model.ActionBlockEgress)
	if len(mf.blocked) != 0 {
		t.Fatalf("upstream resolver reached the firewall: %v", mf.blocked)
	}
	enf.Apply(model.Event{PID: 4401, StartTime: 1, DstIP: "198.51.100.9"}, model.ActionBlockEgress)
	if len(mf.blocked) != 1 {
		t.Fatalf("unrelated public IP should still be blocked")
	}
}

func TestDefaultResolvConfPathsCoverSystemdResolvedAndNetworkManager(t *testing.T) {
	have := strings.Join(defaultResolvConfPaths, " ")
	for _, want := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/resolv.conf"} {
		if !strings.Contains(have, want) {
			t.Fatalf("defaultResolvConfPaths missing %s: %v", want, defaultResolvConfPaths)
		}
	}
}
