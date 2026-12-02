package tunnel

import (
	"context"
	"net"
	"strings"
	"testing"
)

type recordedCmd struct {
	stdin string
	name  string
	args  []string
}

type fakeCommandRunner struct {
	calls []recordedCmd
}

func (f *fakeCommandRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	f.calls = append(f.calls, recordedCmd{stdin: stdin, name: name, args: args})
	return nil
}

func TestCgroupScopeExpressions(t *testing.T) {
	if (CgroupScope{}).nftMatch() != "" || (CgroupScope{}).iptablesMatch() != nil {
		t.Fatal("zero scope must not add matches")
	}
	s := CgroupScope{Path: "/lagofast.slice/"}
	if got := s.nftMatch(); got != `socket cgroupv2 level 1 "lagofast.slice" ` {
		t.Fatalf("nftMatch = %q", got)
	}
	if got := (CgroupScope{Path: "a/b"}).Level(); got != 2 {
		t.Fatalf("Level = %d, want 2", got)
	}
}

func TestBuildScopeMarkNFTScript(t *testing.T) {
	_, cidr, _ := net.ParseCIDR("47.84.0.0/16")
	scope := CgroupScope{Path: "lagofast.slice"}

	mark := BuildScopeMarkNFTScript("", BypassSocketMark, ScopeRouteMark, []net.IP{net.ParseIP("1.2.3.4")}, []net.IPNet{*cidr}, scope)
	for _, want := range []string{
		"table ip lagofast_scope {",
		"type route hook output priority mangle; policy accept;",
		"meta mark 0x00004c46 return",
		"elements = { 1.2.3.4 }",
		`socket cgroupv2 level 1 "lagofast.slice" ip daddr @game_cidrs meta mark set 0x00004c47`,
	} {
		if !strings.Contains(mark, want) {
			t.Fatalf("mark script missing %q:\n%s", want, mark)
		}
	}
}

func TestScopeMarkerNFTLifecycle(t *testing.T) {
	runner := &fakeCommandRunner{}
	m, err := NewScopeMarker(BackendNFT, CgroupScope{Path: "lagofast.slice"}, runner)
	if err != nil {
		t.Fatal(err)
	}
	_, cidr, _ := net.ParseCIDR("47.84.0.0/16")
	ctx := context.Background()
	if err := m.Install(ctx, []net.IP{net.ParseIP("150.109.94.71")}, []net.IPNet{*cidr}); err != nil {
		t.Fatal(err)
	}
	if err := m.AddBypassIP(ctx, net.ParseIP("9.9.9.9")); err != nil {
		t.Fatal(err)
	}
	// Duplicate bypass IP should be skipped.
	if err := m.AddBypassIP(ctx, net.ParseIP("9.9.9.9")); err != nil {
		t.Fatal(err)
	}
	if err := m.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("calls = %d, want 3: %#v", len(runner.calls), runner.calls)
	}
	if runner.calls[0].name != "nft" || !strings.Contains(runner.calls[0].stdin, "elements = { 150.109.94.71 }") {
		t.Fatalf("unexpected install call: %#v", runner.calls[0])
	}
	if got := strings.Join(runner.calls[1].args, " "); got != "add element ip lagofast_scope bypass_ips { 9.9.9.9 }" {
		t.Fatalf("unexpected bypass call: %q", got)
	}
	if got := strings.Join(runner.calls[2].args, " "); got != "delete table ip lagofast_scope" {
		t.Fatalf("unexpected cleanup call: %q", got)
	}
}

func TestScopeMarkerIPTablesLifecycle(t *testing.T) {
	runner := &fakeCommandRunner{}
	m, err := NewScopeMarker(BackendIPTables, CgroupScope{Path: "lagofast"}, runner)
	if err != nil {
		t.Fatal(err)
	}
	_, cidr, _ := net.ParseCIDR("47.84.0.0/16")
	ctx := context.Background()
	if err := m.Install(ctx, nil, []net.IPNet{*cidr}); err != nil {
		t.Fatal(err)
	}
	if err := m.AddBypassIP(ctx, net.ParseIP("9.9.9.9")); err != nil {
		t.Fatal(err)
	}
	if err := m.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	var joined []string
	for _, c := range runner.calls {
		joined = append(joined, strings.Join(append([]string{c.name}, c.args...), " "))
	}
	all := strings.Join(joined, "\n")
	for _, want := range []string{
		"iptables -t mangle -A LAGOFAST_SCOPE -d 47.84.0.0/16 -m cgroup --path lagofast -j MARK --set-mark 0x4c47",
		"iptables -t mangle -A OUTPUT -j LAGOFAST_SCOPE",
		"iptables -t mangle -I LAGOFAST_SCOPE 3 -d 9.9.9.9/32 -j RETURN",
		"iptables -t mangle -X LAGOFAST_SCOPE",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
}
