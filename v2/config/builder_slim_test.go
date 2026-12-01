package config

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
)

func buildTestOptions(t *testing.T, input string, hopt *HiddifyOptions) *option.Options {
	t.Helper()
	ctx := libbox.BaseContext(nil)
	var in option.Options
	if err := in.UnmarshalJSONContext(ctx, []byte(input)); err != nil {
		t.Fatalf("unmarshal input: %v", err)
	}
	built, err := BuildConfig(ctx, hopt, &ReadOptions{Options: &in})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	return built
}

func outboundByTag(options *option.Options, tag string) *option.Outbound {
	for i := range options.Outbounds {
		if options.Outbounds[i].Tag == tag {
			return &options.Outbounds[i]
		}
	}
	return nil
}

// TestBuildConfigNoClashAPI locks in the requirement that setExperimental no
// longer emits a ClashAPI block, while UnifiedDelay/CacheFile/Monitoring stay
// enabled independently of the (removed) EnableClashApi toggle.
func TestBuildConfigNoClashAPI(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableClashApi = true // must be ignored
	hopt.EnableTun = false
	input := `{"outbounds":[{"type":"vless","tag":"node","server":"example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"}]}`

	built := buildTestOptions(t, input, hopt)
	if built.Experimental == nil {
		t.Fatal("expected experimental options")
	}
	if built.Experimental.ClashAPI != nil {
		t.Error("ClashAPI must not be emitted in this build")
	}
	if built.Experimental.UnifiedDelay == nil || !built.Experimental.UnifiedDelay.Enabled {
		t.Error("UnifiedDelay should be enabled independently")
	}
	if built.Experimental.Monitoring == nil {
		t.Error("Monitoring should be enabled independently")
	}
	if built.Experimental.CacheFile == nil || !built.Experimental.CacheFile.Enabled {
		t.Error("CacheFile should be enabled independently")
	}
	if built.Experimental.CacheFile.StoreWARPConfig {
		t.Error("StoreWARPConfig must be false")
	}
}

// TestBuildConfigSingleURLTest verifies multi-node configs produce a URLTest
// group (not a balancer) with InterruptExistConnections disabled.
func TestBuildConfigSingleURLTest(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	input := `{"outbounds":[
		{"type":"vless","tag":"node-a","server":"a.example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"},
		{"type":"vless","tag":"node-b","server":"b.example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"}
	]}`

	built := buildTestOptions(t, input, hopt)

	urlTest := outboundByTag(built, OutboundURLTestTag)
	if urlTest == nil {
		t.Fatal("missing urltest outbound")
	}
	if urlTest.Type != C.TypeURLTest {
		t.Fatalf("expected urltest, got %s", urlTest.Type)
	}
	opts, ok := urlTest.Options.(*option.URLTestOutboundOptions)
	if !ok {
		t.Fatalf("unexpected urltest options type %T", urlTest.Options)
	}
	if opts.InterruptExistConnections {
		t.Error("InterruptExistConnections should be false")
	}
	if len(opts.Outbounds) != 2 {
		t.Errorf("expected 2 members, got %v", opts.Outbounds)
	}
	for _, out := range built.Outbounds {
		if out.Type == "balancer" {
			t.Fatal("balancer outbound must not be generated")
		}
	}
	if outboundByTag(built, OutboundSelectTag) == nil {
		t.Fatal("missing selector outbound")
	}
}

// TestBuildConfigSingleNodeNoURLTest ensures a single node yields no redundant
// urltest group, and the selector defaults to that node.
func TestBuildConfigSingleNodeNoURLTest(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	input := `{"outbounds":[{"type":"vless","tag":"only","server":"a.example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"}]}`

	built := buildTestOptions(t, input, hopt)
	if outboundByTag(built, OutboundURLTestTag) != nil {
		t.Error("single node should not produce a urltest group")
	}
	selector := outboundByTag(built, OutboundSelectTag)
	if selector == nil {
		t.Fatal("missing selector")
	}
	opts := selector.Options.(*option.SelectorOutboundOptions)
	if opts.Default != "only" {
		t.Errorf("expected default 'only', got %q", opts.Default)
	}
}

// TestBuildConfigTunOnlyInbound verifies that only tun-in is generated; the
// redirect/tproxy/mixed/dns inbounds were removed from the registry.
func TestBuildConfigTunOnlyInbound(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.MixedPort = 12334
	hopt.TProxyPort = 12335
	hopt.RedirectPort = 12336
	hopt.DirectPort = 12337
	input := `{"outbounds":[{"type":"vless","tag":"only","server":"a.example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"}]}`

	built := buildTestOptions(t, input, hopt)
	if len(built.Inbounds) != 1 {
		t.Fatalf("expected exactly 1 inbound, got %d: %+v", len(built.Inbounds), built.Inbounds)
	}
	if built.Inbounds[0].Type != C.TypeTun || built.Inbounds[0].Tag != InboundTUNTag {
		t.Fatalf("expected tun-in, got %s/%s", built.Inbounds[0].Type, built.Inbounds[0].Tag)
	}
}

// TestBuildConfigWireGuardEndpointSplitTunnel makes sure WireGuard endpoints are
// still emitted and that DNS honours the restricted-AllowedIPs split-tunnel rule.
func TestBuildConfigWireGuardEndpointSplitTunnel(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	input := `{
		"outbounds":[{"type":"vless","tag":"only","server":"a.example.com","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"}],
		"endpoints":[{
			"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"cHJpdmF0ZQ==",
			"peers":[{"address":"wg.example.com","port":51820,"public_key":"cHVibGlj","allowed_ips":["10.10.0.0/16"]}]
		}]
	}`

	built := buildTestOptions(t, input, hopt)
	var wg *option.Endpoint
	for i := range built.Endpoints {
		if built.Endpoints[i].Type == C.TypeWireGuard {
			wg = &built.Endpoints[i]
		}
	}
	if wg == nil {
		t.Fatal("wireguard endpoint missing")
	}
	if wg.Tag != "wg" {
		t.Fatalf("expected tag 'wg', got %q", wg.Tag)
	}

	// With a restricted AllowedIPs set, remote DNS must go direct.
	if built.DNS == nil {
		t.Fatal("missing DNS options")
	}
	var remoteDNS *option.DNSServerOptions
	for i := range built.DNS.Servers {
		if built.DNS.Servers[i].Tag == DNSRemoteTag {
			remoteDNS = &built.DNS.Servers[i]
		}
	}
	if remoteDNS == nil {
		t.Fatal("missing remote DNS server")
	}
	var detour string
	if remoteOpts, ok := remoteDNS.Options.(*option.RemoteDNSServerOptions); ok {
		detour = remoteOpts.DialerOptions.Detour
	} else if tlsOpts, ok := remoteDNS.Options.(*option.RemoteTLSDNSServerOptions); ok {
		detour = tlsOpts.DialerOptions.Detour
	} else {
		t.Fatalf("unexpected remote DNS options type %T", remoteDNS.Options)
	}
	if detour != OutboundDirectTag {
		t.Errorf("expected remote DNS detour %q, got %q", OutboundDirectTag, detour)
	}
}
