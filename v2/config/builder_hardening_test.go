package config

import (
	"net/netip"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// ---------------------------------------------------------------------------
// WP-2.4 builder hardening tests: default selection, URLTest membership,
// BlockAds DNS ordering and the split-tunnel WireGuard isolation rules.
// ---------------------------------------------------------------------------

const twoVlessRealityAndSplitWireGuardInput = `{
	"outbounds":[
		{
			"type":"vless","tag":"reality-a","server":"a.example.com","server_port":443,
			"uuid":"00000000-0000-0000-0000-000000000000",
			"tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true},
				"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"0123abcd"}}
		},
		{
			"type":"vless","tag":"reality-b","server":"b.example.com","server_port":443,
			"uuid":"00000000-0000-0000-0000-000000000000",
			"tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true},
				"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"0123abcd"}}
		}
	],
	"endpoints":[{
		"type":"wireguard","tag":"wg-split","address":["10.0.0.2/32"],"private_key":"cHJpdmF0ZQ==",
		"peers":[{"address":"wg.example.com","port":51820,"public_key":"cHVibGlj","allowed_ips":["192.168.10.0/24"]}]
	}]
}`

const defaultTagVLESSInput = `{
	"outbounds":[{
		"type":"vless","tag":"node §default§","server":"proxy.example.com","server_port":443,
		"uuid":"00000000-0000-0000-0000-000000000000"
	}]
}`

func urlTestOutbound(t *testing.T, options *option.Options) *option.URLTestOutboundOptions {
	t.Helper()
	outbound := outboundByTag(options, OutboundURLTestTag)
	if outbound == nil {
		return nil
	}
	urlTestOptions, ok := outbound.Options.(*option.URLTestOutboundOptions)
	if !ok {
		t.Fatalf("unexpected URLTest options type %T", outbound.Options)
	}
	return urlTestOptions
}

func selectorOutbound(t *testing.T, options *option.Options) *option.SelectorOutboundOptions {
	t.Helper()
	outbound := outboundByTag(options, OutboundSelectTag)
	if outbound == nil {
		t.Fatal("missing select outbound")
	}
	selectorOptions, ok := outbound.Options.(*option.SelectorOutboundOptions)
	if !ok {
		t.Fatalf("unexpected selector options type %T", outbound.Options)
	}
	return selectorOptions
}

func containsTag(tags []string, tag string) bool {
	for _, item := range tags {
		if item == tag {
			return true
		}
	}
	return false
}

// A mixed profile with a single testable VLESS Reality outbound must default to
// that outbound, never to the restricted split-tunnel WireGuard endpoint, and
// must not create a `lowest` group with a single member.
func TestMixedSingleVLESSAndSplitWireGuardDefault(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	built := buildTestOptions(t, mixedSplitWireGuardAndVLESSInput, hopt)

	if urlTest := urlTestOutbound(t, built); urlTest != nil {
		t.Fatalf("expected no %q group for a single testable outbound, got %+v", OutboundURLTestTag, urlTest)
	}
	selector := selectorOutbound(t, built)
	if selector.Default != "reality-node" {
		t.Fatalf("expected select default %q, got %q", "reality-node", selector.Default)
	}
	if !containsTag(selector.Outbounds, "wg-split") {
		t.Error("the split-tunnel WireGuard endpoint must stay selectable")
	}
	// WG CIDRs are pinned to the WireGuard endpoint, not the selector.
	if outbound := routeOutboundForCIDR(built, "192.168.10.0/24"); outbound != "wg-split" {
		t.Errorf("expected WG CIDR routed to %q, got %q", "wg-split", outbound)
	}
	if built.Route.Final != OutboundSelectTag {
		t.Errorf("expected route final %q, got %q", OutboundSelectTag, built.Route.Final)
	}
}

// Two testable VLESS Reality outbounds plus one restricted split-tunnel
// WireGuard endpoint: `lowest` must contain only the VLESS tags, use
// Tolerance 50, and be the default selection.
func TestMixedTwoVLESSAndSplitWireGuardURLTest(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	built := buildTestOptions(t, twoVlessRealityAndSplitWireGuardInput, hopt)

	urlTest := urlTestOutbound(t, built)
	if urlTest == nil {
		t.Fatalf("expected a %q group", OutboundURLTestTag)
	}
	if containsTag(urlTest.Outbounds, "wg-split") {
		t.Errorf("restricted split-tunnel WireGuard must be excluded from %q, got %v", OutboundURLTestTag, urlTest.Outbounds)
	}
	if !containsTag(urlTest.Outbounds, "reality-a") || !containsTag(urlTest.Outbounds, "reality-b") {
		t.Errorf("expected both VLESS tags in %q, got %v", OutboundURLTestTag, urlTest.Outbounds)
	}
	if len(urlTest.Outbounds) != 2 {
		t.Errorf("expected exactly 2 URLTest members, got %v", urlTest.Outbounds)
	}
	if urlTest.Tolerance != 50 {
		t.Errorf("expected URLTest tolerance 50, got %d", urlTest.Tolerance)
	}
	selector := selectorOutbound(t, built)
	if selector.Default != OutboundURLTestTag {
		t.Errorf("expected select default %q, got %q", OutboundURLTestTag, selector.Default)
	}
	if outbound := routeOutboundForCIDR(built, "192.168.10.0/24"); outbound != "wg-split" {
		t.Errorf("expected WG CIDR routed to %q, got %q", "wg-split", outbound)
	}
	if built.Route.Final != OutboundSelectTag {
		t.Errorf("expected route final %q, got %q", OutboundSelectTag, built.Route.Final)
	}
}

// A "§default§" marker must select the full tag string, not the literal marker.
func TestExplicitDefaultMarker(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	built := buildTestOptions(t, defaultTagVLESSInput, hopt)

	selector := selectorOutbound(t, built)
	if selector.Default == "§default§" {
		t.Fatal("select default must not be the literal §default§ marker")
	}
	if selector.Default != "node §default§" {
		t.Fatalf("expected select default %q, got %q", "node §default§", selector.Default)
	}
	if !containsTag(selector.Outbounds, "node §default§") {
		t.Errorf("expected the tagged outbound in the selector, got %v", selector.Outbounds)
	}
}

// BlockAds must register the predefined DNS reject rule before the catch-all
// dns-remote rule, otherwise it is unreachable dead code.
func TestBlockAdsDNSRejectBeforeCatchAll(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	hopt.BlockAds = true
	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	rejectIndex := dnsRejectRuleIndex(built)
	if rejectIndex < 0 {
		t.Fatal("missing predefined DNS reject rule for BlockAds")
	}
	remoteIndex := dnsRouteIndex(built, DNSRemoteTag)
	if remoteIndex < 0 {
		t.Fatal("missing catch-all dns-remote rule")
	}
	if rejectIndex > remoteIndex {
		t.Fatalf("BlockAds DNS reject rule (%d) must precede the catch-all dns-remote rule (%d)", rejectIndex, remoteIndex)
	}
	if !hasRuleSet(built, "geosite-ads") {
		t.Error("missing geosite-ads rule-set")
	}
}

// Pure split-tunnel WireGuard falls back to `direct` and must not emit the
// redundant conditionless catch-all route rule.
func TestPureSplitTunnelFinalDirectNoCatchAllRule(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	built := buildTestOptions(t, splitTunnelWireGuardInput, hopt)

	if built.Route.Final != OutboundDirectTag {
		t.Fatalf("expected route final %q, got %q", OutboundDirectTag, built.Route.Final)
	}
	if index := conditionlessRouteRuleIndex(built); index >= 0 {
		t.Fatalf("unexpected conditionless catch-all route rule at index %d: %+v", index, built.Route.Rules[index].DefaultOptions.RawDefaultRule)
	}
	if outbound := routeOutboundForCIDR(built, "192.168.10.0/24"); outbound == "" {
		t.Error("expected the WG CIDR to be routed")
	}
}

// The default connection test URLs must never contain plaintext http targets.
func TestDefaultConnectionTestURLsAreHTTPSOnly(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	urls := built.Experimental.Monitoring.URLs
	if len(urls) == 0 {
		t.Fatal("expected connection test URLs")
	}
	for _, item := range urls {
		if !strings.HasPrefix(item, "https://") {
			t.Errorf("expected HTTPS-only connection test URL, got %q", item)
		}
		if strings.Contains(item, "captive.apple.com") {
			t.Errorf("plaintext captive portal probe must be removed, got %q", item)
		}
	}
	// The defaults must be deduplicated.
	seen := make(map[string]bool, len(urls))
	for _, item := range urls {
		if seen[item] {
			t.Errorf("duplicate connection test URL %q", item)
		}
		seen[item] = true
	}
	// The outbound URLTest group uses the same hardened list.
	outboundURLTest := outboundByTag(built, OutboundURLTestTag)
	if outboundURLTest != nil {
		urlTestOptions, ok := outboundURLTest.Options.(*option.URLTestOutboundOptions)
		if !ok {
			t.Fatalf("unexpected URLTest options type %T", outboundURLTest.Options)
		}
		for _, item := range urlTestOptions.URLs {
			if !strings.HasPrefix(item, "https://") {
				t.Errorf("outbound URLTest must be HTTPS-only, got %q", item)
			}
		}
		if !strings.HasPrefix(urlTestOptions.URL, "https://") {
			t.Errorf("outbound URLTest primary URL must be HTTPS, got %q", urlTestOptions.URL)
		}
	}

	// The default single URL itself must be HTTPS.
	if got := DefaultHiddifyOptions().ConnectionTestUrl; !strings.HasPrefix(got, "https://") {
		t.Errorf("default ConnectionTestUrl must be HTTPS, got %q", got)
	}
}

// An old persisted config may still carry a plaintext http ConnectionTestUrl
// and no explicit ConnectionTestUrls list. The emitted URLTest group must not
// inherit that plaintext probe: URL is used as the primary test target.
func TestURLTestPrimaryURLIsHTTPSForLegacyHTTPConfig(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	hopt.ConnectionTestUrl = "http://cp.cloudflare.com/"
	hopt.ConnectionTestUrls = nil
	built := buildTestOptions(t, twoVlessRealityAndSplitWireGuardInput, hopt)

	urlTest := urlTestOutbound(t, built)
	if urlTest == nil {
		t.Fatalf("expected a %q group", OutboundURLTestTag)
	}
	if !strings.HasPrefix(urlTest.URL, "https://") {
		t.Errorf("URLTest primary URL must be HTTPS even for a legacy http config, got %q", urlTest.URL)
	}
	if len(urlTest.URLs) == 0 {
		t.Fatal("expected URLTest probe URLs")
	}
	for _, item := range urlTest.URLs {
		if !strings.HasPrefix(item, "https://") {
			t.Errorf("URLTest probe URL must be HTTPS, got %q", item)
		}
	}
}

func dnsRejectRuleIndex(options *option.Options) int {
	for index, rule := range dnsRules(options) {
		if rule.Action != C.RuleActionTypePredefined {
			continue
		}
		if len(rule.RuleSet) == 0 {
			continue
		}
		for _, tag := range rule.RuleSet {
			if strings.Contains(tag, "ads") || strings.Contains(tag, "malware") {
				return index
			}
		}
	}
	return -1
}

// conditionlessRouteRuleIndex returns the index of a route rule that has no
// matching condition at all (a catch-all for the Final outbound).
func conditionlessRouteRuleIndex(options *option.Options) int {
	for index, rule := range options.Route.Rules {
		if rule.Type != C.RuleTypeDefault {
			continue
		}
		if rule.DefaultOptions.Action != C.RuleActionTypeRoute {
			continue
		}
		raw := rule.DefaultOptions.RawDefaultRule
		if len(raw.RuleSet) > 0 || len(raw.Domain) > 0 || len(raw.DomainSuffix) > 0 ||
			len(raw.DomainKeyword) > 0 || len(raw.DomainRegex) > 0 || len(raw.IPCIDR) > 0 ||
			len(raw.SourceIPCIDR) > 0 || len(raw.Port) > 0 || len(raw.SourcePort) > 0 ||
			len(raw.ProcessName) > 0 || len(raw.Protocol) > 0 || raw.IPIsPrivate ||
			len(raw.Network) > 0 || raw.ClashMode != "" || raw.RuleSetIPCIDRMatchSource ||
			raw.Invert {
			continue
		}
		return index
	}
	return -1
}

// ---------------------------------------------------------------------------
// Full-tunnel AllowedIPs shape: a provider may split 0.0.0.0/0 into the two
// /1 halves, which must be recognised as full-tunnel rather than split-tunnel.
// ---------------------------------------------------------------------------

func toPrefixes(cidrs []string) badoption.Listable[netip.Prefix] {
	prefixes := make(badoption.Listable[netip.Prefix], 0, len(cidrs))
	for _, cidr := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}

func TestRestrictedWireGuardCIDRsFullRangeHalves(t *testing.T) {
	wireGuardEndpoint := func(addresses []string, allowedIPs []string) option.Endpoint {
		return option.Endpoint{
			Type: C.TypeWireGuard,
			Tag:  "wg",
			Options: &option.WireGuardEndpointOptions{
				Address:    toPrefixes(addresses),
				PrivateKey: "cHJpdmF0ZQ==",
				Peers: []option.WireGuardPeer{{
					Address:    "wg.example.com",
					Port:       51820,
					PublicKey:  "cHVibGlj",
					AllowedIPs: toPrefixes(allowedIPs),
				}},
			},
		}
	}

	tests := []struct {
		name       string
		allowedIPs []string
		wantNil    bool
		wantCIDRs  []string
	}{
		{
			name:       "IPv4 /1 halves are full-tunnel",
			allowedIPs: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantNil:    true,
		},
		{
			name:       "IPv6 /1 halves are full-tunnel",
			allowedIPs: []string{"::/1", "8000::/1"},
			wantNil:    true,
		},
		{
			name:       "single /0 prefix is full-tunnel",
			allowedIPs: []string{"0.0.0.0/0"},
			wantNil:    true,
		},
		{
			name:       "restricted LAN range stays split-tunnel",
			allowedIPs: []string{"10.0.0.0/8"},
			wantNil:    false,
			wantCIDRs:  []string{"10.0.0.0/8"},
		},
		{
			name:       "single /1 half stays split-tunnel",
			allowedIPs: []string{"0.0.0.0/1"},
			wantNil:    false,
			wantCIDRs:  []string{"0.0.0.0/1"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint := wireGuardEndpoint([]string{"10.0.0.2/32"}, test.allowedIPs)
			cidrs := restrictedWireGuardCIDRs([]option.Endpoint{endpoint})
			if test.wantNil {
				if cidrs != nil {
					t.Fatalf("restrictedWireGuardCIDRs() = %v, want nil (full tunnel)", cidrs)
				}
				if isRestrictedWireGuardEndpoint(endpoint) {
					t.Fatal("isRestrictedWireGuardEndpoint() = true, want false for full tunnel")
				}
				return
			}
			if len(cidrs) != len(test.wantCIDRs) {
				t.Fatalf("restrictedWireGuardCIDRs() = %v, want %v", cidrs, test.wantCIDRs)
			}
			for index, want := range test.wantCIDRs {
				if cidrs[index] != want {
					t.Fatalf("restrictedWireGuardCIDRs()[%d] = %q, want %q", index, cidrs[index], want)
				}
			}
			if !isRestrictedWireGuardEndpoint(endpoint) {
				t.Fatal("isRestrictedWireGuardEndpoint() = false, want true for split tunnel")
			}
		})
	}
}

func TestBlockAdsRouteRejectPrecedesChinaSplitAndUsesDirectDetourInPureSplit(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = false
	hopt.Region = "cn"
	hopt.BlockAds = true
	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	adIdx := routeRuleIndexForRuleSet(built, "geosite-ads")
	cnIdx := routeRuleIndexForDomainSuffix(built, ".cn")
	if adIdx < 0 || cnIdx < 0 || adIdx >= cnIdx {
		t.Fatalf("expected BlockAds route reject (%d) before .cn direct rule (%d)", adIdx, cnIdx)
	}

	pureBuilt := buildTestOptions(t, splitTunnelWireGuardInput, hopt)
	for _, rs := range pureBuilt.Route.RuleSet {
		if rs.Tag == "geosite-ads" && rs.RemoteOptions.DownloadDetour != OutboundDirectTag {
			t.Fatalf("expected pure split-tunnel BlockAds detour %q, got %q", OutboundDirectTag, rs.RemoteOptions.DownloadDetour)
		}
	}

	emptyRegionOpt := DefaultHiddifyOptions()
	emptyRegionOpt.EnableTun = false
	emptyRegionOpt.Region = ""
	emptyRegionBuilt := buildTestOptions(t, vlessRealityCNInput, emptyRegionOpt)
	if hasRuleSet(emptyRegionBuilt, "geosite-") {
		t.Fatal("empty region must not enable china split ruleset")
	}
}

func TestSplitTunnelTestURLWiredToMonitoringWithoutEnteringLowest(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{name: "https", in: "https://internal.example", want: "https://internal.example"},
		{name: "http allowed inside tunnel", in: "http://192.168.1.1", want: "http://192.168.1.1"},
		{name: "trimmed", in: "  https://internal.example/health  ", want: "https://internal.example/health"},
		{name: "empty", in: "", want: ""},
		{name: "non-http rejected", in: "ftp://internal.example", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hopt := DefaultHiddifyOptions()
			hopt.EnableTun = false
			hopt.SplitTunnelTestUrl = tc.in
			built := buildTestOptions(t, splitTunnelWireGuardInput, hopt)
			if got := built.Experimental.Monitoring.SplitTunnelURL; got != tc.want {
				t.Fatalf("Monitoring.SplitTunnelURL = %q, want %q", got, tc.want)
			}
		})
	}
}
