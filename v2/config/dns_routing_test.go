package config

import (
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
)

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

func dnsServerByTag(options *option.Options, tag string) *option.DNSServerOptions {
	if options == nil || options.DNS == nil {
		return nil
	}
	for i := range options.DNS.Servers {
		if options.DNS.Servers[i].Tag == tag {
			return &options.DNS.Servers[i]
		}
	}
	return nil
}

// dnsServerURL returns the "server" (or "server:port") a DNS server dials.
func dnsServerURL(t *testing.T, server *option.DNSServerOptions) string {
	t.Helper()
	switch opts := server.Options.(type) {
	case *option.RemoteHTTPSDNSServerOptions:
		return joinHostPort(opts.Server, opts.ServerPort)
	case *option.RemoteTLSDNSServerOptions:
		return joinHostPort(opts.Server, opts.ServerPort)
	case *option.RemoteDNSServerOptions:
		return joinHostPort(opts.Server, opts.ServerPort)
	default:
		t.Fatalf("unexpected DNS server options type %T", server.Options)
		return ""
	}
}

func joinHostPort(host string, port uint16) string {
	if port == 0 {
		return host
	}
	return host + ":" + itoa(int(port))
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

// dnsServerDetour returns the outbound a remote DNS server is dialled through.
func dnsServerDetour(t *testing.T, server *option.DNSServerOptions) string {
	t.Helper()
	if server == nil {
		t.Fatal("nil DNS server")
	}
	switch opts := server.Options.(type) {
	case *option.RemoteHTTPSDNSServerOptions:
		return opts.DialerOptions.Detour
	case *option.RemoteTLSDNSServerOptions:
		return opts.DialerOptions.Detour
	case *option.RemoteDNSServerOptions:
		return opts.DialerOptions.Detour
	case *option.LocalDNSServerOptions:
		return opts.DialerOptions.Detour
	default:
		t.Fatalf("unexpected DNS server options type %T", server.Options)
		return ""
	}
}

func dnsServerType(t *testing.T, server *option.DNSServerOptions) string {
	t.Helper()
	if server == nil {
		t.Fatal("nil DNS server")
	}
	return server.Type
}

// dnsRules is the flattened list of default DNS rules.
func dnsRules(options *option.Options) []option.DefaultDNSRule {
	var rules []option.DefaultDNSRule
	for _, rule := range options.DNS.Rules {
		rules = append(rules, rule.DefaultOptions)
	}
	return rules
}

// dnsRouteOf finds the first DNS rule whose action routes to `server`.
func dnsRouteOf(options *option.Options, server string) *option.DefaultDNSRule {
	for _, rule := range dnsRules(options) {
		if rule.Action == C.RuleActionTypeRoute && rule.RouteOptions.Server == server {
			return &rule
		}
	}
	return nil
}

// dnsRouteIndex returns the index of the first DNS rule routing to `server`.
func dnsRouteIndex(options *option.Options, server string) int {
	for i, rule := range dnsRules(options) {
		if rule.Action == C.RuleActionTypeRoute && rule.RouteOptions.Server == server {
			return i
		}
	}
	return -1
}

// dnsRouteIndexForDomain returns the index of the first DNS rule routing to
// `server` that matches the given domain suffix.
func dnsRouteIndexForDomain(options *option.Options, server string, suffix string) int {
	for i, rule := range dnsRules(options) {
		if rule.Action != C.RuleActionTypeRoute || rule.RouteOptions.Server != server {
			continue
		}
		for _, s := range rule.DomainSuffix {
			if s == suffix {
				return i
			}
		}
		for _, d := range rule.Domain {
			if d == suffix || d == strings.TrimPrefix(suffix, ".") {
				return i
			}
		}
	}
	return -1
}

// dnsRouteIndexForRuleSet returns the index of the first DNS rule routing to
// `server` that matches the given rule-set tag.
func dnsRouteIndexForRuleSet(options *option.Options, server string, ruleSet string) int {
	for i, rule := range dnsRules(options) {
		if rule.Action != C.RuleActionTypeRoute || rule.RouteOptions.Server != server {
			continue
		}
		for _, tag := range rule.RuleSet {
			if tag == ruleSet {
				return i
			}
		}
	}
	return -1
}

// routeRuleIndexForDomainSuffix returns the index of the first route rule
// matching the given domain suffix.
func routeRuleIndexForDomainSuffix(options *option.Options, suffix string) int {
	for i, rule := range options.Route.Rules {
		for _, s := range rule.DefaultOptions.DomainSuffix {
			if s == suffix {
				return i
			}
		}
	}
	return -1
}

// routeRuleIndexForCIDR returns the index of the first route rule matching the
// exact CIDR list.
func routeRuleIndexForCIDR(options *option.Options, cidr string) int {
	for i, rule := range options.Route.Rules {
		for _, item := range rule.DefaultOptions.IPCIDR {
			if item == cidr {
				return i
			}
		}
	}
	return -1
}

// routeRuleIndexForPrivate returns the index of the ip_is_private rule.
func routeRuleIndexForPrivate(options *option.Options) int {
	for i, rule := range options.Route.Rules {
		if rule.DefaultOptions.IPIsPrivate {
			return i
		}
	}
	return -1
}

// routeRuleIndexForRuleSet returns the index of the first route rule matching
// any of the given rule-set tags.
func routeRuleIndexForRuleSet(options *option.Options, ruleSet string) int {
	for i, rule := range options.Route.Rules {
		for _, tag := range rule.DefaultOptions.RuleSet {
			if tag == ruleSet {
				return i
			}
		}
	}
	return -1
}

// routeOutboundForCIDR returns the outbound of the rule matching the CIDR.
func routeOutboundForCIDR(options *option.Options, cidr string) string {
	index := routeRuleIndexForCIDR(options, cidr)
	if index < 0 {
		return ""
	}
	return options.Route.Rules[index].DefaultOptions.RouteOptions.Outbound
}

func ruleSetTags(options *option.Options) []string {
	var tags []string
	for _, ruleset := range options.Route.RuleSet {
		tags = append(tags, ruleset.Tag)
	}
	return tags
}

func hasRuleSet(options *option.Options, tag string) bool {
	for _, ruleset := range options.Route.RuleSet {
		if ruleset.Tag == tag {
			return true
		}
	}
	return false
}

func tunAddresses(t *testing.T, options *option.Options) []string {
	t.Helper()
	for _, inbound := range options.Inbounds {
		if inbound.Type != C.TypeTun {
			continue
		}
		tunOptions, ok := inbound.Options.(*option.TunInboundOptions)
		if !ok {
			t.Fatalf("unexpected tun options type %T", inbound.Options)
		}
		addresses := make([]string, 0, len(tunOptions.Address))
		for _, prefix := range tunOptions.Address {
			addresses = append(addresses, prefix.String())
		}
		return addresses
	}
	return nil
}

// assertNoRewriteTTL guards the removal of the 24h TTL rewrite poison.
func assertNoRewriteTTL(t *testing.T, options *option.Options) {
	t.Helper()
	for i, rule := range dnsRules(options) {
		if rule.RouteOptions.RewriteTTL != nil {
			t.Errorf("dns rule[%d] must not rewrite TTL, got %d", i, *rule.RouteOptions.RewriteTTL)
		}
	}
}

// assertHardenedCache asserts the poisoned-cache fixes.
func assertHardenedCache(t *testing.T, options *option.Options) {
	t.Helper()
	if options.DNS == nil {
		t.Fatal("missing DNS options")
	}
	if options.DNS.DisableExpire {
		t.Error("DisableExpire must be false so real upstream TTLs are honoured")
	}
	if !options.DNS.IndependentCache {
		t.Error("IndependentCache must be true (also on iOS) to isolate dns-direct from dns-remote")
	}
	if options.DNS.CacheCapacity != 2048 {
		t.Errorf("expected CacheCapacity 2048, got %d", options.DNS.CacheCapacity)
	}
}

const vlessRealityCNInput = `{
	"outbounds":[{
		"type":"vless","tag":"reality-node","server":"proxy.example.com","server_port":443,
		"uuid":"00000000-0000-0000-0000-000000000000",
		"tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true},
			"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"0123abcd"}}
	}]
}`

const splitTunnelWireGuardInput = `{
	"endpoints":[{
		"type":"wireguard","tag":"wg-split","address":["10.0.0.2/32"],"private_key":"cHJpdmF0ZQ==",
		"peers":[{"address":"wg.example.com","port":51820,"public_key":"cHVibGlj","allowed_ips":["192.168.10.0/24"]}]
	}]
}`

const mixedSplitWireGuardAndVLESSInput = `{
	"outbounds":[{
		"type":"vless","tag":"reality-node","server":"proxy.example.com","server_port":443,
		"uuid":"00000000-0000-0000-0000-000000000000",
		"tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true},
			"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"0123abcd"}}
	}],
	"endpoints":[{
		"type":"wireguard","tag":"wg-split","address":["10.0.0.2/32"],"private_key":"cHJpdmF0ZQ==",
		"peers":[{"address":"wg.example.com","port":51820,"public_key":"cHVibGlj","allowed_ips":["192.168.10.0/24"]}]
	}]
}`

// ---------------------------------------------------------------------------
// scenario 1: VLESS Reality + Region cn + ipv4_only
// ---------------------------------------------------------------------------

func TestScenario1VLESSRealityChinaSplit(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.Region = "cn"
	hopt.IPv6Mode = option.DomainStrategy(C.DomainStrategyIPv4Only)

	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	// TUN must not carry any IPv6 address in ipv4_only mode.
	addresses := tunAddresses(t, built)
	if len(addresses) != 1 || addresses[0] != "172.19.0.1/28" {
		t.Fatalf("expected only the IPv4 TUN address, got %v", addresses)
	}

	// Cache hardening.
	assertHardenedCache(t, built)
	assertNoRewriteTTL(t, built)

	// Effective strategy is forced to ipv4_only everywhere.
	if built.DNS.Strategy != option.DomainStrategy(C.DomainStrategyIPv4Only) {
		t.Errorf("expected DNS strategy ipv4_only, got %v", built.DNS.Strategy)
	}
	if built.Route.DefaultDomainResolver.Strategy != option.DomainStrategy(C.DomainStrategyIPv4Only) {
		t.Errorf("expected resolver strategy ipv4_only, got %v", built.Route.DefaultDomainResolver.Strategy)
	}
	for i, rule := range dnsRules(built) {
		if rule.Action != C.RuleActionTypeRoute {
			continue
		}
		if rule.RouteOptions.Strategy != option.DomainStrategy(C.DomainStrategyIPv4Only) {
			t.Errorf("dns rule[%d] strategy is %v, expected ipv4_only", i, rule.RouteOptions.Strategy)
		}
	}

	// Default resolver must use the direct pool (no proxy-loop).
	if built.Route.DefaultDomainResolver.Server != DNSDirectTag {
		t.Errorf("expected DefaultDomainResolver %q, got %q", DNSDirectTag, built.Route.DefaultDomainResolver.Server)
	}

	// Proxy server domain is pinned to dns-direct + fallback, and it is the
	// highest priority rule set.
	first := dnsRules(built)[0]
	if len(first.Domain) != 1 || first.Domain[0] != "proxy.example.com" {
		t.Fatalf("expected proxy server domain as the first DNS rule, got %+v", first.RawDefaultDNSRule)
	}
	if first.RouteOptions.Server != DNSDirectTag || !first.RouteOptions.BypassIfFailed {
		t.Errorf("proxy server domain must use %q with BypassIfFailed", DNSDirectTag)
	}
	second := dnsRules(built)[1]
	if second.RouteOptions.Server != DNSDirectFallbackTag || second.RouteOptions.BypassIfFailed {
		t.Errorf("proxy server domain fallback must use %q without BypassIfFailed", DNSDirectFallbackTag)
	}

	// Domestic domain suffix + geosite-cn go direct.
	if idx := dnsRouteIndexForDomain(built, DNSDirectTag, ".cn"); idx < 0 {
		t.Error("missing .cn -> dns-direct rule")
	}
	if idx := dnsRouteIndexForRuleSet(built, DNSDirectTag, "geosite-cn"); idx < 0 {
		t.Error("missing geosite-cn -> dns-direct rule")
	}

	// Unknown/overseas domains go through the proxied encrypted DoH pool.
	remoteIndex := dnsRouteIndex(built, DNSRemoteTag)
	if remoteIndex < 0 {
		t.Fatal("missing catch-all dns-remote rule")
	}
	remoteRule := dnsRules(built)[remoteIndex]
	if !remoteRule.RouteOptions.BypassIfFailed {
		t.Error("catch-all dns-remote rule must set BypassIfFailed")
	}
	if built.DNS.Final != DNSRemoteTagFallback {
		t.Errorf("expected DNS final %q, got %q", DNSRemoteTagFallback, built.DNS.Final)
	}
	// The catch-all remote rule must be the last route rule.
	if last := dnsRules(built)[len(dnsRules(built))-1]; last.RouteOptions.Server != DNSRemoteTag {
		t.Errorf("expected dns-remote to be the last DNS rule, got %q", last.RouteOptions.Server)
	}

	// The proxied DNS pool is dialled through the selector, the direct pool is not.
	if detour := dnsServerDetour(t, dnsServerByTag(built, DNSRemoteTag)); detour != OutboundMainDetour {
		t.Errorf("dns-remote detour is %q, expected %q", detour, OutboundMainDetour)
	}
	if detour := dnsServerDetour(t, dnsServerByTag(built, DNSDirectTag)); detour != "" {
		t.Errorf("dns-direct detour is %q, expected empty (pure direct)", detour)
	}
	if detour := dnsServerDetour(t, dnsServerByTag(built, DNSDirectFallbackTag)); detour != "" {
		t.Errorf("dns-direct-fallback detour is %q, expected empty (pure direct)", detour)
	}

	// BypassLAN is active and sits between the WG rules and the domestic rules.
	privateIndex := routeRuleIndexForPrivate(built)
	if privateIndex < 0 {
		t.Fatal("missing ip_is_private bypass rule")
	}
	if cnIndex := routeRuleIndexForDomainSuffix(built, ".cn"); cnIndex <= privateIndex {
		t.Errorf("expected the .cn direct rule after BypassLAN (%d), got %d", privateIndex, cnIndex)
	}

	// RuleSets are present and final stays on the proxy.
	for _, tag := range []string{"geosite-cn", "geoip-cn"} {
		if !hasRuleSet(built, tag) {
			t.Errorf("missing rule-set %q", tag)
		}
	}
	if built.Route.Final != OutboundMainDetour {
		t.Errorf("expected route final %q, got %q", OutboundMainDetour, built.Route.Final)
	}

	// Rule-set download must be proxied.
	for _, ruleset := range built.Route.RuleSet {
		if ruleset.Tag != "geosite-cn" && ruleset.Tag != "geoip-cn" {
			continue
		}
		if ruleset.RemoteOptions.DownloadDetour != OutboundSelectTag {
			t.Errorf("rule-set %q download detour is %q", ruleset.Tag, ruleset.RemoteOptions.DownloadDetour)
		}
	}

	// Route rule ordering: port-53 hijack-dns, sniff, protocol-dns hijack-dns, (no WG CIDR), BypassLAN, .cn, rule_set.
	if built.Route.Rules[0].DefaultOptions.Action != C.RuleActionTypeHijackDNS || len(built.Route.Rules[0].DefaultOptions.Port) != 1 || built.Route.Rules[0].DefaultOptions.Port[0] != 53 {
		t.Errorf("first route rule must be port-53 hijack-dns, got %+v", built.Route.Rules[0].DefaultOptions)
	}
	if built.Route.Rules[1].DefaultOptions.Action != C.RuleActionTypeSniff {
		t.Errorf("second route rule must be sniff, got %v", built.Route.Rules[1].DefaultOptions.Action)
	}
	if built.Route.Rules[2].DefaultOptions.Action != C.RuleActionTypeHijackDNS {
		t.Errorf("third route rule must be hijack-dns, got %v", built.Route.Rules[2].DefaultOptions.Action)
	}
	if built.Route.Rules[3].DefaultOptions.IPIsPrivate != true {
		t.Errorf("expected BypassLAN directly after hijack-dns, got %+v", built.Route.Rules[3].DefaultOptions.RawDefaultRule)
	}
}

// ---------------------------------------------------------------------------
// scenario 2: VLESS Reality + Region other (global proxy)
// ---------------------------------------------------------------------------

func TestScenario2VLESSRealityGlobalProxy(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.Region = "other"
	hopt.IPv6Mode = option.DomainStrategy(C.DomainStrategyIPv4Only)

	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	assertHardenedCache(t, built)
	assertNoRewriteTTL(t, built)

	// Domestic rule-sets are not loaded in global mode.
	if hasRuleSet(built, "geosite-cn") {
		t.Error("geosite-cn must not be loaded in global proxy mode")
	}
	if hasRuleSet(built, "geoip-cn") {
		t.Error("geoip-cn must not be loaded in global proxy mode")
	}
	if idx := routeRuleIndexForRuleSet(built, "geosite-cn"); idx >= 0 {
		t.Error("no geosite-cn route rule expected in global proxy mode")
	}
	if idx := routeRuleIndexForDomainSuffix(built, ".cn"); idx >= 0 {
		t.Error("no .cn direct rule expected in global proxy mode")
	}

	// Proxy server domain still resolves directly.
	first := dnsRules(built)[0]
	if len(first.Domain) != 1 || first.Domain[0] != "proxy.example.com" {
		t.Fatalf("expected proxy server domain as the first DNS rule, got %+v", first.RawDefaultDNSRule)
	}
	if first.RouteOptions.Server != DNSDirectTag {
		t.Errorf("expected proxy server domain via %q, got %q", DNSDirectTag, first.RouteOptions.Server)
	}

	// Everything else goes through the proxied DoH pool, with the fallback final.
	remoteIndex := dnsRouteIndex(built, DNSRemoteTag)
	if remoteIndex < 0 {
		t.Fatal("missing catch-all dns-remote rule")
	}
	if built.DNS.Final != DNSRemoteTagFallback {
		t.Errorf("expected DNS final %q, got %q", DNSRemoteTagFallback, built.DNS.Final)
	}
	if detour := dnsServerDetour(t, dnsServerByTag(built, DNSRemoteTag)); detour != OutboundMainDetour {
		t.Errorf("dns-remote must travel through %q, got %q", OutboundMainDetour, detour)
	}
	if detour := dnsServerDetour(t, dnsServerByTag(built, DNSRemoteTagFallback)); detour != OutboundMainDetour {
		t.Errorf("dns-remote-fallback must travel through %q, got %q", OutboundMainDetour, detour)
	}

	if built.Route.Final != OutboundMainDetour {
		t.Errorf("expected route final %q, got %q", OutboundMainDetour, built.Route.Final)
	}

	// BypassLAN still applies.
	if routeRuleIndexForPrivate(built) < 0 {
		t.Error("missing ip_is_private bypass rule")
	}
}

// ---------------------------------------------------------------------------
// scenario 3: pure split-tunnel WireGuard + Region cn
// ---------------------------------------------------------------------------

func TestScenario3PureSplitTunnelWireGuard(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.Region = "cn"
	hopt.IPv6Mode = option.DomainStrategy(C.DomainStrategyIPv4Only)

	built := buildTestOptions(t, splitTunnelWireGuardInput, hopt)

	if !isPureSplitTunnelWireGuard(built) {
		t.Fatal("expected a pure split-tunnel WireGuard profile")
	}
	assertHardenedCache(t, built)
	assertNoRewriteTTL(t, built)

	// Everything outside the tunnel CIDRs is direct.
	if built.Route.Final != OutboundDirectTag {
		t.Errorf("expected route final %q, got %q", OutboundDirectTag, built.Route.Final)
	}

	// The WG CIDR is routed through the selector and sits before BypassLAN.
	cidrIndex := routeRuleIndexForCIDR(built, "192.168.10.0/24")
	if cidrIndex < 0 {
		t.Fatal("missing 192.168.10.0/24 route rule")
	}
	if outbound := routeOutboundForCIDR(built, "192.168.10.0/24"); outbound != OutboundMainDetour {
		t.Errorf("expected WG CIDR via %q, got %q", OutboundMainDetour, outbound)
	}
	if privateIndex := routeRuleIndexForPrivate(built); privateIndex < 0 || privateIndex < cidrIndex {
		t.Errorf("expected the WG CIDR (%d) before BypassLAN (%d)", cidrIndex, privateIndex)
	}

	// Domestic rule-sets must not be downloaded through the private WG link.
	if hasRuleSet(built, "geosite-cn") || hasRuleSet(built, "geoip-cn") {
		t.Errorf("pure split-tunnel mode must not load cn rule-sets, got %v", ruleSetTags(built))
	}
	if idx := routeRuleIndexForRuleSet(built, "geosite-cn"); idx >= 0 {
		t.Error("pure split-tunnel mode must not emit geosite-cn route rules")
	}

	// DNS only ever uses the domestic encrypted direct pool.
	for i, rule := range dnsRules(built) {
		if rule.Action != C.RuleActionTypeRoute {
			continue
		}
		if rule.RouteOptions.Server != DNSDirectTag && rule.RouteOptions.Server != DNSDirectFallbackTag {
			t.Errorf("dns rule[%d] routes to %q, expected only the direct pool", i, rule.RouteOptions.Server)
		}
	}
	if built.DNS.Final != DNSDirectFallbackTag {
		t.Errorf("expected DNS final %q, got %q", DNSDirectFallbackTag, built.DNS.Final)
	}

	// The overseas resolvers must never be dialled directly.
	directURL := dnsServerURL(t, dnsServerByTag(built, DNSDirectTag))
	if !strings.Contains(directURL, "223.5.5.5") {
		t.Errorf("expected AliDNS DoH for dns-direct, got %q", directURL)
	}
	fallbackURL := dnsServerURL(t, dnsServerByTag(built, DNSDirectFallbackTag))
	if !strings.Contains(fallbackURL, "1.12.12.12") {
		t.Errorf("expected DNSPod DoH for dns-direct-fallback, got %q", fallbackURL)
	}
	for _, tag := range []string{DNSRemoteTag, DNSRemoteTagFallback} {
		if server := dnsServerByTag(built, tag); server != nil {
			t.Errorf("pure split-tunnel mode must not configure the overseas pool (%s = %s)", tag, dnsServerURL(t, server))
		}
	}

	// WG peer domain resolves directly too.
	first := dnsRules(built)[0]
	if len(first.Domain) != 1 || first.Domain[0] != "wg.example.com" {
		t.Fatalf("expected the WG peer domain as the first DNS rule, got %+v", first.RawDefaultDNSRule)
	}
	if first.RouteOptions.Server != DNSDirectTag || !first.RouteOptions.BypassIfFailed {
		t.Error("WG peer domain must use dns-direct with BypassIfFailed")
	}
}

// ---------------------------------------------------------------------------
// scenario 4: mixed split-tunnel WireGuard + VLESS Reality
// ---------------------------------------------------------------------------

func TestScenario4MixedSplitWireGuardAndVLESSReality(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.Region = "cn"
	hopt.IPv6Mode = option.DomainStrategy(C.DomainStrategyIPv4Only)

	built := buildTestOptions(t, mixedSplitWireGuardAndVLESSInput, hopt)

	// The presence of a real proxy outbound disqualifies the pure mode.
	if isPureSplitTunnelWireGuard(built) {
		t.Fatal("mixed profile must not be treated as a pure split tunnel")
	}

	// The VLESS Reality outbound keeps the default route.
	if built.Route.Final != OutboundMainDetour {
		t.Errorf("expected route final %q, got %q", OutboundMainDetour, built.Route.Final)
	}

	// The WG CIDR is pinned to its own endpoint, ahead of BypassLAN.
	cidrIndex := routeRuleIndexForCIDR(built, "192.168.10.0/24")
	if cidrIndex < 0 {
		t.Fatal("missing 192.168.10.0/24 route rule")
	}
	if outbound := routeOutboundForCIDR(built, "192.168.10.0/24"); outbound != "wg-split" {
		t.Errorf("expected the WG CIDR to route to %q, got %q", "wg-split", outbound)
	}
	if privateIndex := routeRuleIndexForPrivate(built); privateIndex < 0 || privateIndex <= cidrIndex {
		t.Errorf("expected the WG CIDR (%d) before BypassLAN (%d)", cidrIndex, privateIndex)
	}
	if cidrIndex != 3 {
		t.Errorf("expected the WG CIDR rule at index 3 (after port-53 hijack-dns/sniff/protocol hijack-dns), got %d", cidrIndex)
	}

	// Mixed mode still splits domestic traffic and keeps the proxied DNS.
	if !hasRuleSet(built, "geosite-cn") || !hasRuleSet(built, "geoip-cn") {
		t.Errorf("mixed cn profile must load the cn rule-sets, got %v", ruleSetTags(built))
	}
	if detour := dnsServerDetour(t, dnsServerByTag(built, DNSRemoteTag)); detour != OutboundMainDetour {
		t.Errorf("dns-remote detour is %q, expected %q", detour, OutboundMainDetour)
	}
	proxyDomainRule := dnsRules(built)[0]
	found := map[string]bool{}
	for _, domain := range proxyDomainRule.Domain {
		found[domain] = true
	}
	for _, want := range []string{"proxy.example.com", "wg.example.com"} {
		if !found[want] {
			t.Errorf("expected %q in the highest priority DNS rule, got %v", want, proxyDomainRule.Domain)
		}
	}
	if proxyDomainRule.RouteOptions.Server != DNSDirectTag || !proxyDomainRule.RouteOptions.BypassIfFailed {
		t.Errorf("proxy/WG server domains must use %q with BypassIfFailed, got %q", DNSDirectTag, proxyDomainRule.RouteOptions.Server)
	}
}

// ---------------------------------------------------------------------------
// supporting unit tests
// ---------------------------------------------------------------------------

func TestExtractProxyServerDomains(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	built := buildTestOptions(t, mixedSplitWireGuardAndVLESSInput, hopt)

	domains := extractProxyServerDomains(built)
	want := map[string]bool{"proxy.example.com": true, "wg.example.com": true}
	if len(domains) != len(want) {
		t.Fatalf("expected %d domains, got %v", len(want), domains)
	}
	for _, domain := range domains {
		if !want[domain] {
			t.Errorf("unexpected domain %q", domain)
		}
	}
}

func TestExtractProxyServerDomainsSkipsIPLiterals(t *testing.T) {
	options := &option.Options{
		Outbounds: []option.Outbound{
			{Type: C.TypeVLESS, Tag: "ip-node", Options: &option.VLESSOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "1.2.3.4", ServerPort: 443},
			}},
			{Type: C.TypeVLESS, Tag: "v6-node", Options: &option.VLESSOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "2001:db8::1", ServerPort: 443},
			}},
			{Type: C.TypeVLESS, Tag: "domain-node", Options: &option.VLESSOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "Edge.Example.COM.", ServerPort: 443},
			}},
		},
		Endpoints: []option.Endpoint{
			{Type: C.TypeWireGuard, Tag: "wg", Options: &option.WireGuardEndpointOptions{
				Peers: []option.WireGuardPeer{
					{Address: "wg.example.com"},
					{Address: "9.9.9.9"},
					{Address: "wg.example.com"},
				},
			}},
		},
	}

	domains := extractProxyServerDomains(options)
	want := []string{"edge.example.com", "wg.example.com"}
	if len(domains) != len(want) {
		t.Fatalf("expected %v, got %v", want, domains)
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Errorf("domain[%d] = %q, expected %q", i, domains[i], want[i])
		}
	}
}

func TestIsPureSplitTunnelWireGuard(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	ctxInput := func(input string) *option.Options {
		return buildTestOptions(t, input, hopt)
	}

	if !isPureSplitTunnelWireGuard(ctxInput(splitTunnelWireGuardInput)) {
		t.Error("expected pure split tunnel for a WireGuard-only restricted profile")
	}
	if isPureSplitTunnelWireGuard(ctxInput(mixedSplitWireGuardAndVLESSInput)) {
		t.Error("mixed WireGuard + VLESS profile must not be pure")
	}
	if isPureSplitTunnelWireGuard(ctxInput(vlessRealityCNInput)) {
		t.Error("VLESS-only profile must not be pure split tunnel")
	}
	// Full-tunnel WireGuard (/0) is not a split tunnel.
	fullTunnel := `{"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],
		"private_key":"cHJpdmF0ZQ==",
		"peers":[{"address":"wg.example.com","port":51820,"public_key":"cHVibGlj","allowed_ips":["0.0.0.0/0"]}]}]}`
	if isPureSplitTunnelWireGuard(ctxInput(fullTunnel)) {
		t.Error("full-tunnel WireGuard must not be pure split tunnel")
	}
	if isPureSplitTunnelWireGuard(nil) {
		t.Error("nil options must not be pure split tunnel")
	}
}

func TestDefaultHiddifyOptionsHardened(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	if hopt.RemoteDnsAddress != "https://1.1.1.1/dns-query" {
		t.Errorf("unexpected remote DNS default %q", hopt.RemoteDnsAddress)
	}
	if hopt.DirectDnsAddress != "https://223.5.5.5/dns-query" {
		t.Errorf("unexpected direct DNS default %q", hopt.DirectDnsAddress)
	}
	if hopt.IPv6Mode != option.DomainStrategy(C.DomainStrategyIPv4Only) {
		t.Errorf("unexpected IPv6Mode default %v", hopt.IPv6Mode)
	}
	if !hopt.BypassLAN {
		t.Error("BypassLAN must default to true")
	}
	if hopt.MTU != 1400 {
		t.Errorf("unexpected MTU default %d", hopt.MTU)
	}
	if hopt.Region != "cn" {
		t.Errorf("unexpected Region default %q", hopt.Region)
	}
}

func TestDNSFallbackSelection(t *testing.T) {
	cases := []struct {
		name         string
		remote       string
		direct       string
		wantRemote   string
		wantFallback string
		wantDirect   string
		wantDirectFB string
	}{
		{
			name:         "defaults",
			remote:       "",
			direct:       "",
			wantRemote:   "1.1.1.1",
			wantFallback: "8.8.8.8",
			wantDirect:   "223.5.5.5",
			wantDirectFB: "1.12.12.12",
		},
		{
			name:         "remote already google primary",
			remote:       "https://8.8.8.8/dns-query",
			direct:       "https://1.12.12.12/dns-query",
			wantRemote:   "8.8.8.8",
			wantFallback: "1.0.0.1",
			wantDirect:   "1.12.12.12",
			wantDirectFB: "223.5.5.5",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hopt := DefaultHiddifyOptions()
			hopt.RemoteDnsAddress = tc.remote
			hopt.DirectDnsAddress = tc.direct
			built := buildTestOptions(t, vlessRealityCNInput, hopt)

			if got := dnsServerURL(t, dnsServerByTag(built, DNSRemoteTag)); !strings.Contains(got, tc.wantRemote) {
				t.Errorf("dns-remote = %q, expected %q", got, tc.wantRemote)
			}
			if got := dnsServerURL(t, dnsServerByTag(built, DNSRemoteTagFallback)); !strings.Contains(got, tc.wantFallback) {
				t.Errorf("dns-remote-fallback = %q, expected %q", got, tc.wantFallback)
			}
			if got := dnsServerURL(t, dnsServerByTag(built, DNSDirectTag)); !strings.Contains(got, tc.wantDirect) {
				t.Errorf("dns-direct = %q, expected %q", got, tc.wantDirect)
			}
			if got := dnsServerURL(t, dnsServerByTag(built, DNSDirectFallbackTag)); !strings.Contains(got, tc.wantDirectFB) {
				t.Errorf("dns-direct-fallback = %q, expected %q", got, tc.wantDirectFB)
			}
		})
	}
}

func TestLocalDNSServerDoesNotPreferGo(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	server := dnsServerByTag(built, DNSLocalTag)
	if server == nil {
		t.Fatal("missing dns-local server")
	}
	if dnsServerType(t, server) != C.DNSTypeLocal {
		t.Fatalf("expected local DNS type, got %q", server.Type)
	}
	localOptions, ok := server.Options.(*option.LocalDNSServerOptions)
	if !ok {
		t.Fatalf("unexpected local DNS options type %T", server.Options)
	}
	if localOptions.PreferGo {
		t.Error("PreferGo must be false to avoid /etc/resolv.conf failures on iOS cellular")
	}
}

func TestTunIPv6GatedByMode(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.IPv6Mode = option.DomainStrategy(C.DomainStrategyIPv4Only)
	built := buildTestOptions(t, vlessRealityCNInput, hopt)
	addresses := tunAddresses(t, built)
	for _, address := range addresses {
		if strings.Contains(address, ":") {
			t.Errorf("ipv4_only mode must not install an IPv6 TUN address, got %v", addresses)
		}
	}

	hopt.IPv6Mode = option.DomainStrategy(C.DomainStrategyPreferIPv6)
	built = buildTestOptions(t, vlessRealityCNInput, hopt)
	addresses = tunAddresses(t, built)
	found := false
	for _, address := range addresses {
		if strings.HasPrefix(address, "fdfe:dcba:9876::1") {
			found = true
		}
	}
	if isIPv6Supported() && !found {
		t.Errorf("expected an IPv6 TUN address in prefer_ipv6 mode, got %v", addresses)
	}
}

func TestDNSDefaultsUseDoHOverTunnel(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	built := buildTestOptions(t, vlessRealityCNInput, hopt)

	for _, tag := range []string{DNSRemoteTag, DNSRemoteTagFallback} {
		server := dnsServerByTag(built, tag)
		if server == nil {
			t.Fatalf("missing %s", tag)
		}
		if dnsServerType(t, server) != C.DNSTypeHTTPS {
			t.Errorf("%s must be DoH, got %q", tag, server.Type)
		}
	}
	for _, tag := range []string{DNSDirectTag, DNSDirectFallbackTag} {
		server := dnsServerByTag(built, tag)
		if server == nil {
			t.Fatalf("missing %s", tag)
		}
		if dnsServerType(t, server) != C.DNSTypeHTTPS {
			t.Errorf("%s must be DoH by default, got %q", tag, server.Type)
		}
	}
	if !hasRuleSet(built, "geosite-cn") {
		t.Error("default cn profile must load geosite-cn")
	}
}

// TestBuiltConfigsPassSingboxValidation feeds every scenario through sing-box's
// real option checker, so a schema mistake in the DNS/route plan fails here and
// not at tunnel start on device.
func TestBuiltConfigsPassSingboxValidation(t *testing.T) {
	cases := []struct {
		name  string
		input string
		hopt  func() *HiddifyOptions
	}{
		{"china-split", vlessRealityCNInput, func() *HiddifyOptions {
			hopt := DefaultHiddifyOptions()
			hopt.EnableTun = true
			hopt.Region = "cn"
			return hopt
		}},
		{"global-proxy", vlessRealityCNInput, func() *HiddifyOptions {
			hopt := DefaultHiddifyOptions()
			hopt.EnableTun = true
			hopt.Region = "other"
			return hopt
		}},
		{"pure-split-wireguard", splitTunnelWireGuardInput, func() *HiddifyOptions {
			hopt := DefaultHiddifyOptions()
			hopt.EnableTun = true
			hopt.Region = "cn"
			return hopt
		}},
		{"mixed-wireguard-vless", mixedSplitWireGuardAndVLESSInput, func() *HiddifyOptions {
			hopt := DefaultHiddifyOptions()
			hopt.EnableTun = true
			hopt.Region = "cn"
			return hopt
		}},
		{"china-split-block-ads", vlessRealityCNInput, func() *HiddifyOptions {
			hopt := DefaultHiddifyOptions()
			hopt.EnableTun = true
			hopt.Region = "cn"
			hopt.BlockAds = true
			return hopt
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			built := buildTestOptions(t, testCase.input, testCase.hopt())
			if err := libbox.CheckConfigOptions(built); err != nil {
				t.Fatalf("sing-box rejected the generated config: %v", err)
			}
		})
	}
}
