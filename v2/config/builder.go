package config

import (
	context "context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	sdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	DNSRemoteTag         = "dns-remote"
	DNSRemoteTagFallback = "dns-remote-fallback"
	DNSLocalTag          = "dns-local"
	DNSStaticTag         = "dns-static"
	DNSDirectTag         = "dns-direct"
	DNSDirectFallbackTag = "dns-direct-fallback"
	// DNSBlockTag        = "dns-block"

	// Legacy aliases kept for callers/tests that still use the old names.
	DNSMultiDirectTag = DNSDirectTag
	DNSMultiRemoteTag = DNSRemoteTag

	OutboundDirectTag = "direct §hide§"
	OutboundBypassTag = "bypass §hide§"
	// OutboundBlockTag          = "block §hide§"
	OutboundSelectTag         = "select"
	OutboundURLTestTag        = "lowest"
	OutboundDNSTag            = "dns-out §hide§"
	OutboundDirectFragmentTag = "direct-fragment §hide§"

	InboundTUNTag = "tun-in"
)

var (
	OutboundMainDetour     = OutboundSelectTag
	PredefinedOutboundTags = []string{OutboundDirectTag, OutboundBypassTag, OutboundSelectTag, OutboundURLTestTag, OutboundDNSTag, OutboundDirectFragmentTag}
)

// TODO include selectors
func BuildConfig(ctx context.Context, hopts *HiddifyOptions, inputOpt *ReadOptions) (*option.Options, error) {

	input, err := ReadSingOptions(ctx, inputOpt)
	if err != nil {
		return nil, err
	}

	var options option.Options
	if hopts.EnableFullConfig {
		options.Inbounds = input.Inbounds
		options.DNS = input.DNS
		options.Route = input.Route
	}

	setExperimental(&options, hopts)

	setLog(&options, hopts)
	staticIPs := make(map[string][]string)
	// setNTP(&options)
	if err := setOutbounds(&options, input, hopts, &staticIPs); err != nil {
		return nil, err
	}
	setInbound(&options, hopts)
	if err := setDns(&options, hopts, &staticIPs); err != nil {
		return nil, err
	}

	if err := setRoutingOptions(&options, hopts); err != nil {
		return nil, err
	}

	return &options, nil
}

func setNTP(options *option.Options) {
	options.NTP = &option.NTPOptions{
		Enabled:       true,
		ServerOptions: option.ServerOptions{ServerPort: 123, Server: "time.apple.com"},
		Interval:      badoption.Duration(12 * time.Hour),
		DialerOptions: option.DialerOptions{
			Detour: OutboundDirectTag,
		},
	}
}

func getHostnameIfNotIP(inp string) (string, error) {
	if inp == "" {
		return "", fmt.Errorf("empty hostname: %s", inp)
	}
	if net.ParseIP(strings.Trim(inp, "[]")) == nil {
		inp2 := inp
		if !strings.Contains(inp, "://") {
			inp2 = "http://" + inp
		}
		u, err := url.Parse(inp2)
		if err != nil {
			return inp, nil
		}
		if net.ParseIP(strings.Trim(u.Host, "[]")) == nil {
			return u.Host, nil
		}
	}
	return "", fmt.Errorf("not a hostname: %s", inp)
}

func setOutbounds(options *option.Options, input *option.Options, opt *HiddifyOptions, staticIPs *map[string][]string) error {
	var outbounds []option.Outbound
	var endpoints []option.Endpoint
	var tags []string
	OutboundMainDetour = OutboundSelectTag
	for _, out := range input.Outbounds {

		if contains(PredefinedOutboundTags, out.Tag) {
			continue
		}
		outbound, err := patchOutbound(out, *opt, staticIPs)
		if err != nil {
			return err
		}
		out = *outbound

		switch out.Type {
		case C.TypeBlock, C.TypeDNS:
			continue
		case C.TypeSelector, C.TypeURLTest:
			continue
		case C.TypeCustom:
			continue
		default:

			if contains([]string{"direct", "bypass", "block"}, out.Tag) {
				continue
			}
			if !strings.Contains(out.Tag, "§hide§") {
				tags = append(tags, out.Tag)
			}
			outbounds = append(outbounds, out)
		}
	}

	for _, end := range input.Endpoints {
		if contains(PredefinedOutboundTags, end.Tag) {
			continue
		}

		out, err := patchEndpoint(&end, *opt, staticIPs)
		if err != nil {
			return err
		}

		if !strings.Contains(out.Tag, "§hide§") {
			tags = append(tags, out.Tag)
		}

		endpoints = append(endpoints, *out)
	}
	testURLs := effectiveConnectionTestURLs(opt)
	if len(tags) == 0 {
		return fmt.Errorf("no outbounds or endpoints found")
	}

	// A single URLTest group replaces the previous balancer + URLTest +
	// round-robin trio. The balancer outbound is not part of this slim build.
	//
	// Restricted split-tunnel WireGuard endpoints are excluded from the latency
	// group: probing an Internet URL through a tunnel that only carries a few
	// private CIDRs can never succeed (SkipURLTest returns true for them), so
	// including them would permanently pin `lowest` to a dead member and hijack
	// the default selection in a mixed WireGuard + VLESS Reality profile.
	urlTestTags := make([]string, 0, len(tags))
	for _, tag := range tags {
		isRestrictedEndpoint := false
		for _, endpoint := range endpoints {
			if endpoint.Tag == tag && isRestrictedWireGuardEndpoint(endpoint) {
				isRestrictedEndpoint = true
				break
			}
		}
		if !isRestrictedEndpoint {
			urlTestTags = append(urlTestTags, tag)
		}
	}

	// URLTest.URL is the primary probe and must be HTTPS even when an
	// old persisted config still carries a plaintext http ConnectionTestUrl:
	// the hardened list filters http out, so its first entry is the best
	// censored-network-safe choice.
	urlTestURL := opt.ConnectionTestUrl
	if len(testURLs) > 0 {
		urlTestURL = testURLs[0]
	}
	urlTest := option.Outbound{
		Type: C.TypeURLTest,
		Tag:  OutboundURLTestTag,
		Options: &option.URLTestOutboundOptions{
			Outbounds:                 urlTestTags,
			URL:                       urlTestURL,
			URLs:                      testURLs,
			Interval:                  badoption.Duration(opt.URLTestInterval.Duration()),
			IdleTimeout:               badoption.Duration(opt.URLTestInterval.Duration().Nanoseconds() * 3),
			Tolerance:                 50,
			InterruptExistConnections: false,
		},
	}

	// An explicit §default§ marker always wins. Otherwise prefer the latency
	// group, then a single testable outbound (so VLESS beats a restricted
	// split-tunnel WireGuard endpoint), then the only remaining tag.
	explicitDefault := ""
	for _, tag := range tags {
		if strings.Contains(tag, "§default§") {
			explicitDefault = tag
			break
		}
	}

	selectorTags := tags
	if len(urlTestTags) > 1 {
		outbounds = append([]option.Outbound{urlTest}, outbounds...)
		selectorTags = append([]string{urlTest.Tag}, selectorTags...)
	}

	var defaultSelect string
	switch {
	case explicitDefault != "":
		defaultSelect = explicitDefault
	case len(urlTestTags) > 1:
		defaultSelect = urlTest.Tag
	case len(urlTestTags) > 0:
		defaultSelect = urlTestTags[0]
	default:
		defaultSelect = tags[0]
	}

	selector := option.Outbound{
		Type: C.TypeSelector,
		Tag:  OutboundSelectTag,
		Options: &option.SelectorOutboundOptions{
			Outbounds:                 selectorTags,
			Default:                   defaultSelect,
			InterruptExistConnections: true,
		},
	}
	outbounds = append([]option.Outbound{selector}, outbounds...)

	options.Endpoints = endpoints
	options.Outbounds = append(
		outbounds,
		[]option.Outbound{
			{
				Tag:     OutboundDirectTag,
				Type:    C.TypeDirect,
				Options: &option.DirectOutboundOptions{},
			},
		}...,
	)

	return nil
}

// defaultConnectionTestURLs returns the HTTPS-only, deduplicated URL test
// targets. Plaintext http:// targets (including the historic
// http://captive.apple.com default) are dropped: they can be transparently
// hijacked by captive portals and report a false "healthy" result, and some
// networks block port 80 entirely.
func defaultConnectionTestURLs(connectionTestURL string) []string {
	candidates := removeDuplicateStr([]string{
		connectionTestURL,
		"https://www.gstatic.com/generate_204",
		"https://cp.cloudflare.com",
		"https://www.google.com/generate_204",
	})
	urls := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate == "" || !strings.HasPrefix(strings.ToLower(candidate), "https://") {
			continue
		}
		urls = append(urls, candidate)
	}
	return urls
}

func removeDuplicateStr(strSlice []string) []string {
	allKeys := make(map[string]bool, len(strSlice))
	list := make([]string, 0, len(strSlice))
	for _, item := range strSlice {
		if allKeys[item] {
			continue
		}
		allKeys[item] = true
		list = append(list, item)
	}
	return list
}

// isRestrictedWireGuardEndpoint reports whether an endpoint is a split-tunnel
// WireGuard endpoint: it has at least one AllowedIPs prefix and the peers do
// not cover the full IPv4 or IPv6 range.
func isRestrictedWireGuardEndpoint(ep option.Endpoint) bool {
	if ep.Type != C.TypeWireGuard {
		return false
	}
	var wgOptions *option.WireGuardEndpointOptions
	switch opts := ep.Options.(type) {
	case *option.WireGuardEndpointOptions:
		wgOptions = opts
	case option.WireGuardEndpointOptions:
		wgOptions = &opts
	default:
		return false
	}
	if wgOptions == nil {
		return false
	}
	if wireGuardPeerAllowsFullRange(wgOptions.Peers) {
		return false
	}
	hasPrefix := false
	for _, peer := range wgOptions.Peers {
		if len(peer.AllowedIPs) > 0 {
			hasPrefix = true
			break
		}
	}
	return hasPrefix
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func effectiveConnectionTestURLs(hopt *HiddifyOptions) []string {
	if len(hopt.ConnectionTestUrls) > 0 {
		out := make([]string, len(hopt.ConnectionTestUrls))
		copy(out, hopt.ConnectionTestUrls)
		return out
	}
	return defaultConnectionTestURLs(hopt.ConnectionTestUrl)
}

func effectiveSplitTunnelTestURL(hopt *HiddifyOptions) string {
	raw := strings.TrimSpace(hopt.SplitTunnelTestUrl)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		return raw
	default:
		return ""
	}
}

func setExperimental(options *option.Options, hopt *HiddifyOptions) {
	testURLs := effectiveConnectionTestURLs(hopt)
	// UnifiedDelay, CacheFile and Monitoring are enabled unconditionally now
	// that the Clash API is no longer part of the build. CacheFile combats
	// repeated rule-set downloads; Monitoring drives URLTest/group state.
	options.Experimental = &option.ExperimentalOptions{
		UnifiedDelay: &option.UnifiedDelayOptions{
			Enabled: true,
		},
		CacheFile: &option.CacheFileOptions{
			Enabled:         true,
			StoreWARPConfig: false,
			Path:            "data/clash.db",
		},
		Monitoring: &option.MonitoringOptions{
			URLs:           testURLs,
			SplitTunnelURL: effectiveSplitTunnelTestURL(hopt),
			Interval:       badoption.Duration(hopt.URLTestInterval.Duration()),
			DebounceWindow: badoption.Duration(time.Millisecond * 500),
			IdleTimeout:    badoption.Duration(hopt.URLTestInterval.Duration().Nanoseconds() * 3),
		},
	}
}

func setLog(options *option.Options, opt *HiddifyOptions) {
	options.Log = &option.LogOptions{
		Level:        opt.LogLevel,
		Output:       opt.LogFile,
		Disabled:     false,
		Timestamp:    false,
		DisableColor: true,
	}
}
func isIPv6Supported() bool {
	if C.IsIos || C.IsDarwin {
		return true
	}
	_, err := net.ResolveIPAddr("ip6", "::1")
	return err == nil
}

// tunInboundAddresses returns the TUN interface addresses. IPv6 is only
// installed when the user explicitly asked for an IPv6-capable mode and the
// platform supports it: advertising an IPv6 address also installs an IPv6
// default route, which blackholes DNS on v4-only networks.
func tunInboundAddresses(hopt *HiddifyOptions) []netip.Prefix {
	addresses := []netip.Prefix{netip.MustParsePrefix("172.19.0.1/28")}
	if isIPv6Enabled(hopt) {
		addresses = append(addresses, netip.MustParsePrefix("fdfe:dcba:9876::1/126"))
	}
	return addresses
}

// isIPv6Enabled reports whether the TUN interface should carry IPv6.
func isIPv6Enabled(hopt *HiddifyOptions) bool {
	if hopt.IPv6Mode == option.DomainStrategy(C.DomainStrategyIPv4Only) {
		return false
	}
	return isIPv6Supported()
}

func hasWireGuardEndpoint(options *option.Options) bool {
	if options == nil {
		return false
	}
	for _, ep := range options.Endpoints {
		if ep.Type == C.TypeWireGuard {
			return true
		}
	}
	return false
}

func setInbound(options *option.Options, hopt *HiddifyOptions) {
	// This build ships only the TUN inbound. redirect/tproxy/mixed/dns inbounds
	// were removed from the registry, so generating them would fail at startup.
	if hopt.EnableTun {
		mtu := hopt.MTU
		// On iOS, VLESS-only profiles can safely use a 4064B utun MTU (halving/thirding
		// packet copies over the system stack). Keep 1400 when WireGuard is present so
		// inner packets do not fragment against WG's 1280 MTU.
		if C.IsIos && !hasWireGuardEndpoint(options) && (mtu == 0 || mtu == 1400) {
			mtu = 4064
		}
		opts := option.TunInboundOptions{
			Stack:       hopt.TUNStack,
			MTU:         mtu,
			AutoRoute:   true,
			StrictRoute: hopt.StrictRoute,
			Address:     tunInboundAddresses(hopt),
			UDPTimeout:  option.UDPTimeoutCompat(60 * time.Second),
		}
		tunInbound := option.Inbound{
			Type: C.TypeTun,
			Tag:  InboundTUNTag,

			Options: &opts,
		}
		options.Inbounds = append(options.Inbounds, tunInbound)
	}
}

// wireGuardPeerAllowsFullRange reports whether the peers cover the entire IPv4
// or the entire IPv6 Internet. Both route shapes are accepted: a single /0
// prefix, or the two /1 halves that together form the same range (some
// providers split 0.0.0.0/0 into 0.0.0.0/1 + 128.0.0.0/1).
func wireGuardPeerAllowsFullRange(peers []option.WireGuardPeer) bool {
	var (
		ipv4HalfLow  bool
		ipv4HalfHigh bool
		ipv6HalfLow  bool
		ipv6HalfHigh bool
	)
	for _, peer := range peers {
		for _, allowedIP := range peer.AllowedIPs {
			if !allowedIP.IsValid() {
				continue
			}
			addr := allowedIP.Addr().Unmap()
			bits := allowedIP.Bits()
			if bits == 0 {
				// 0.0.0.0/0 or ::/0
				return true
			}
			switch {
			case addr == netip.MustParseAddr("0.0.0.0") && bits == 1:
				ipv4HalfLow = true
			case addr == netip.MustParseAddr("128.0.0.0") && bits == 1:
				ipv4HalfHigh = true
			case addr == netip.IPv6Unspecified() && bits == 1:
				ipv6HalfLow = true
			case addr == netip.MustParseAddr("8000::") && bits == 1:
				ipv6HalfHigh = true
			}
		}
	}
	return (ipv4HalfLow && ipv4HalfHigh) || (ipv6HalfLow && ipv6HalfHigh)
}

// restrictedWireGuardCIDRs returns the union of peer AllowedIPs across all
// wireguard endpoints, or nil when any peer allows the full range (a /0
// prefix, or both /1 halves of a family). A restricted set indicates
// split-tunnel intent: only these CIDRs should enter the tunnel.
func restrictedWireGuardCIDRs(endpoints []option.Endpoint) []string {
	var cidrs []string
	for _, ep := range endpoints {
		if ep.Type != C.TypeWireGuard {
			continue
		}
		var wgOptions *option.WireGuardEndpointOptions
		switch opts := ep.Options.(type) {
		case *option.WireGuardEndpointOptions:
			wgOptions = opts
		case option.WireGuardEndpointOptions:
			wgOptions = &opts
		default:
			continue
		}
		if wireGuardPeerAllowsFullRange(wgOptions.Peers) {
			// full-range present, not a split tunnel
			return nil
		}
		for _, peer := range wgOptions.Peers {
			for _, allowedIP := range peer.AllowedIPs {
				cidrs = append(cidrs, allowedIP.String())
			}
		}
	}
	return cidrs
}

// proxyOutboundTypes are outbound types that actually carry proxied traffic.
// Everything else (select/urltest/direct/block/dns) is plumbing, not a proxy.
var proxyOutboundTypes = map[string]bool{
	C.TypeVLESS:        true,
	C.TypeVMess:        true,
	C.TypeTrojan:       true,
	C.TypeShadowsocks:  true,
	C.TypeShadowTLS:    true,
	C.TypeHysteria:     true,
	C.TypeHysteria2:    true,
	C.TypeTUIC:         true,
	C.TypeAnyTLS:       true,
	C.TypeSOCKS:        true,
	C.TypeHTTP:         true,
	C.TypeSSH:          true,
	C.TypeTor:          true,
	C.TypeNaive:        true,
	C.TypeMieru:        true,
	C.TypeShadowsocksR: true,
	C.TypeWireGuard:    true,
	C.TypeWARP:         true,
	C.TypePsiphon:      true,
}

// isPureSplitTunnelWireGuard reports whether the profile is a WireGuard-only
// split tunnel: at least one restricted AllowedIPs set and no real proxy
// outbound. In that mode there is no path to an overseas resolver, so the DNS
// plan must stay entirely on the domestic direct pool and the route Final must
// be `direct`.
//
// A profile that mixes a split-tunnel WireGuard endpoint with a VLESS Reality
// outbound is NOT pure: the proxy still carries the default route, so Final
// must stay on the proxy and only the WG CIDRs are pinned to the endpoint.
func isPureSplitTunnelWireGuard(options *option.Options) bool {
	if options == nil {
		return false
	}
	if len(restrictedWireGuardCIDRs(options.Endpoints)) == 0 {
		return false
	}
	for _, outbound := range options.Outbounds {
		if proxyOutboundTypes[outbound.Type] {
			return false
		}
	}
	return true
}

// splitTunnelRouteOutbound returns the outbound that should receive the
// split-tunnel CIDRs.
//
// A pure split-tunnel profile routes them through the main selector (whose only
// member is the WG endpoint). A mixed profile pins them to the exact WireGuard
// endpoint so the co-existing VLESS Reality outbound keeps its selected target.
func splitTunnelRouteOutbound(options *option.Options, pure bool) string {
	if pure {
		return OutboundMainDetour
	}
	if tag := splitTunnelEndpointTag(options); tag != "" {
		return tag
	}
	return OutboundMainDetour
}

// splitTunnelEndpointTag returns the tag of the WireGuard endpoint that owns
// the restricted AllowedIPs, or "" when there is none.
func splitTunnelEndpointTag(options *option.Options) string {
	if options == nil {
		return ""
	}
	for _, endpoint := range options.Endpoints {
		if endpoint.Tag == "" {
			continue
		}
		if isRestrictedWireGuardEndpoint(endpoint) {
			return endpoint.Tag
		}
	}
	return ""
}

// blockAdsRuleSetURLs maps a local tag to its binary rule-set URL.
var blockAdsRuleSetURLs = []struct {
	tag string
	url string
}{
	{"geosite-ads", "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-category-ads-all.srs"},
	{"geosite-malware", "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-malware.srs"},
	{"geosite-phishing", "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-phishing.srs"},
	{"geosite-cryptominers", "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-cryptominers.srs"},
	{"geoip-malware", "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geoip-malware.srs"},
	{"geoip-phishing", "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geoip-phishing.srs"},
}

func blockAdsRuleSets(downloadDetour string) []option.RuleSet {
	rulesets := make([]option.RuleSet, 0, len(blockAdsRuleSetURLs))
	for _, entry := range blockAdsRuleSetURLs {
		rulesets = append(rulesets, option.RuleSet{
			Type:   C.RuleSetTypeRemote,
			Tag:    entry.tag,
			Format: C.RuleSetFormatBinary,
			RemoteOptions: option.RemoteRuleSet{
				URL:            entry.url,
				UpdateInterval: badoption.Duration(5 * time.Hour * 24),
				DownloadDetour: downloadDetour,
			},
		})
	}
	return rulesets
}

// blockAdsRuleSetTags is every block rule-set, used for the reject route rule.
func blockAdsRuleSetTags() []string {
	tags := make([]string, 0, len(blockAdsRuleSetURLs))
	for _, entry := range blockAdsRuleSetURLs {
		tags = append(tags, entry.tag)
	}
	return tags
}

// blockAdsDomainRuleSetTags is the domain-only subset, used for the DNS reject.
func blockAdsDomainRuleSetTags() []string {
	return []string{"geosite-ads", "geosite-malware", "geosite-phishing", "geosite-cryptominers"}
}

func setRoutingOptions(options *option.Options, hopt *HiddifyOptions) error {
	if options.DNS == nil {
		return E.New("dns options must be built before routing options")
	}

	var (
		dnsRules   []option.DefaultDNSRule
		routeRules []option.Rule
		rulesets   []option.RuleSet
	)

	splitTunnelCIDRs := restrictedWireGuardCIDRs(options.Endpoints)
	pureSplitTunnel := isPureSplitTunnelWireGuard(options)
	// Region "cn" (or another explicit country code) enables the domestic direct
	// ruleset split; empty or "other" is a full-tunnel proxy profile.
	chinaSplit := !pureSplitTunnel && hopt.Region != "" && hopt.Region != "other"

	strategy := effectiveStrategy(hopt)
	directStrategy := dnsRuleStrategy(hopt, hopt.DirectDnsDomainStrategy)
	remoteStrategy := dnsRuleStrategy(hopt, hopt.RemoteDnsDomainStrategy)

	// 1. Highest priority: the proxy server hostnames themselves. They must be
	// resolved by the direct DoH pool, never through the tunnel they open.
	dnsRules = append(dnsRules, proxyServerDomainDNSRules(options, hopt)...)

	// Route: fast-path port 53 directly into hijack-dns (avoids sniffing overhead
	// on standard DNS packets), then sniff TLS/HTTP/QUIC/DNS with a 150ms cap,
	// and hijack any non-53 plaintext DNS detected by the sniffer.
	routeRules = append(routeRules, option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{
				Port: []uint16{53},
			},
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeHijackDNS,
			},
		},
	})
	routeRules = append(routeRules, option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeSniff,
				SniffOptions: option.RouteActionSniff{
					Sniffer: badoption.Listable[string]{
						C.ProtocolTLS,
						C.ProtocolHTTP,
						C.ProtocolQUIC,
						C.ProtocolDNS,
					},
					Timeout: badoption.Duration(150 * time.Millisecond),
				},
			},
		},
	})
	routeRules = append(routeRules, option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{
				Protocol: []string{C.ProtocolDNS},
			},
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeHijackDNS,
			},
		},
	})

	// Route: split-tunnel WireGuard CIDRs enter their own endpoint. In a mixed
	// profile this must stay ahead of BypassLAN so private ranges are not
	// swallowed by the LAN direct rule, and Final stays on the proxy so a
	// co-existing VLESS Reality outbound keeps working.
	if len(splitTunnelCIDRs) > 0 {
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					IPCIDR: splitTunnelCIDRs,
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: splitTunnelRouteOutbound(options, pureSplitTunnel),
					},
				},
			},
		})
	}

	if hopt.BypassLAN {
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					IPIsPrivate: true,
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: OutboundDirectTag,
					},
				},
			},
		})
	}

	if hopt.BlockAds {
		// Ad/malware domains must be rejected BEFORE the catch-all DoH rules
		// below, and route reject must precede chinaSplit direct rules so
		// domestic ad/tracker domains/IPs are also blocked.
		blockAdsDetour := OutboundSelectTag
		if pureSplitTunnel {
			blockAdsDetour = OutboundDirectTag
		}
		rulesets = append(rulesets, blockAdsRuleSets(blockAdsDetour)...)
		rejectRCode := option.DNSRCode(sdns.RcodeRefused)
		dnsRules = append(dnsRules, option.DefaultDNSRule{
			RawDefaultDNSRule: option.RawDefaultDNSRule{
				RuleSet: blockAdsDomainRuleSetTags(),
			},
			DNSRuleAction: option.DNSRuleAction{
				Action: C.RuleActionTypePredefined,
				PredefinedOptions: option.DNSRouteActionPredefined{
					Rcode: &rejectRCode,
				},
			},
		})
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					RuleSet: blockAdsRuleSetTags(),
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeReject,
					RejectOptions: option.RejectActionOptions{
						Method: C.RuleActionRejectMethodDefault,
					},
				},
			},
		})
	}

	if pureSplitTunnel {
		// Domestic encrypted DoH for every query, whichever pool answers: the
		// 8.8.8.8 / 1.1.1.1 resolvers are unreachable without a proxy.
		dnsRules = append(dnsRules,
			routeDNSRule(option.RawDefaultDNSRule{}, DNSDirectTag, directStrategy, true),
		)
	} else if chinaSplit {
		// Domestic names (and geosite-cn members) resolve through AliDNS.
		domesticRaw := option.RawDefaultDNSRule{DomainSuffix: []string{"." + hopt.Region}}
		dnsRules = append(dnsRules,
			routeDNSRule(domesticRaw, DNSDirectTag, directStrategy, true),
			routeDNSRule(domesticRaw, DNSDirectFallbackTag, directStrategy, false),
			routeDNSRule(option.RawDefaultDNSRule{RuleSet: []string{"geosite-" + hopt.Region}}, DNSDirectTag, directStrategy, true),
			routeDNSRule(option.RawDefaultDNSRule{RuleSet: []string{"geosite-" + hopt.Region}}, DNSDirectFallbackTag, directStrategy, false),
		)

		rulesets = append(rulesets,
			option.RuleSet{
				Type:   C.RuleSetTypeRemote,
				Tag:    "geoip-" + hopt.Region,
				Format: C.RuleSetFormatBinary,
				RemoteOptions: option.RemoteRuleSet{
					URL:            "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geoip-" + hopt.Region + ".srs",
					UpdateInterval: badoption.Duration(5 * time.Hour * 24),
					DownloadDetour: OutboundSelectTag,
				},
			},
			option.RuleSet{
				Type:   C.RuleSetTypeRemote,
				Tag:    "geosite-" + hopt.Region,
				Format: C.RuleSetFormatBinary,
				RemoteOptions: option.RemoteRuleSet{
					URL:            "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geosite-" + hopt.Region + ".srs",
					UpdateInterval: badoption.Duration(5 * time.Hour * 24),
					DownloadDetour: OutboundSelectTag,
				},
			},
		)

		// Domestic traffic is direct; everything else keeps the proxy Final.
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					DomainSuffix: []string{"." + hopt.Region},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: OutboundDirectTag,
					},
				},
			},
		})
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					RuleSet: []string{
						"geosite-" + hopt.Region,
						"geoip-" + hopt.Region,
					},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: OutboundDirectTag,
					},
				},
			},
		})
	}

	if !pureSplitTunnel {
		// Every remaining (overseas / unknown) domain is resolved by the
		// encrypted DoH pool travelling inside the proxy tunnel, so the local
		// ISP and the GFW cannot poison the answer.
		dnsRules = append(dnsRules,
			routeDNSRule(option.RawDefaultDNSRule{}, DNSRemoteTag, remoteStrategy, true),
		)
	}

	if hopt.RouteOptions.BlockQuic {
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					Protocol: []string{C.ProtocolQUIC},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeReject,
					RejectOptions: option.RejectActionOptions{
						Method: C.RuleActionRejectMethodDefault,
					},
				},
			},
		})
	}

	finalOutbound := OutboundMainDetour
	if pureSplitTunnel {
		// Only the listed CIDRs belong to the tunnel; anything else (including
		// the encrypted DoH used to resolve them) must go out directly. Final
		// already does this, so no conditionless catch-all route rule is needed.
		finalOutbound = OutboundDirectTag
	}

	options.Route = &option.RouteOptions{
		Rules: routeRules,
		Final: finalOutbound,
		// iOS: must auto-detect+bind the physical interface, otherwise the
		// extension's own outbound sockets loop back into the TUN.
		AutoDetectInterface: !C.IsAndroid && (hopt.EnableTun || hopt.EnableTunService),
		DefaultDomainResolver: &option.DomainResolveOptions{
			// Proxy server domains, rule-set downloads and every other internal
			// lookup go through the direct DoH pool.
			Server:   DNSDirectTag,
			Strategy: strategy,
		},
		RuleSet:     rulesets,
		FindProcess: false,
	}

	for _, dnsRule := range dnsRules {
		if dnsRule.IsValid() {
			options.DNS.Rules = append(
				options.DNS.Rules,
				option.DNSRule{
					Type:           C.RuleTypeDefault,
					DefaultOptions: dnsRule,
				},
			)
		}
	}
	return nil
}
