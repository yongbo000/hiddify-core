package config

import (
	context "context"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"net/url"
	"strings"
	sync "sync"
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
	setInbound(&options, hopts)
	staticIPs := make(map[string][]string)
	// setNTP(&options)
	if err := setOutbounds(&options, input, hopts, &staticIPs); err != nil {
		return nil, err
	}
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
	if len(opt.ConnectionTestUrls) == 0 {
		opt.ConnectionTestUrls = []string{opt.ConnectionTestUrl, "https://www.google.com/generate_204", "http://captive.apple.com/generate_204", "https://cp.cloudflare.com"}
		if isBlockedConnectionTestUrl(opt.ConnectionTestUrl) {
			opt.ConnectionTestUrls = []string{opt.ConnectionTestUrl}
		}
	}
	if len(tags) == 0 {
		return fmt.Errorf("no outbounds or endpoints found")
	}

	// A single URLTest group replaces the previous balancer + URLTest +
	// round-robin trio. The balancer outbound is not part of this slim build.
	urlTest := option.Outbound{
		Type: C.TypeURLTest,
		Tag:  OutboundURLTestTag,
		Options: &option.URLTestOutboundOptions{
			Outbounds:                 tags,
			URL:                       opt.ConnectionTestUrl,
			URLs:                      opt.ConnectionTestUrls,
			Interval:                  badoption.Duration(opt.URLTestInterval.Duration()),
			IdleTimeout:               badoption.Duration(opt.URLTestInterval.Duration().Nanoseconds() * 3),
			Tolerance:                 1,
			InterruptExistConnections: false,
		},
	}

	defaultSelect := tags[0]
	for _, tag := range tags {
		if strings.Contains(tag, "§default§") {
			defaultSelect = "§default§"
		}
	}

	selectorTags := tags
	if len(tags) > 1 {
		outbounds = append([]option.Outbound{urlTest}, outbounds...)
		selectorTags = append([]string{urlTest.Tag}, selectorTags...)
		defaultSelect = urlTest.Tag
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

func isBlockedConnectionTestUrl(d string) bool {
	u, err := url.Parse(d)
	if err != nil {
		return false
	}
	return isBlockedDomain(u.Host)
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func setExperimental(options *option.Options, hopt *HiddifyOptions) {
	if len(hopt.ConnectionTestUrls) == 0 {
		hopt.ConnectionTestUrls = []string{hopt.ConnectionTestUrl, "http://captive.apple.com/generate_204", "https://cp.cloudflare.com", "https://google.com/generate_204"}
		if isBlockedConnectionTestUrl(hopt.ConnectionTestUrl) {
			hopt.ConnectionTestUrls = []string{hopt.ConnectionTestUrl}
		}
	}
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
			URLs:           hopt.ConnectionTestUrls,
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

func setInbound(options *option.Options, hopt *HiddifyOptions) {
	// This build ships only the TUN inbound. redirect/tproxy/mixed/dns inbounds
	// were removed from the registry, so generating them would fail at startup.
	if hopt.EnableTun {
		opts := option.TunInboundOptions{
			Stack:       hopt.TUNStack,
			MTU:         hopt.MTU,
			AutoRoute:   true,
			StrictRoute: hopt.StrictRoute,
			Address:     tunInboundAddresses(hopt),
		}
		tunInbound := option.Inbound{
			Type: C.TypeTun,
			Tag:  InboundTUNTag,

			Options: &opts,
		}
		options.Inbounds = append(options.Inbounds, tunInbound)
	}
}

// restrictedWireGuardCIDRs returns the union of peer AllowedIPs across all
// wireguard endpoints, or nil when any peer allows the full range (a /0
// prefix). A restricted set indicates split-tunnel intent: only these CIDRs
// should enter the tunnel.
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
		for _, peer := range wgOptions.Peers {
			for _, allowedIP := range peer.AllowedIPs {
				if allowedIP.Bits() == 0 {
					// full-range prefix present, not a split tunnel
					return nil
				}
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
	for _, endpoint := range options.Endpoints {
		if endpoint.Type != C.TypeWireGuard || endpoint.Tag == "" {
			continue
		}
		wgOptions, isWireGuard := endpoint.Options.(*option.WireGuardEndpointOptions)
		if !isWireGuard || wgOptions == nil {
			continue
		}
		restricted := false
		for _, peer := range wgOptions.Peers {
			for _, allowedIP := range peer.AllowedIPs {
				if allowedIP.Bits() == 0 {
					restricted = false
					goto nextEndpoint
				}
				restricted = true
			}
		}
		if restricted {
			return endpoint.Tag
		}
	nextEndpoint:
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

func blockAdsRuleSets() []option.RuleSet {
	rulesets := make([]option.RuleSet, 0, len(blockAdsRuleSetURLs))
	for _, entry := range blockAdsRuleSetURLs {
		rulesets = append(rulesets, option.RuleSet{
			Type:   C.RuleSetTypeRemote,
			Tag:    entry.tag,
			Format: C.RuleSetFormatBinary,
			RemoteOptions: option.RemoteRuleSet{
				URL:            entry.url,
				UpdateInterval: badoption.Duration(5 * time.Hour * 24),
				DownloadDetour: OutboundSelectTag,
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
	// Region "cn" enables the domestic direct ruleset split; any other region
	// is a full-tunnel proxy profile.
	chinaSplit := !pureSplitTunnel && hopt.Region != "other"

	strategy := effectiveStrategy(hopt)
	directStrategy := dnsRuleStrategy(hopt, hopt.DirectDnsDomainStrategy)
	remoteStrategy := dnsRuleStrategy(hopt, hopt.RemoteDnsDomainStrategy)

	// 1. Highest priority: the proxy server hostnames themselves. They must be
	// resolved by the direct DoH pool, never through the tunnel they open.
	dnsRules = append(dnsRules, proxyServerDomainDNSRules(options, hopt)...)

	// Route: sniffing first, then hijack plaintext DNS into the DNS module.
	routeRules = append(routeRules, option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeSniff,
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

	if hopt.BlockAds {
		rulesets = append(rulesets, blockAdsRuleSets()...)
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
		// the encrypted DoH used to resolve them) must go out directly.
		finalOutbound = OutboundDirectTag
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: OutboundDirectTag,
					},
				},
			},
		})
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

var (
	ipMaps      = map[string][]string{}
	ipMapsMutex sync.Mutex
)

func getIPs(domains ...string) []string {
	var wg sync.WaitGroup
	resChan := make(chan string, len(domains)*10) // Collect both IPv4 and IPv6
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	for _, d := range domains {
		wg.Add(1)
		go func(domain string) {
			defer wg.Done()
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", domain)
			if err != nil {
				return
			}
			for _, ip := range ips {
				ipStr := ip.String()
				if !isBlockedIP(ipStr) {
					resChan <- ipStr
				}
			}
		}(d)
	}

	go func() {
		wg.Wait()
		close(resChan)
	}()

	var res []string
	for ip := range resChan {
		res = append(res, ip)
	}
	if len(res) == 0 && ipMaps[domains[0]] != nil {
		return ipMaps[domains[0]]
	}
	ipMapsMutex.Lock()
	ipMaps[domains[0]] = res
	ipMapsMutex.Unlock()

	return res
}

func isBlockedDomain(domain string) bool {
	if strings.HasPrefix("full:", domain) {
		return false
	}
	if strings.Contains(domain, "instagram") || strings.Contains(domain, "facebook") || strings.Contains(domain, "telegram") || strings.Contains(domain, "t.me") {
		return true
	}
	ips := getIPs(domain)
	if len(ips) == 0 {
		// fmt.Println(err)
		return true
	}

	// // Print the IP addresses associated with the domain
	// fmt.Printf("IP addresses for %s:\n", domain)
	// for _, ip := range ips {
	// 	if isBlockedIP(ip) {
	// 		return true
	// 	}
	// }
	return false
}

func isBlockedIP(ip string) bool {
	if strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "2001:4188:2:600:10") {
		return true
	}
	return false
}

func removeDuplicateStr(strSlice []string) []string {
	allKeys := make(map[string]bool)
	list := []string{}
	for _, item := range strSlice {
		if _, value := allKeys[item]; !value {
			allKeys[item] = true
			list = append(list, item)
		}
	}
	return list
}

func generateRandomString(length int) string {
	// Determine the number of bytes needed
	bytesNeeded := (length*6 + 7) / 8

	// Generate random bytes
	randomBytes := make([]byte, bytesNeeded)
	_, err := rand.Read(randomBytes)
	if err != nil {
		return "hiddify"
	}

	// Encode random bytes to base64
	randomString := base64.URLEncoding.EncodeToString(randomBytes)

	// Trim padding characters and return the string
	return randomString[:length]
}
