package config

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	dnscode "github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

// Hardened DNS defaults. The direct resolvers are IP literals so they never
// need a bootstrap lookup (no chicken-and-egg with the proxy server domain),
// and both are DoH so the ISP cannot tamper with plaintext port 53 answers.
const (
	DefaultRemoteDnsAddress     = "https://1.1.1.1/dns-query"
	DefaultRemoteDnsFallback    = "https://8.8.8.8/dns-query"
	DefaultRemoteDnsFallbackAlt = "https://1.0.0.1/dns-query"
	DefaultDirectDnsAddress     = "https://223.5.5.5/dns-query"
	DefaultDirectDnsFallback    = "https://1.12.12.12/dns-query"
	DefaultDirectDnsFallbackAlt = "udp://223.5.5.5"

	// dnsCacheCapacity caps the LRU to keep the DNS cache well inside the
	// iOS 50MB Jetsam budget (the default capacity is unbounded growth).
	dnsCacheCapacity uint32 = 2048
)

func getDnsAddress(d string) string {
	if !strings.Contains(d, "://") {
		return "udp://" + d
	}
	return d
}

// effectiveStrategy is the single domain strategy applied to the DNS client
// and the default domain resolver. `ipv4_only` (the product default) is forced
// everywhere so AAAA answers can never blackhole traffic on v4-only networks.
func effectiveStrategy(hopt *HiddifyOptions) option.DomainStrategy {
	if hopt.IPv6Mode == option.DomainStrategy(C.DomainStrategyIPv4Only) {
		return option.DomainStrategy(C.DomainStrategyIPv4Only)
	}
	return hopt.IPv6Mode
}

// dnsRuleStrategy resolves the strategy for one DNS rule: the global IPv6Mode
// wins when it is set explicitly, otherwise the legacy per-resolver strategy
// is honoured.
func dnsRuleStrategy(hopt *HiddifyOptions, fallback option.DomainStrategy) option.DomainStrategy {
	if hopt.IPv6Mode != option.DomainStrategy(C.DomainStrategyAsIS) {
		return hopt.IPv6Mode
	}
	return fallback
}

// dnsFinalTag is the last-resort DNS server. In a pure split-tunnel WireGuard
// setup the tunnel carries only a few private CIDRs, so there is no proxy path
// to an overseas resolver: everything falls back to the domestic DoH pool.
func dnsFinalTag(options *option.Options) string {
	if isPureSplitTunnelWireGuard(options) {
		return DNSDirectFallbackTag
	}
	return DNSRemoteTagFallback
}

func setDns(options *option.Options, opt *HiddifyOptions, staticIps *map[string][]string) error {
	strategy := effectiveStrategy(opt)

	remoteAddr := getDnsAddress(strings.TrimSpace(opt.RemoteDnsAddress))
	if strings.TrimSpace(opt.RemoteDnsAddress) == "" {
		remoteAddr = DefaultRemoteDnsAddress
	}
	remoteFallbackAddr := DefaultRemoteDnsFallback
	if remoteAddr == DefaultRemoteDnsFallback {
		remoteFallbackAddr = DefaultRemoteDnsFallbackAlt
	}

	directAddr := getDnsAddress(strings.TrimSpace(opt.DirectDnsAddress))
	if strings.TrimSpace(opt.DirectDnsAddress) == "" {
		directAddr = DefaultDirectDnsAddress
	}
	directFallbackAddr := DefaultDirectDnsFallback
	if directAddr == DefaultDirectDnsFallback {
		directFallbackAddr = DefaultDirectDnsFallbackAlt
	}

	// The direct pool always dials with an empty detour: it must never be
	// routed through the tunnel nor through a TLS-fragment helper, otherwise a
	// tunnel outage takes DNS down with it.
	direct_dns, err := getDNSServerOptions(DNSDirectTag, directAddr, DNSLocalTag, "")
	if err != nil {
		return err
	}
	direct_dns_fallback, err := getDNSServerOptions(DNSDirectFallbackTag, directFallbackAddr, DNSLocalTag, "")
	if err != nil {
		return err
	}
	// The remote pool is DoH over the main detour, so every answer is encrypted
	// end-to-end through the tunnel and cannot be spoofed by the local ISP.
	remote_dns, err := getDNSServerOptions(DNSRemoteTag, remoteAddr, DNSDirectTag, OutboundMainDetour)
	if err != nil {
		return err
	}
	remote_dns_fallback, err := getDNSServerOptions(DNSRemoteTagFallback, remoteFallbackAddr, DNSDirectTag, OutboundMainDetour)
	if err != nil {
		return err
	}
	local_dns, err := getDNSServerOptions(DNSLocalTag, "local", "", "")
	if err != nil {
		return err
	}
	static_dns, err := getStaticDNSServerOptions(DNSStaticTag, staticIps)
	if err != nil {
		return err
	}

	servers := []option.DNSServerOptions{
		*static_dns,
		*direct_dns,
		*direct_dns_fallback,
	}
	if !isPureSplitTunnelWireGuard(options) {
		// The overseas DoH pool is only reachable through the proxy. In a pure
		// split-tunnel profile it must not be configured at all, so no rule can
		// ever leak a query to 1.1.1.1/8.8.8.8 over the domestic interface.
		servers = append(servers, *remote_dns, *remote_dns_fallback)
	}
	servers = append(servers, *local_dns)

	dnsOptions := option.DNSOptions{
		RawDNSOptions: option.RawDNSOptions{
			DNSClientOptions: option.DNSClientOptions{
				Strategy: strategy,
				// Never trust the upstream TTL rewrite trick: it kept poisoned
				// answers alive for a full day.
				DisableExpire: false,
				// Separate caches for dns-direct and dns-remote so a polluted
				// domestic answer can never be served to a proxied domain (and
				// vice versa). Enabled on iOS too.
				IndependentCache: true,
				CacheCapacity:    dnsCacheCapacity,
			},
			Final:   dnsFinalTag(options),
			Servers: servers,
			Rules:   []option.DNSRule{},
		},
	}
	options.DNS = &dnsOptions
	return nil
}

// extractProxyServerDomains collects every non-IP server hostname used by an
// outbound (VLESS Reality, ...) or a WireGuard peer. Those names must be
// resolved by the direct pool, otherwise resolving the proxy server would
// require the proxy itself (a resolver deadlock).
func extractProxyServerDomains(options *option.Options) []string {
	var domains []string
	seen := make(map[string]bool)

	add := func(server string) {
		domain := domainFromServer(server)
		if domain == "" || seen[domain] {
			return
		}
		seen[domain] = true
		domains = append(domains, domain)
	}

	for _, outbound := range options.Outbounds {
		if serverWrapper, isWrapper := outbound.Options.(option.ServerOptionsWrapper); isWrapper {
			add(serverWrapper.TakeServerOptions().Server)
		}
	}
	for _, endpoint := range options.Endpoints {
		var wgOptions *option.WireGuardEndpointOptions
		switch opts := endpoint.Options.(type) {
		case *option.WireGuardEndpointOptions:
			wgOptions = opts
		case option.WireGuardEndpointOptions:
			wgOptions = &opts
		default:
			continue
		}
		if wgOptions == nil {
			continue
		}
		for _, peer := range wgOptions.Peers {
			add(peer.Address)
		}
	}
	return domains
}

// domainFromServer normalises a server field to a bare hostname, returning ""
// when it is empty, an IP literal, or otherwise unusable.
func domainFromServer(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	// Strip an optional scheme and path (share links may leak through).
	if strings.Contains(server, "://") {
		if parsed, err := url.Parse(server); err == nil {
			server = parsed.Host
		}
	}
	// Strip an optional port, preserving bracketed IPv6 literals.
	if host, _, err := net.SplitHostPort(server); err == nil {
		server = host
	} else {
		server = strings.Trim(server, "[]")
	}
	server = strings.TrimSuffix(strings.ToLower(server), ".")
	if server == "" {
		return ""
	}
	if _, err := netip.ParseAddr(server); err == nil {
		return ""
	}
	return server
}

// routeDNSRule builds a DNS route action with no TTL rewriting.
func routeDNSRule(raw option.RawDefaultDNSRule, server string, strategy option.DomainStrategy, bypassIfFailed bool) option.DefaultDNSRule {
	return option.DefaultDNSRule{
		RawDefaultDNSRule: raw,
		DNSRuleAction: option.DNSRuleAction{
			Action: C.RuleActionTypeRoute,
			RouteOptions: option.DNSRouteActionOptions{
				Server:         server,
				Strategy:       strategy,
				BypassIfFailed: bypassIfFailed,
			},
		},
	}
}

// proxyServerDomainDNSRules keeps the proxy server hostnames on the direct
// encrypted DoH pool, with the fallback pool as a second chance.
func proxyServerDomainDNSRules(options *option.Options, hopt *HiddifyOptions) []option.DefaultDNSRule {
	domains := extractProxyServerDomains(options)
	if len(domains) == 0 {
		return nil
	}
	strategy := dnsRuleStrategy(hopt, hopt.DirectDnsDomainStrategy)
	raw := option.RawDefaultDNSRule{Domain: domains}
	return []option.DefaultDNSRule{
		routeDNSRule(raw, DNSDirectTag, strategy, true),
		routeDNSRule(raw, DNSDirectFallbackTag, strategy, false),
	}
}

func getDNSServerOptions(tag string, dnsurl string, domain_resolver string, detour string) (*option.DNSServerOptions, error) {
	serverURL, _ := url.Parse(dnsurl)
	var serverType string
	if serverURL != nil && serverURL.Scheme != "" {
		serverType = serverURL.Scheme
	} else {
		switch dnsurl {
		case C.DNSTypeLocal:
			serverType = dnsurl
		default:
			serverType = C.DNSTypeUDP
		}
	}
	if res, _ := getHostnameIfNotIP(dnsurl); res == "" {
		domain_resolver = ""
	}
	dialerOpts := option.DialerOptions{
		Detour:         detour,
		ConnectTimeout: badoption.Duration(5 * time.Second),
	}
	if domain_resolver != "" {
		dialerOpts.DomainResolver = &option.DomainResolveOptions{
			Server:   domain_resolver,
			Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv4),
		}
	}
	remoteOptions := option.RemoteDNSServerOptions{
		RawLocalDNSServerOptions: option.RawLocalDNSServerOptions{
			DialerOptions: dialerOpts,
		},
	}
	o := option.DNSServerOptions{
		Tag: tag,
	}
	switch serverType {
	case C.DNSTypeLocal:
		o.Type = C.DNSTypeLocal
		o.Options = &option.LocalDNSServerOptions{
			RawLocalDNSServerOptions: remoteOptions.RawLocalDNSServerOptions,
			// Do not read /etc/resolv.conf through the Go resolver: on iOS
			// cellular that file is missing/stale and every query fails.
			PreferGo: false,
		}
	case C.DNSTypeUDP:
		o.Type = C.DNSTypeUDP
		o.Options = &remoteOptions
		var serverAddr M.Socksaddr
		if serverURL == nil || serverURL.Scheme == "" {
			serverAddr = M.ParseSocksaddr(dnsurl)
		} else {
			serverAddr = M.ParseSocksaddr(serverURL.Host)
		}
		if !serverAddr.IsValid() {
			return nil, E.New("invalid server address")
		}
		remoteOptions.Server = serverAddr.AddrString()
		if serverAddr.Port != 0 && serverAddr.Port != 53 {
			remoteOptions.ServerPort = serverAddr.Port
		}
		remoteOptions.ConnectTimeout = badoption.Duration(5 * time.Second)
		remoteOptions.DisableTCPKeepAlive = true
	case C.DNSTypeTCP:
		o.Type = C.DNSTypeTCP
		o.Options = &remoteOptions
		if serverURL == nil {
			return nil, E.New("invalid server address")
		}
		serverAddr := M.ParseSocksaddr(serverURL.Host)
		if !serverAddr.IsValid() {
			return nil, E.New("invalid server address")
		}
		remoteOptions.Server = serverAddr.AddrString()
		if serverAddr.Port != 0 && serverAddr.Port != 53 {
			remoteOptions.ServerPort = serverAddr.Port
		}
	case C.DNSTypeTLS, C.DNSTypeQUIC:
		o.Type = serverType
		if serverURL == nil {
			return nil, E.New("invalid server address")
		}
		serverAddr := M.ParseSocksaddr(serverURL.Host)
		if !serverAddr.IsValid() {
			return nil, E.New("invalid server address")
		}
		remoteOptions.Server = serverAddr.AddrString()
		if serverAddr.Port != 0 && serverAddr.Port != 853 {
			remoteOptions.ServerPort = serverAddr.Port
		}
		o.Options = &option.RemoteTLSDNSServerOptions{
			RemoteDNSServerOptions: remoteOptions,
		}
	case C.DNSTypeHTTPS, C.DNSTypeHTTP3:
		o.Type = serverType
		httpsOptions := option.RemoteHTTPSDNSServerOptions{
			RemoteTLSDNSServerOptions: option.RemoteTLSDNSServerOptions{
				RemoteDNSServerOptions: remoteOptions,
			},
		}
		o.Options = &httpsOptions
		if serverURL == nil {
			return nil, E.New("invalid server address")
		}
		serverAddr := M.ParseSocksaddr(serverURL.Host)
		if !serverAddr.IsValid() {
			return nil, E.New("invalid server address")
		}
		httpsOptions.Server = serverAddr.AddrString()
		if serverAddr.Port != 0 && serverAddr.Port != 443 {
			httpsOptions.ServerPort = serverAddr.Port
		}
		if serverURL.Path != "/dns-query" {
			httpsOptions.Path = serverURL.Path
		}
		httpsOptions.TLS = &option.OutboundTLSOptions{
			Enabled: true,
		}
		if strings.Contains(dnsurl, "#fragment=") {
			httpsOptions.TLS.Fragment = true
			httpsOptions.TLS.RecordFragment = true

			splt := strings.Split(dnsurl, "#fragment=")
			data := splt[len(splt)-1]
			if delay, err := strconv.Atoi(data); err == nil && delay >= 0 {
				httpsOptions.TLS.FragmentFallbackDelay = badoption.Duration(time.Duration(delay) * time.Millisecond)
			}
		}
	case "rcode":
		var rcode int
		if serverURL == nil {
			return nil, E.New("invalid server address")
		}
		switch serverURL.Host {
		case "success":
			rcode = dnscode.RcodeSuccess
		case "format_error":
			rcode = dnscode.RcodeFormatError
		case "server_failure":
			rcode = dnscode.RcodeServerFailure
		case "name_error":
			rcode = dnscode.RcodeNameError
		case "not_implemented":
			rcode = dnscode.RcodeNotImplemented
		case "refused":
			rcode = dnscode.RcodeRefused
		default:
			return nil, E.New("unknown rcode: ", serverURL.Host)
		}
		o.Type = C.DNSTypeLegacyRcode
		o.Options = rcode
	case C.DNSTypeDHCP:
		o.Type = C.DNSTypeDHCP
		dhcpOptions := option.DHCPDNSServerOptions{}
		if serverURL == nil {
			return nil, E.New("invalid server address")
		}
		if serverURL.Host != "" && serverURL.Host != "auto" {
			dhcpOptions.Interface = serverURL.Host
		}
		o.Options = &dhcpOptions
	default:
		return nil, E.New("unsupported DNS server scheme: ", serverType)

	}
	return &o, nil
}

func getStaticDNSServerOptions(tag string, staticIps *map[string][]string) (*option.DNSServerOptions, error) {
	domain_ips := badjson.TypedMap[string, badoption.Listable[netip.Addr]]{}
	for domain, ips := range *staticIps {
		ipsConverted := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				return nil, err
			}
			ipsConverted = append(ipsConverted, addr)
		}
		domain_ips.Put(domain, ipsConverted)
	}
	o := option.DNSServerOptions{
		Tag:  tag,
		Type: C.DNSTypeHosts,
		Options: &option.HostsDNSServerOptions{
			Predefined: &domain_ips,
		},
	}
	return &o, nil
}
