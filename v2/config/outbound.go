package config

import (
	"fmt"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// This build keeps outbound patching intentionally minimal: TLS tricks, TLS
// fragmentation tweaks, multiplexing and WARP patching were all removed along
// with the transports they applied to. Only structural normalization remains.

func patchEndpoint(base *option.Endpoint, configOpt HiddifyOptions, staticIPs *map[string][]string) (*option.Endpoint, error) {
	if base == nil {
		return nil, fmt.Errorf("nil endpoint")
	}
	return base, nil
}

func patchOutbound(base option.Outbound, configOpt HiddifyOptions, staticIPs *map[string][]string) (*option.Outbound, error) {
	return &base, nil
}

// isOutboundReality reports whether a VLESS outbound uses REALITY. Kept because
// callers (DNS/route building) use it to decide direct-vs-proxy behaviour.
func isOutboundReality(base option.Outbound) bool {
	if base.Type != C.TypeVLESS {
		return false
	}
	var tls *option.OutboundTLSOptions
	if tlsopt, ok := base.Options.(option.OutboundTLSOptionsWrapper); ok {
		tls = tlsopt.TakeOutboundTLSOptions()
	}

	if tls == nil || !tls.Enabled {
		return false
	}
	if tls.Reality == nil {
		return false
	}

	return tls.Reality.Enabled
}
