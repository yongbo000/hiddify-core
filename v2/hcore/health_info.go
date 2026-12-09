package hcore

import (
	"context"
	"strings"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	healthMinBucket = time.Minute
	healthMaxBucket = 24 * time.Hour
	healthMaxRange  = 7*24*time.Hour + time.Hour
)

func (s *CoreService) OutboundHealthHistory(ctx context.Context, req *OutboundHealthHistoryRequest) (*OutboundHealthHistoryResponse, error) {
	return static.OutboundHealthHistory(req)
}

// OutboundHealthHistory returns the probe history of the user-visible
// outbounds, aggregated into buckets, for the health trend charts.
func (h *HiddifyInstance) OutboundHealthHistory(req *OutboundHealthHistoryRequest) (*OutboundHealthHistoryResponse, error) {
	ctx, instance := h.Context(), h.Box()
	if ctx == nil || instance == nil {
		return nil, E.New("service not ready")
	}
	monitor := monitoring.Get(ctx)
	if monitor == nil {
		return nil, E.New("outbound monitor not found")
	}

	now := time.Now()
	since := time.Unix(req.GetSinceUnix(), 0)
	if req.GetSinceUnix() <= 0 || since.After(now) {
		since = now.Add(-24 * time.Hour)
	}
	if now.Sub(since) > healthMaxRange {
		since = now.Add(-healthMaxRange)
	}
	step := time.Duration(req.GetBucketSeconds()) * time.Second
	if step < healthMinBucket {
		step = healthMinBucket
	}
	if step > healthMaxBucket {
		step = healthMaxBucket
	}

	visible := visibleHealthOutbounds(instance)
	tags := req.GetTags()
	if len(tags) == 0 {
		tags = make([]string, 0, len(visible))
		for _, item := range visible {
			tags = append(tags, item.Tag())
		}
	}
	byTag := make(map[string]adapter.Outbound, len(visible))
	for _, item := range visible {
		byTag[item.Tag()] = item
	}

	response := &OutboundHealthHistoryResponse{
		SinceUnix:     since.Unix(),
		BucketSeconds: int32(step / time.Second),
	}
	for _, series := range monitor.HealthHistory(tags, since, step) {
		out := &OutboundHealthSeries{
			Tag:        series.Tag,
			TagDisplay: TrimTagName(series.Tag),
			Total:      toHealthPoint(series.Total),
		}
		if item, ok := byTag[series.Tag]; ok {
			out.Type = item.DisplayType()
		}
		out.Points = make([]*HealthPoint, 0, len(series.Points))
		for _, point := range series.Points {
			out.Points = append(out.Points, toHealthPoint(point))
		}
		response.Series = append(response.Series, out)
	}
	return response, nil
}

// visibleHealthOutbounds lists real proxy outbounds/endpoints in config
// order: no groups, no direct/block/dns helpers, no hidden helpers.
func visibleHealthOutbounds(b *box.Box) []adapter.Outbound {
	if b == nil {
		return nil
	}
	var result []adapter.Outbound
	add := func(item adapter.Outbound) {
		if _, isGroup := item.(adapter.OutboundGroup); isGroup {
			return
		}
		switch item.Type() {
		case C.TypeDirect, C.TypeBlock, C.TypeDNS:
			return
		}
		if strings.Contains(item.Tag(), "§hide§") {
			return
		}
		result = append(result, item)
	}
	for _, item := range b.Endpoint().Endpoints() {
		add(item)
	}
	for _, item := range b.Outbound().Outbounds() {
		add(item)
	}
	return result
}

func toHealthPoint(point monitoring.HealthPoint) *HealthPoint {
	return &HealthPoint{
		StartUnix: point.Start,
		Probes:    point.Probes,
		Successes: point.Successes,
		AvgDelay:  point.AvgDelay,
		MinDelay:  point.MinDelay,
		MaxDelay:  point.MaxDelay,
		Jitter:    point.Jitter,
	}
}
