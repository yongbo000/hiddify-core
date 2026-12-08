package hcore

import (
	"context"

	box "github.com/sagernet/sing-box"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/option"
)

func NewService(ctx context.Context, options option.Options) (*daemon.StartedService, error) {
	logInterface := LogInterface{}
	bopts := daemon.ServiceOptions{
		Context:     ctx,
		Debug:       static.isDebug(),
		LogMaxLines: 100,
		Handler:     &logInterface,
		ExtraServices: []adapter.LifecycleService{
			&hiddifyMainServiceManager{},
		},
	}
	instance := daemon.NewStartedService(bopts)
	if err := instance.StartOrReloadServiceOptions(options); err != nil {
		instance.Dispose()
		return nil, err
	}

	return instance, nil
}

func (h *HiddifyInstance) UrlTestHistory() *urltest.HistoryStorage {
	ins := h.Instance()
	if ins == nil {
		return nil
	}
	return ins.UrlTestHistory()
}

func (h *HiddifyInstance) Box() *box.Box {
	ins := h.Instance()
	if ins == nil {
		return nil
	}
	return ins.Box()
}

func (h *HiddifyInstance) Instance() *daemon.Instance {
	ss := h.startedService()
	if ss == nil {
		return nil
	}
	return ss.Instance()
}

func (h *HiddifyInstance) Context() context.Context {
	ins := h.Instance()
	if ins == nil {
		return nil
	}
	return ins.Context()
}
