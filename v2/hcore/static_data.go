package hcore

import (
	"context"
	"sync"
	"time"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/libbox"
)

type HiddifyInstance struct {
	StartedService          *daemon.StartedService
	HiddifyOptions          *config.HiddifyOptions
	coreInfoObserver        *monitoring.Broadcaster[*CoreInfoResponse]
	CoreState               CoreStates
	logObserver             *monitoring.Broadcaster[*LogMessage]
	lock                    sync.Mutex
	serviceMu               sync.RWMutex
	optionsMu               sync.RWMutex
	stateMu                 sync.RWMutex
	globalPlatformInterface libbox.PlatformInterface
	previousStartRequest    *StartRequest
	baseDebug               bool
	debug                   bool
	ListenPort              uint16
	BaseContext             context.Context
	endPauseTimer           *time.Timer // only for ios, guarded by pauseMu

	logLevel LogLevel
}

func (h *HiddifyInstance) startedService() *daemon.StartedService {
	h.serviceMu.RLock()
	defer h.serviceMu.RUnlock()
	return h.StartedService
}

func (h *HiddifyInstance) setStartedService(ss *daemon.StartedService) {
	h.serviceMu.Lock()
	h.StartedService = ss
	h.serviceMu.Unlock()
}

func (h *HiddifyInstance) hiddifyOptions() *config.HiddifyOptions {
	h.optionsMu.RLock()
	opts := h.HiddifyOptions
	h.optionsMu.RUnlock()
	if opts == nil {
		return config.DefaultHiddifyOptions()
	}
	return opts
}

func (h *HiddifyInstance) isDebug() bool {
	h.optionsMu.RLock()
	defer h.optionsMu.RUnlock()
	return h.debug
}

func (h *HiddifyInstance) currentLogLevel() LogLevel {
	h.optionsMu.RLock()
	defer h.optionsMu.RUnlock()
	return h.logLevel
}

func (h *HiddifyInstance) coreState() CoreStates {
	h.stateMu.RLock()
	defer h.stateMu.RUnlock()
	return h.CoreState
}

func (h *HiddifyInstance) setCoreState(state CoreStates) {
	h.stateMu.Lock()
	h.CoreState = state
	h.stateMu.Unlock()
}

// pauseMu serializes Pause()/Wake() so the iOS fallback end-pause timer
// cannot be created twice or fired after a wake.
var pauseMu sync.Mutex

var static = &HiddifyInstance{
	CoreState:        CoreStates_STOPPED,
	coreInfoObserver: monitoring.NewBroadcaster[*CoreInfoResponse](context.Background()),
	logObserver:      monitoring.NewBroadcaster[*LogMessage](context.Background()),
}
