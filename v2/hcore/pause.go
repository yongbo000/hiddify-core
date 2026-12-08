package hcore

import (
	"context"
	runtimeDebug "runtime/debug"
	"time"

	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	C "github.com/sagernet/sing-box/constant"
)

func (s *CoreService) Close(ctx context.Context, closeReq *CloseRequest) (*hcommon.Empty, error) {
	if closeReq == nil {
		return nil, nil
	}
	mode := closeReq.Mode
	if getGrpcServer(mode) == nil {
		Log(LogLevel_WARNING, LogType_CORE, "grpcServer already stoped")
		return nil, nil
	}

	CloseGrpcServer(mode)
	return &hcommon.Empty{}, nil
}

// Pause suspends the tunnel while the device sleeps. On iOS the OS does not
// guarantee a matching wake() callback (e.g. when the extension is torn down),
// so a one-minute fallback timer re-wakes the tunnel unconditionally.
func Pause() {
	box := static.Instance()
	if box == nil {
		return
	}
	manager := box.PauseManager()
	if manager == nil {
		return
	}
	pauseMu.Lock()
	if C.IsIos && static.endPauseTimer != nil {
		static.endPauseTimer.Stop()
		static.endPauseTimer = nil
	}
	pauseMu.Unlock()

	manager.DevicePause()

	if C.IsIos {
		pauseMu.Lock()
		if static.endPauseTimer == nil {
			static.endPauseTimer = time.AfterFunc(time.Minute, manager.DeviceWake)
		} else {
			static.endPauseTimer.Reset(time.Minute)
		}
		pauseMu.Unlock()
		runtimeDebug.FreeOSMemory()
	}
}

// Wake resumes the tunnel and immediately resets every network layer: half-open
// TCP/UDP sockets, the DNS cache and the WireGuard bind are all bound to the
// old interface and would otherwise blackhole after the device wakes.
func Wake() {
	pauseMu.Lock()
	if static.endPauseTimer != nil {
		static.endPauseTimer.Stop()
		static.endPauseTimer = nil
	}
	pauseMu.Unlock()

	instance := static.Instance()
	if instance == nil {
		return
	}
	manager := instance.PauseManager()
	if manager != nil {
		manager.DeviceWake()
	}
	box := static.Box()
	if box == nil {
		return
	}
	if networkManager := box.Network(); networkManager != nil {
		networkManager.ResetNetwork()
	}
}
