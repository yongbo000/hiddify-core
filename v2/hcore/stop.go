package hcore

import (
	"context"
	"fmt"
	runtimeDebug "runtime/debug"

	"github.com/hiddify/hiddify-core/v2/config"
	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	C "github.com/sagernet/sing-box/constant"
)

func (s *CoreService) Stop(ctx context.Context, empty *hcommon.Empty) (*CoreInfoResponse, error) {
	return Stop()
}

func Stop() (coreResponse *CoreInfoResponse, err error) {
	defer config.DeferPanicToError("stop", func(recovered_err error) {
		coreResponse, err = errorWrapper(MessageType_UNEXPECTED_ERROR, recovered_err)
	})

	static.lock.Lock()
	defer static.lock.Unlock()

	return stopLocked()
}

func stopLocked() (*CoreInfoResponse, error) {
	SetCoreStatus(CoreStates_STOPPING, MessageType_EMPTY, "")

	pauseMu.Lock()
	if static.endPauseTimer != nil {
		static.endPauseTimer.Stop()
		static.endPauseTimer = nil
	}
	pauseMu.Unlock()

	ss := static.startedService()
	if ss == nil {
		return SetCoreStatus(CoreStates_STOPPED, MessageType_ALREADY_STOPPED, ""), nil
	}

	err := ss.CloseService()
	ss.Dispose()
	static.setStartedService(nil)
	if C.IsIos {
		runtimeDebug.FreeOSMemory()
	}
	if err != nil {
		if static.isDebug() {
			_ = dumpGoroutinesToFile(fmt.Sprint(sWorkingPath, "/data/goroutine-stop.log"))
		}
		return errorWrapperLocked(MessageType_UNEXPECTED_ERROR, err)
	}

	return SetCoreStatus(CoreStates_STOPPED, MessageType_EMPTY, ""), nil
}
