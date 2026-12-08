package hcore

import (
	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/sagernet/sing-box/log"
)

func errorWrapper(state MessageType, err error) (*CoreInfoResponse, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	return errorWrapperLocked(state, err)
}

func errorWrapperLocked(state MessageType, err error) (*CoreInfoResponse, error) {
	Log(LogLevel_FATAL, LogType_CORE, err.Error())
	if ss := static.startedService(); ss != nil {
		_ = ss.CloseService()
		ss.Dispose()
		static.setStartedService(nil)
	}
	return SetCoreStatus(CoreStates_STOPPED, state, err.Error()), err
}

func StopAndAlert(msgType MessageType, message string) {
	static.lock.Lock()
	defer static.lock.Unlock()
	SetCoreStatus(CoreStates_STOPPED, msgType, message)

	if ss := static.startedService(); ss != nil {
		_ = ss.CloseService()
		ss.Dispose()
		static.setStartedService(nil)
	}
}

func Close(mode SetupMode) error {
	defer config.DeferPanicToError("close", func(err error) {
		Log(LogLevel_FATAL, LogType_CORE, err.Error())
		StopAndAlert(MessageType_UNEXPECTED_ERROR, err.Error())
	})
	log.Debug("[Service] Closing")

	_, err := Stop()
	CloseGrpcServer(mode)

	return err
}
