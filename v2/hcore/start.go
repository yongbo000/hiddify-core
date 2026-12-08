package hcore

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/db"
	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	service_manager "github.com/hiddify/hiddify-core/v2/service_manager"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

func (s *CoreService) Start(ctx context.Context, in *StartRequest) (*CoreInfoResponse, error) {
	return Start(static.BaseContext, in)
}

func StartWithBaseContext(in *StartRequest) (*CoreInfoResponse, error) {
	ctx := static.BaseContext
	if ctx == nil {
		ctx = libbox.BaseContext(nil)
	}
	return StartService(ctx, in)
}

func Start(ctx context.Context, in *StartRequest) (*CoreInfoResponse, error) {
	return StartService(ctx, in)
}

func (s *CoreService) StartService(ctx context.Context, in *StartRequest) (*CoreInfoResponse, error) {
	return StartService(ctx, in)
}

func saveLastStartRequest(in *StartRequest) error {
	if in.ConfigContent == "" && in.ConfigPath == "" {
		return nil
	}
	settings := db.GetTable[hcommon.AppSettings]()
	return settings.UpdateInsert(
		&hcommon.AppSettings{
			Id:    "lastStartRequestPath",
			Value: in.ConfigPath,
		},
		&hcommon.AppSettings{
			Id:    "lastStartRequestContent",
			Value: in.ConfigContent,
		},
		&hcommon.AppSettings{
			Id:    "lastStartRequestName",
			Value: in.ConfigName,
		},
	)
}

func loadLastStartRequestIfNeeded(in *StartRequest) (*StartRequest, error) {
	if in != nil && (in.ConfigContent != "" || in.ConfigPath != "") {
		return in, nil
	}
	settings := db.GetTable[hcommon.AppSettings]()
	lastPath, err := settings.Get("lastStartRequestPath")
	if err != nil {
		return nil, err
	}
	lastContent, err := settings.Get("lastStartRequestContent")
	if err != nil {
		return nil, err
	}

	lastName, err := settings.Get("lastStartRequestName")
	if err != nil {
		return nil, err
	}
	req := &StartRequest{}
	if s, ok := lastPath.Value.(string); ok {
		req.ConfigPath = s
	}
	if s, ok := lastContent.Value.(string); ok {
		req.ConfigContent = s
	}
	if s, ok := lastName.Value.(string); ok {
		req.ConfigName = s
	}
	return req, nil
}

func StartService(ctx context.Context, in *StartRequest) (coreResponse *CoreInfoResponse, err error) {
	defer config.DeferPanicToError("startmobile", func(recovered_err error) {
		coreResponse, err = errorWrapper(MessageType_UNEXPECTED_ERROR, recovered_err)
	})
	static.lock.Lock()
	defer static.lock.Unlock()

	return startServiceLocked(ctx, in)
}

func startServiceLocked(ctx context.Context, in *StartRequest) (*CoreInfoResponse, error) {
	if static.coreState() != CoreStates_STOPPED {
		return &CoreInfoResponse{
			CoreState:   static.coreState(),
			MessageType: MessageType_ALREADY_STARTED,
			Message:     "instance already started",
		}, nil
	}
	SetCoreStatus(CoreStates_STARTING, MessageType_EMPTY, "")

	in, err := loadLastStartRequestIfNeeded(in)
	if err != nil {
		return errorWrapperLocked(MessageType_ERROR_BUILDING_CONFIG, err)
	}

	static.previousStartRequest = in
	options, err := BuildConfig(ctx, in)
	if err != nil {
		return errorWrapperLocked(MessageType_ERROR_BUILDING_CONFIG, err)
	}
	_ = saveLastStartRequest(in)

	Log(LogLevel_DEBUG, LogType_CORE, "Main Service pre start")
	if err := service_manager.OnMainServicePreStart(options); err != nil {
		return errorWrapperLocked(MessageType_ERROR_EXTENSION, err)
	}
	if options.Log != nil && options.Log.Output != "" {
		logPath := options.Log.Output
		if !filepath.IsAbs(logPath) && sWorkingPath != "" {
			logPath = filepath.Join(sWorkingPath, logPath)
		}
		truncateFileIfLarge(logPath, maxBoxLogBytes)
	}
	currentBuildConfigPath := filepath.Join(sWorkingPath, "data/current-config.json")
	Log(LogLevel_DEBUG, LogType_CORE, "Saving config to ", currentBuildConfigPath)

	config.SaveCurrentConfig(ctx, currentBuildConfigPath, *options)
	if static.isDebug() {
		pout, err := options.MarshalJSONContext(ctx)
		if err != nil {
			return errorWrapperLocked(MessageType_ERROR_BUILDING_CONFIG, err)
		}
		Log(LogLevel_INFO, LogType_CORE, "Current Config is:\n", string(pout))
	}
	ctx = libbox.FromContext(ctx, static.globalPlatformInterface)
	if static.globalPlatformInterface != nil {
		platformWrapper := libbox.WrapPlatformInterface(static.globalPlatformInterface)
		service.MustRegister[adapter.PlatformInterface](ctx, platformWrapper)
	}
	Log(LogLevel_DEBUG, LogType_CORE, "Stating Service with delay ?", in.DelayStart)
	if in.DelayStart {
		<-time.After(1000 * time.Millisecond)
	}
	libbox.SetMemoryLimit(C.IsIos || !in.DisableMemoryLimit)
	instance, err := NewService(ctx, *options)
	if err != nil {
		return errorWrapperLocked(MessageType_START_SERVICE, err)
	}
	static.setStartedService(instance)
	if static.isDebug() {
		dumpGoroutinesToFile(fmt.Sprint(sWorkingPath, "/data/goroutine-start.log"))
	}
	for inb := range options.Inbounds {
		if opts, ok := options.Inbounds[inb].Options.(option.SocksInboundOptions); ok {
			static.ListenPort = opts.ListenPort
		}
	}

	return SetCoreStatus(CoreStates_STARTED, MessageType_EMPTY, ""), nil
}
