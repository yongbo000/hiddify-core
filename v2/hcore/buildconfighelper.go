package hcore

import (
	"context"
	"encoding/json"
	"os"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/db"
	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	hutils "github.com/hiddify/hiddify-core/v2/hutils"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
)

func BuildConfigJson(ctx context.Context, in *StartRequest) (string, error) {
	Log(LogLevel_DEBUG, LogType_CORE, "Stating Service ")

	parsedContent, err := BuildConfig(ctx, in)
	if err != nil {
		return "", err
	}
	res, err := parsedContent.MarshalJSONContext(ctx)
	return string(res), err
}

func BuildConfig(ctx context.Context, in *StartRequest) (*option.Options, error) {
	Log(LogLevel_DEBUG, LogType_CORE, "Building Config...")

	readOpt := &config.ReadOptions{Content: in.ConfigContent, Path: in.ConfigPath}
	if !in.EnableRawConfig {
		return config.BuildConfig(ctx, static.hiddifyOptions(), readOpt)
	}
	return config.ReadSingOptions(ctx, readOpt)

}

func (s *CoreService) Parse(ctx context.Context, in *ParseRequest) (*ParseResponse, error) {
	return Parse(libbox.FromContext(ctx, nil), in)
}

func Parse(ctx context.Context, in *ParseRequest) (resp *ParseResponse, err error) {
	defer config.DeferPanicToError("parse", func(recovered error) {
		Log(LogLevel_FATAL, LogType_CONFIG, recovered.Error())
		resp = &ParseResponse{
			ResponseCode: hcommon.ResponseCode_FAILED,
			Message:      recovered.Error(),
		}
		err = recovered
	})

	path := in.TempPath
	if path == "" {
		path = in.ConfigPath
	}

	parsedBytes, err := config.ParseConfigBytes(ctx, &config.ReadOptions{Content: in.Content, Path: path}, true, static.hiddifyOptions(), false)
	if err != nil {
		return &ParseResponse{
			ResponseCode: hcommon.ResponseCode_FAILED,
			Message:      err.Error(),
		}, err
	}
	if in.ConfigPath != "" {
		err = os.WriteFile(in.ConfigPath, parsedBytes, 0o644)
		if err != nil {
			return &ParseResponse{
				ResponseCode: hcommon.ResponseCode_FAILED,
				Message:      err.Error(),
			}, err
		}
	}
	return &ParseResponse{
		ResponseCode: hcommon.ResponseCode_OK,
		Content:      string(parsedBytes),
		Message:      "",
	}, nil
}

func (s *CoreService) ChangeHiddifySettings(ctx context.Context, in *ChangeHiddifySettingsRequest) (*CoreInfoResponse, error) {
	return ChangeHiddifySettings(in, true)
}

func parseLogLevel(level string) LogLevel {
	switch level {
	case "debug":
		return LogLevel_DEBUG
	case "info":
		return LogLevel_INFO
	case "warn":
		return LogLevel_WARNING
	case "error":
		return LogLevel_ERROR
	case "fatal":
		return LogLevel_FATAL
	case "trace":
		return LogLevel_TRACE
	default:
		return LogLevel_INFO
	}
}

func ChangeHiddifySettings(in *ChangeHiddifySettingsRequest, insert bool) (*CoreInfoResponse, error) {
	opts := config.DefaultHiddifyOptions()
	if in.HiddifySettingsJson != "" {
		if err := json.Unmarshal([]byte(in.HiddifySettingsJson), opts); err != nil {
			return nil, err
		}
		if insert {
			settings := db.GetTable[hcommon.AppSettings]()
			if err := settings.UpdateInsert(&hcommon.AppSettings{
				Id:    "HiddifySettingsJson",
				Value: in.HiddifySettingsJson,
			}); err != nil {
				return nil, err
			}
		}
	}

	static.optionsMu.Lock()
	static.HiddifyOptions = opts
	static.logLevel = parseLogLevel(opts.LogLevel)
	static.debug = static.baseDebug || static.logLevel <= LogLevel_DEBUG
	static.optionsMu.Unlock()

	return &CoreInfoResponse{}, nil
}

func (s *CoreService) GenerateConfig(ctx context.Context, in *GenerateConfigRequest) (*GenerateConfigResponse, error) {
	return GenerateConfig(libbox.FromContext(ctx, nil), in)
}

func GenerateConfig(ctx context.Context, in *GenerateConfigRequest) (resp *GenerateConfigResponse, err error) {
	defer config.DeferPanicToError("generateConfig", func(recovered error) {
		Log(LogLevel_FATAL, LogType_CONFIG, recovered.Error())
		err = recovered
	})
	builtBytes, err := config.ParseBuildConfigBytes(ctx, static.hiddifyOptions(), &config.ReadOptions{Path: in.Path})
	if err != nil {
		return nil, err
	}

	return &GenerateConfigResponse{
		ConfigContent: string(builtBytes),
	}, nil
}

func removeTunnelIfNeeded(options *option.Options) (tuninb *option.TunInboundOptions) {
	if hutils.TunAllowed() {
		return nil
	}

	// Create a new slice to hold the remaining inbounds
	newInbounds := make([]option.Inbound, 0, len(options.Inbounds))

	for _, inb := range options.Inbounds {
		if inb.Type == C.TypeTun {
			if d, ok := inb.Options.(option.TunInboundOptions); ok {
				tuninb = &d
			}

		} else {
			newInbounds = append(newInbounds, inb)
		}
	}

	options.Inbounds = newInbounds
	return tuninb
}
