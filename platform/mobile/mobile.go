package mobile

import (
	"context"
	"fmt"

	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	hcore "github.com/hiddify/hiddify-core/v2/hcore"

	_ "github.com/sagernet/gomobile"
	"github.com/sagernet/sing-box/experimental/libbox"
)

type SetupOptions struct {
	BasePath        string
	WorkingDir      string
	TempDir         string
	Listen          string
	Secret          string
	Debug           bool
	Mode            int
	FixAndroidStack bool
}

func InitForeground(basePath, workingDir, tempDir string, debug bool) error {
	return hcore.InitForeground(basePath, workingDir, tempDir, debug)
}

func ParseConfig(tempPath, configPath, content string) (string, error) {
	resp, err := hcore.Parse(libbox.FromContext(context.Background(), nil), &hcore.ParseRequest{
		TempPath:   tempPath,
		ConfigPath: configPath,
		Content:    content,
	})
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", fmt.Errorf("empty parse response")
	}
	if resp.ResponseCode != hcommon.ResponseCode_OK {
		return "", fmt.Errorf("%s %s", resp.ResponseCode.String(), resp.Message)
	}
	return resp.Content, nil
}

func ChangeHiddifySettings(settingsJson string) error {
	resp, err := hcore.ChangeHiddifySettings(&hcore.ChangeHiddifySettingsRequest{
		HiddifySettingsJson: settingsJson,
	}, true)
	if err != nil {
		return err
	}
	if resp != nil && resp.MessageType != hcore.MessageType_EMPTY {
		return fmt.Errorf("%s %s", resp.MessageType.String(), resp.Message)
	}
	return nil
}

func Setup(opt *SetupOptions, platformInterface libbox.PlatformInterface) error {
	return hcore.Setup(&hcore.SetupRequest{
		BasePath:          opt.BasePath,
		WorkingDir:        opt.WorkingDir,
		TempDir:           opt.TempDir,
		FlutterStatusPort: 0,
		Listen:            opt.Listen,
		Debug:             opt.Debug,
		Mode:              hcore.SetupMode(opt.Mode),
		Secret:            opt.Secret,
		FixAndroidStack:   opt.FixAndroidStack,
	}, platformInterface)
}

func Start(configPath string, configContent string) error {
	return StartWithOptions(configPath, configContent, "", false)
}

func StartWithOptions(configPath, configContent, configName string, disableMemoryLimit bool) error {
	resp, err := hcore.StartWithBaseContext(&hcore.StartRequest{
		ConfigPath:         configPath,
		ConfigContent:      configContent,
		ConfigName:         configName,
		DisableMemoryLimit: disableMemoryLimit,
	})
	if err != nil {
		return err
	}
	if resp != nil && resp.MessageType != hcore.MessageType_EMPTY && resp.MessageType != hcore.MessageType_ALREADY_STARTED {
		return fmt.Errorf("%s %s", resp.MessageType.String(), resp.Message)
	}
	return nil
}

func Stop() error {
	_, err := hcore.Stop()
	return err
}

func GetServerPublicKey() []byte {
	return hcore.GetGrpcServerPublicKey()
}

func AddGrpcClientPublicKey(clientPublicKey []byte) error {
	return hcore.AddGrpcClientPublicKey(clientPublicKey)
}

func Close(mode int) {
	hcore.Close(hcore.SetupMode(mode))
}

func Test() string {
	return "Hello from mobile"
}

func Pause() {
	hcore.Pause()
}

func Wake() {
	hcore.Wake()
}

func FreeMemory(critical bool) {
	libbox.FreeMemory(critical)
}
