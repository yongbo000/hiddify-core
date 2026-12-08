package hcore

/*
#include "stdint.h"
*/

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	sync "sync"
	"time"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/db"
	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/hello"
	hutils "github.com/hiddify/hiddify-core/v2/hutils"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

const (
	maxStderrLogBytes = 512 * 1024
	maxBoxLogBytes    = 1024 * 1024
)

func truncateFileIfLarge(path string, maxBytes int64) {
	if path == "" || maxBytes <= 0 {
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= maxBytes {
		return
	}
	_ = os.Truncate(path, 0)
}

func grpcServerKeepaliveOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    30 * time.Second,
			Timeout: 10 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	}
}

type CoreService struct {
	UnimplementedCoreServer
}

// InitForeground initializes paths, libbox, DB, and persisted HiddifySettings
// for in-process mobile calls (Parse / ChangeHiddifySettings) without binding
// a loopback TCP gRPC server.
func InitForeground(basePath, workingDir, tempDir string, debug bool) error {
	mu.Lock()
	defer mu.Unlock()
	if C.IsIos {
		runtime.GOMAXPROCS(2)
		libbox.SetMemoryLimit(true)
	}
	static.BaseContext = libbox.BaseContext(nil)
	static.optionsMu.Lock()
	static.baseDebug = debug
	static.debug = debug
	static.optionsMu.Unlock()
	db.SetBaseDir(workingDir)
	libbox.Setup(&libbox.SetupOptions{
		BasePath:    basePath,
		WorkingPath: workingDir,
		TempPath:    tempDir,
		LogMaxLines: 100,
		Debug:       debug,
	})
	sWorkingPath = workingDir
	sTempPath = tempDir
	sUserID = os.Getuid()
	sGroupID = os.Getgid()

	settings := db.GetTable[hcommon.AppSettings]()
	val, err := settings.Get("HiddifySettingsJson")
	settingsJSON := ""
	if val != nil && err == nil {
		if str, ok := val.Value.(string); ok {
			settingsJSON = str
		}
	}
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: settingsJSON}, false); err != nil {
		Log(LogLevel_ERROR, LogType_CORE, E.Cause(err, "ChangeHiddifySettings").Error())
	}
	return nil
}

func Setup(params *SetupRequest, platformInterface libbox.PlatformInterface) error {
	defer config.DeferPanicToError("setup", func(err error) {
		Log(LogLevel_FATAL, LogType_CORE, err.Error())
		<-time.After(5 * time.Second)
	})
	mu.Lock()
	defer mu.Unlock()
	if getGrpcServer(params.Mode) != nil {
		Log(LogLevel_WARNING, LogType_CORE, "grpcServer already started")
		return nil
	}
	if C.IsIos {
		runtime.GOMAXPROCS(2)
		libbox.SetMemoryLimit(true)
	}
	static.BaseContext = libbox.BaseContext(platformInterface)
	static.optionsMu.Lock()
	static.baseDebug = params.Debug
	static.debug = params.Debug
	static.optionsMu.Unlock()
	static.globalPlatformInterface = platformInterface
	db.SetBaseDir(params.WorkingDir)
	tcpConn := true // runtime.GOOS == "windows" // TODO add TVOS
	libbox.Setup(
		&libbox.SetupOptions{
			BasePath:    params.BasePath,
			WorkingPath: params.WorkingDir,
			TempPath:    params.TempDir,
			// IsTVOS:          !tcpConn,
			FixAndroidStack: params.FixAndroidStack,
			LogMaxLines:     100,
			Debug:           params.Debug,
		})

	stderrLogPath := filepath.Join(params.WorkingDir, "data", fmt.Sprintf("stderr%d.log", params.Mode))
	truncateFileIfLarge(stderrLogPath, maxStderrLogBytes)
	hutils.RedirectStderr(stderrLogPath)

	Log(LogLevel_DEBUG, LogType_CORE, fmt.Sprintf("libbox.Setup success %s %s %s %v", params.BasePath, params.WorkingDir, params.TempDir, tcpConn))

	sWorkingPath = params.WorkingDir
	_ = os.Chdir(sWorkingPath)
	sTempPath = params.TempDir
	sUserID = os.Getuid()
	sGroupID = os.Getgid()

	Log(LogLevel_DEBUG, LogType_CORE, fmt.Sprintf("StartGrpcServerByMode %s %d\n", params.Listen, params.Mode))
	switch params.Mode {
	case SetupMode_OLD:
		statusPropagationPort = int64(params.FlutterStatusPort)
	// case SetupMode_GRPC_BACKGROUND_INSECURE:
	default:
		_, err := StartGrpcServerByMode(params.Listen, params.Mode)
		if err != nil {
			return err
		}
	}
	settings := db.GetTable[hcommon.AppSettings]()
	val, err := settings.Get("HiddifySettingsJson")
	Log(LogLevel_DEBUG, LogType_CORE, "HiddifySettingsJson", val, err)
	settingsJSON := ""
	if val != nil && err == nil {
		if str, ok := val.Value.(string); ok {
			settingsJSON = str
		}
	}
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: settingsJSON}, false); err != nil {
		Log(LogLevel_ERROR, LogType_CORE, E.Cause(err, "ChangeHiddifySettings").Error())
	}
	return InitHiddifyService()
}

func StartGrpcServer(listenAddressG string, service string) (*grpc.Server, error) {
	lis, err := net.Listen("tcp", listenAddressG)
	if err != nil {
		log.Error("failed to listen: %v", err)
		return nil, err
	}
	s := grpc.NewServer(grpcServerKeepaliveOptions()...)
	if service == "core" {
		// Setup("./tmp/", "./tmp", "./tmp", 11111, false)
		RegisterCoreServer(s, &CoreService{})
		// pb.RegisterExtensionHostServiceServer(s, &extension.ExtensionHostService{})
	} else if service == "hello" {
		// RegisterHelloServer(s, &hello.HelloService{})
	} else if service == "tunnel" {
		// RegisterTunnelServiceServer(s, &TunnelService{})
	}
	log.Info("Server listening on %s", listenAddressG)
	go func() {
		if err := s.Serve(lis); err != nil {
			log.Error("failed to serve: %v", err)
		}
		log.Info("Server stopped")
		// cancel()
	}()
	return s, nil
}

func StartCoreGrpcServer(listenAddressG string) (*grpc.Server, error) {
	return StartGrpcServer(listenAddressG, "core")
}

func StartHelloGrpcServer(listenAddressG string) (*grpc.Server, error) {
	return StartGrpcServer(listenAddressG, "hello")
}

var (
	certpair   *hutils.CertificatePair
	grpcServer map[SetupMode]*grpc.Server = make(map[SetupMode]*grpc.Server)
	caCertPool                            = x509.NewCertPool()
	mu                                    = sync.Mutex{}
	// grpcServerMu guards only the grpcServer map. It is deliberately separate
	// from mu (held for the whole Setup call) so that StartGrpcServerByMode can
	// be reached from Setup without deadlocking.
	grpcServerMu = sync.Mutex{}
)

// StartGrpcServerByMode starts a gRPC server on the specified address with mTLS.
//
// The listener is created *before* the server is published into grpcServer:
// a failed listen must never leave a stale pointer behind. Conversely, once
// srv.Serve returns (e.g. iOS suspended the process and the OS reclaimed the
// loopback listener) the entry is removed again so that the next MobileSetup
// can rebuild the socket from scratch.
func StartGrpcServerByMode(listenAddressG string, mode SetupMode) (*grpc.Server, error) {
	// Reuse an already running server for this mode. Done before the port
	// probe so that the running server's own socket is not mistaken for a
	// foreign process occupying the port.
	grpcServerMu.Lock()
	if existing, exists := grpcServer[mode]; exists && existing != nil {
		grpcServerMu.Unlock()
		Log(LogLevel_WARNING, LogType_CORE, "grpcServer already started")
		return existing, nil
	}
	grpcServerMu.Unlock()

	// Validate the listen address
	if !strings.Contains(listenAddressG, ":") {
		return nil, fmt.Errorf("invalid listen address (no port): %s", listenAddressG)
	}
	// Convert the port from string to uint16
	portStr := strings.Split(listenAddressG, ":")[1]
	if _, err := strconv.ParseUint(portStr, 10, 16); err != nil {
		return nil, fmt.Errorf("failed to convert port %s to uint16: %v", portStr, err)
	}

	srv, err := newGrpcServerByMode(mode)
	if err != nil {
		return nil, err
	}

	// Listen on the provided address *before* publishing the server, so a
	// listener failure cannot pollute grpcServer with a dead pointer.
	lis, err := net.Listen("tcp", listenAddressG)
	if err != nil {
		Log(LogLevel_ERROR, LogType_CORE, fmt.Sprintf("failed to listen on %s: %v\n", listenAddressG, err))
		return nil, err
	}

	// Register your gRPC service here
	RegisterCoreServer(srv, &CoreService{})
	hello.RegisterHelloServer(srv, &hello.HelloService{})

	grpcServerMu.Lock()
	if existing, exists := grpcServer[mode]; exists && existing != nil {
		// Another caller won the race; keep the existing server and drop ours.
		grpcServerMu.Unlock()
		_ = lis.Close()
		Log(LogLevel_WARNING, LogType_CORE, "grpcServer already started")
		return existing, nil
	}
	grpcServer[mode] = srv
	grpcServerMu.Unlock()

	Log(LogLevel_DEBUG, LogType_CORE, fmt.Sprintf("grpcServer started on %s\n", listenAddressG))
	log.Info("Server listening on %s", listenAddressG)

	// Run the server in a goroutine
	go func() {
		defer func() {
			// The listener is gone (server stopped, or the OS reclaimed the
			// socket while the app was suspended): drop the dead entry so a
			// later setup can bind the port again.
			grpcServerMu.Lock()
			if current, ok := grpcServer[mode]; ok && current == srv {
				delete(grpcServer, mode)
			}
			grpcServerMu.Unlock()
		}()
		defer config.DeferPanicToError("grpcsetup", func(err error) {
			Log(LogLevel_FATAL, LogType_CORE, err.Error())
			<-time.After(5 * time.Second)
		})
		if err := srv.Serve(lis); err != nil {
			Log(LogLevel_DEBUG, LogType_CORE, fmt.Sprintf("failed to serve: %v\n", err))
		}
		Log(LogLevel_DEBUG, LogType_CORE, "Server stopped")
	}()

	return srv, nil
}

// getGrpcServer returns the server registered for mode, if any. The map is
// mutated concurrently by the Serve goroutine's cleanup, so every read must go
// through here.
func getGrpcServer(mode SetupMode) *grpc.Server {
	grpcServerMu.Lock()
	defer grpcServerMu.Unlock()
	return grpcServer[mode]
}

// newGrpcServerByMode builds an unstarted gRPC server for the given mode.
func newGrpcServerByMode(mode SetupMode) (*grpc.Server, error) {
	opts := grpcServerKeepaliveOptions()
	if mode == SetupMode_GRPC_BACKGROUND_INSECURE || mode == SetupMode_GRPC_NORMAL_INSECURE {
		return grpc.NewServer(opts...), nil
	}

	table := db.GetTable[hcommon.AppSettings]()
	Log(LogLevel_DEBUG, LogType_CORE, table)
	grpcServerPrivateKey, err := table.Get("grpc_server_private_key")
	grpcServerPublicKey, err2 := table.Get("grpc_server_public_key")
	if err != nil || err2 != nil {
		Log(LogLevel_DEBUG, LogType_CORE, fmt.Sprintf("failed to get grpc_server_private_key and grpc_server_public_key from database: %v %v\n", err, err2))
		certpair, err = hutils.GenerateCertificatePair()
		if err != nil {
			Log(LogLevel_ERROR, LogType_CORE, fmt.Sprintf("failed to generate certificate pair: %v", err))

			return nil, err
		}
		table.UpdateInsert(
			&hcommon.AppSettings{Id: "grpc_server_public_key", Value: certpair.Certificate},
			&hcommon.AppSettings{Id: "grpc_server_private_key", Value: certpair.PrivateKey},
		)
	} else {
		certpair = &hutils.CertificatePair{
			Certificate: grpcServerPublicKey.Value.([]byte),
			PrivateKey:  grpcServerPrivateKey.Value.([]byte),
		}
	}
	// Load server certificate and private key
	serverCert, err := tls.X509KeyPair(certpair.Certificate, certpair.PrivateKey)
	if err != nil {
		Log(LogLevel_DEBUG, LogType_CORE, fmt.Sprintf("failed to load server certificate and key: %v\n", err))

		return nil, err
	}

	// Create TLS credentials for the gRPC server
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, // Enforce mutual TLS (mTLS)
		ClientCAs:    caCertPool,                     // Client CAs to verify client certificates
	}

	// Create a new gRPC server with TLS credentials
	creds := credentials.NewTLS(tlsConfig)
	opts = append(opts, grpc.Creds(creds))
	return grpc.NewServer(opts...), nil
}

// GetGrpcServerPublicKey returns the gRPC server's public key.
func GetGrpcServerPublicKey() []byte {
	return certpair.Certificate
}

// AddGrpcClientPublicKey adds a client's public key to the CA pool for verification.
func AddGrpcClientPublicKey(clientPublicKey []byte) error {
	block, _ := pem.Decode(clientPublicKey)
	if block == nil || block.Type != "PUBLIC KEY" {
		return fmt.Errorf("failed to decode client public key")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse client public key: %v", err)
		}
		cert = &x509.Certificate{
			PublicKey: pubKey,
		}
	}
	caCertPool.AddCert(cert)

	return nil
}

func CloseGrpcServer(mode SetupMode) {
	grpcServerMu.Lock()
	server, ok := grpcServer[mode]
	if ok {
		delete(grpcServer, mode)
	}
	grpcServerMu.Unlock()

	if ok && server != nil {
		// Stop outside the lock: Serve's deferred cleanup takes grpcServerMu.
		server.Stop()
	}
}
