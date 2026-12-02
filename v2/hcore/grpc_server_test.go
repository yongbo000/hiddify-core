package hcore

import (
	"net"
	"testing"
	"time"
)

// freePort returns a TCP port that is currently free on the loopback interface.
func freePort(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate a free port: %v", err)
	}
	addr := lis.Addr().(*net.TCPAddr)
	_ = lis.Close()
	return addr.String()[len("127.0.0.1:"):]
}

func resetGrpcServerForTest(t *testing.T, mode SetupMode) {
	t.Helper()
	CloseGrpcServer(mode)
	waitForServerEntryGone(t, mode)
}

func waitForServerEntryGone(t *testing.T, mode SetupMode) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		grpcServerMu.Lock()
		_, exists := grpcServer[mode]
		grpcServerMu.Unlock()
		if !exists {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("grpcServer[%v] was not cleaned up", mode)
}

// A failed listen must leave no stale server pointer behind, and must not
// prevent a later successful start on a valid address.
func TestStartGrpcServerByModeListenFailureDoesNotPolluteMap(t *testing.T) {
	const mode = SetupMode_GRPC_NORMAL_INSECURE
	resetGrpcServerForTest(t, mode)

	// 192.0.2.0/24 (TEST-NET-1) is never assigned to a local interface, so
	// binding it fails at listen time while IsPortInUse(127.0.0.1:port) is
	// still false.
	port := freePort(t)
	badAddr := "192.0.2.123:" + port
	if _, err := StartGrpcServerByMode(badAddr, mode); err == nil {
		t.Fatalf("expected listen on %s to fail", badAddr)
	}

	grpcServerMu.Lock()
	server := grpcServer[mode]
	grpcServerMu.Unlock()
	if server != nil {
		t.Fatalf("failed listen polluted grpcServer[%v] with %p", mode, server)
	}

	// The mode must still be usable afterwards.
	goodAddr := "127.0.0.1:" + freePort(t)
	srv, err := StartGrpcServerByMode(goodAddr, mode)
	if err != nil {
		t.Fatalf("start after failed listen: %v", err)
	}
	if srv == nil {
		t.Fatal("expected a server after successful listen")
	}
	defer resetGrpcServerForTest(t, mode)
}

// When Serve returns (listener reclaimed / server stopped) the map entry must
// be dropped so that a subsequent setup can bind the same port again.
func TestStartGrpcServerByModeCanRestartAfterServerStops(t *testing.T) {
	const mode = SetupMode_GRPC_BACKGROUND_INSECURE
	resetGrpcServerForTest(t, mode)

	addr := "127.0.0.1:" + freePort(t)
	first, err := StartGrpcServerByMode(addr, mode)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}

	grpcServerMu.Lock()
	registered := grpcServer[mode]
	grpcServerMu.Unlock()
	if registered != first {
		t.Fatalf("expected grpcServer[%v] to be the started server", mode)
	}

	// Simulate the OS reclaiming the listener after an iOS suspend: Serve
	// returns and the deferred cleanup deletes the entry.
	first.Stop()
	waitForServerEntryGone(t, mode)

	second, err := StartGrpcServerByMode(addr, mode)
	if err != nil {
		t.Fatalf("restart on the same address failed: %v", err)
	}
	if second == nil {
		t.Fatal("expected a new server instance after restart")
	}
	if second == first {
		t.Fatal("expected a freshly built server, got the stopped one")
	}
	resetGrpcServerForTest(t, mode)
}
