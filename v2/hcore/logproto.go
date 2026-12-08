package hcore

import (
	"fmt"
	"os"
	"runtime/pprof"
	"time"

	"github.com/sagernet/sing-box/log"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func logLevel(level LogLevel, msg string) {
	switch level {
	case LogLevel_FATAL:
		log.Error(msg)
	case LogLevel_TRACE:
		log.Trace(msg)
	case LogLevel_DEBUG:
		log.Debug(msg)
	case LogLevel_INFO:
		log.Info(msg)
	case LogLevel_WARNING:
		log.Warn(msg)
	case LogLevel_ERROR:
		log.Error(msg)
	default:
		log.Debug(msg)
	}
}

func Log(level LogLevel, typ LogType, message ...any) {
	if level < static.currentLogLevel() {
		return
	}
	text := fmt.Sprint(message...)
	logLevel(level, fmt.Sprintf("H %v %s", typ, text))

	if static.logObserver.HasSubscribers() {
		static.logObserver.Publish(&LogMessage{
			Level:   level,
			Type:    typ,
			Time:    timestamppb.New(time.Now()),
			Message: text,
		})
	}
}

func (s *CoreService) LogListener(req *LogRequest, stream grpc.ServerStreamingServer[LogMessage]) error {
	logSub := static.logObserver.Subscribe(1)
	defer static.logObserver.Unsubscribe(logSub)

	for {
		select {
		case <-stream.Context().Done():
			return nil
		case info, ok := <-logSub:
			if !ok {
				return nil
			}
			if info.Level < req.Level {
				continue
			}
			if err := stream.Send(info); err != nil {
				return err
			}
		}
	}
}

func dumpGoroutinesToFile(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	return pprof.Lookup("goroutine").WriteTo(f, 2)
}
