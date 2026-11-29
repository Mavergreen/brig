//go:build linux

package workspace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	nfs "github.com/Mavergreen/brig/internal/third_party/go-nfs"
)

// nfsLog is go-nfs's logger while brig serves: it writes each line to every
// running server's log file. go-nfs has one logger per process, so with two
// servers each file gets both servers' lines.
type nfsLog struct {
	mu    sync.Mutex
	level nfs.LogLevel
	sinks []io.Writer
}

var (
	theLog     = &nfsLog{level: nfs.InfoLevel}
	theLogOnce sync.Once
)

func addLogSink(w io.Writer) {
	theLogOnce.Do(func() { nfs.SetLogger(theLog) })
	theLog.mu.Lock()
	defer theLog.mu.Unlock()
	theLog.sinks = append(theLog.sinks, w)
}

func removeLogSink(w io.Writer) {
	theLog.mu.Lock()
	defer theLog.mu.Unlock()
	theLog.sinks = slices.DeleteFunc(theLog.sinks, func(s io.Writer) bool { return s == w })
}

func (l *nfsLog) out(level nfs.LogLevel, tag, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if level > l.level {
		return
	}
	line := time.Now().Format(time.RFC3339) + " " + tag + msg + "\n"
	for _, w := range l.sinks {
		_, _ = io.WriteString(w, line)
	}
}

func (l *nfsLog) SetLevel(level nfs.LogLevel) { l.mu.Lock(); l.level = level; l.mu.Unlock() }
func (l *nfsLog) GetLevel() nfs.LogLevel      { l.mu.Lock(); defer l.mu.Unlock(); return l.level }
func (l *nfsLog) ParseLevel(s string) (nfs.LogLevel, error) {
	return (&nfs.DefaultLogger{}).ParseLevel(s)
}

func (l *nfsLog) Panic(a ...any)            { l.out(nfs.PanicLevel, "[PANIC] ", fmt.Sprint(a...)) }
func (l *nfsLog) Fatal(a ...any)            { l.out(nfs.FatalLevel, "[FATAL] ", fmt.Sprint(a...)) }
func (l *nfsLog) Error(a ...any)            { l.out(nfs.ErrorLevel, "[ERROR] ", fmt.Sprint(a...)) }
func (l *nfsLog) Warn(a ...any)             { l.out(nfs.WarnLevel, "[WARN] ", fmt.Sprint(a...)) }
func (l *nfsLog) Info(a ...any)             { l.out(nfs.InfoLevel, "[INFO] ", fmt.Sprint(a...)) }
func (l *nfsLog) Debug(a ...any)            { l.out(nfs.DebugLevel, "[DEBUG] ", fmt.Sprint(a...)) }
func (l *nfsLog) Trace(a ...any)            { l.out(nfs.TraceLevel, "[TRACE] ", fmt.Sprint(a...)) }
func (l *nfsLog) Print(a ...any)            { l.out(nfs.PanicLevel, "", fmt.Sprint(a...)) }
func (l *nfsLog) Panicf(f string, a ...any) { l.out(nfs.PanicLevel, "[PANIC] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Fatalf(f string, a ...any) { l.out(nfs.FatalLevel, "[FATAL] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Errorf(f string, a ...any) { l.out(nfs.ErrorLevel, "[ERROR] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Warnf(f string, a ...any)  { l.out(nfs.WarnLevel, "[WARN] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Infof(f string, a ...any)  { l.out(nfs.InfoLevel, "[INFO] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Debugf(f string, a ...any) { l.out(nfs.DebugLevel, "[DEBUG] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Tracef(f string, a ...any) { l.out(nfs.TraceLevel, "[TRACE] ", fmt.Sprintf(f, a...)) }
func (l *nfsLog) Printf(f string, a ...any) { l.out(nfs.PanicLevel, "", fmt.Sprintf(f, a...)) }

// logLimit caps a server's log file. go-nfs logs every failed request,
// a missing name's LOOKUP included, so a guest looping on refused writes
// would otherwise fill the disk.
var logLimit int64 = 1 << 20

// cappedLog is a log file that, once a write would take it past logLimit,
// moves to <path>.1 (replacing the one before) and starts over, so the two
// together hold at most twice logLimit.
type cappedLog struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

func openCappedLog(path string) (*cappedLog, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &cappedLog{path: path, f: f, size: fi.Size()}, nil
}

func (c *cappedLog) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return 0, os.ErrClosed
	}
	if c.size > 0 && c.size+int64(len(p)) > logLimit {
		if err := c.rotate(); err != nil {
			return 0, err
		}
	}
	if int64(len(p)) > logLimit {
		p = p[:logLimit]
	}
	n, err := c.f.Write(p)
	c.size += int64(n)
	return n, err
}

func (c *cappedLog) rotate() error {
	err := errors.Join(c.f.Close(), os.Rename(c.path, c.path+".1"))
	c.f = nil
	if err != nil {
		return err
	}
	f, err := os.OpenFile(c.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	c.f, c.size = f, 0
	return nil
}

func (c *cappedLog) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}
