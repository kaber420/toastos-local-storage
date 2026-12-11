package route

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	v1 "github.com/IceWhaleTech/CasaOS-LocalStorage/route/v1"
	"github.com/labstack/echo/v4"
	echo_middleware "github.com/labstack/echo/v4/middleware"
)

const DefaultLocalStorageIPCSocket = "/run/toastnms/local-storage.sock"

type peerCredListener struct {
	*net.UnixListener
	allowedUID uint32
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.UnixListener.Accept()
		if err != nil {
			return nil, err
		}
		unixConn, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		rawConn, err := unixConn.SyscallConn()
		if err != nil {
			_ = conn.Close()
			continue
		}
		var ucred *syscall.Ucred
		var credErr error
		if err := rawConn.Control(func(fd uintptr) {
			ucred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		}); err != nil || credErr != nil || ucred == nil || ucred.Uid != l.allowedUID {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// InitIPCRouter exposes only internal host-daemon mount IPC endpoints over Unix domain socket.
func InitIPCRouter() http.Handler {
	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.Use(echo_middleware.Recover())

	e.POST("/v1/storage/mounts/prepare", v1.PostPrepareMount)
	e.POST("/v1/storage/mounts/inspect", v1.PostInspectMounts)

	return e
}

// StartIPCUnixServer starts the 0600 SO_PEERCRED-enforced IPC server on a Unix socket.
func StartIPCUnixServer(socketPath string, allowedUID uint32) (*http.Server, error) {
	if socketPath == "" {
		socketPath = os.Getenv("TOASTNMS_LOCAL_STORAGE_SOCK")
	}
	if socketPath == "" {
		socketPath = DefaultLocalStorageIPCSocket
	}

	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return nil, fmt.Errorf("create ipc socket dir: %w", err)
	}
	_ = os.Remove(socketPath)

	addr := &net.UnixAddr{Name: socketPath, Net: "unix"}
	unixLn, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = unixLn.Close()
		return nil, fmt.Errorf("chmod unix socket %s: %w", socketPath, err)
	}

	srv := &http.Server{
		Handler:           InitIPCRouter(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	ln := &peerCredListener{
		UnixListener: unixLn,
		allowedUID:   allowedUID,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		}
	}()
	return srv, nil
}
