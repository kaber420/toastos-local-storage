package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/IceWhaleTech/CasaOS-Common/external"
)

const defaultCoreIPCSocket = "/run/toastnms/core.sock"

func resolveCoreSocket(socketPath string) string {
	if socketPath != "" {
		return socketPath
	}
	if env := os.Getenv("TOASTNMS_CORE_SOCK"); env != "" {
		return env
	}
	return defaultCoreIPCSocket
}

func newUnixHTTPClient(socketPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

type unixNotifyService struct {
	socketPath string
	client     *http.Client
}

// NewUnixNotifyService sends host notifications to core-service over a Unix domain socket.
func NewUnixNotifyService(socketPath string) external.NotifyService {
	resolved := resolveCoreSocket(socketPath)
	return &unixNotifyService{
		socketPath: resolved,
		client:     newUnixHTTPClient(resolved, 5*time.Second),
	}
}

func (n *unixNotifyService) SendNotify(path string, message interface{}) error {
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	target := "http://unix/v1/notify/" + strings.TrimPrefix(path, "/")
	resp, err := n.client.Post(target, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return errors.New("failed to send notify (status code: " + fmt.Sprint(resp.StatusCode) + ")")
	}
	return nil
}

func (n *unixNotifyService) SendSystemStatusNotify(message map[string]interface{}) error {
	return n.SendNotify("system_status", message)
}

type unixShareService struct {
	socketPath string
	client     *http.Client
}

// NewUnixShareService deletes Samba shares in core-service over a Unix domain socket.
func NewUnixShareService(socketPath string) external.ShareService {
	resolved := resolveCoreSocket(socketPath)
	return &unixShareService{
		socketPath: resolved,
		client:     newUnixHTTPClient(resolved, 30*time.Second),
	}
}

func (s *unixShareService) DeleteShare(id string) error {
	target := "http://unix/v1/samba/shares/" + strings.TrimPrefix(id, "/")
	req, err := http.NewRequest(http.MethodDelete, target, bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return errors.New("failed to send share (status code: " + fmt.Sprint(resp.StatusCode) + ")")
	}
	return nil
}
