package service

import (
	"os"
	"os/exec"

	"github.com/IceWhaleTech/CasaOS-Common/utils/logger"
	"github.com/IceWhaleTech/CasaOS-LocalStorage/pkg/config"
	"github.com/shirou/gopsutil/host"
	"go.uber.org/zap"
)

type USBService interface {
	UpdateUSBAutoMount(state string)
	ExecUSBAutoMountShell(state string)

	GetSysInfo() host.InfoStat
	GetDeviceTree() (string, error)
}

type usbService struct{}

func (s *usbService) UpdateUSBAutoMount(state string) {
	config.ServerInfo.USBAutoMount = state
	config.Cfg.Section("server").Key("USBAutoMount").SetValue(state)
	if err := config.Cfg.SaveTo(config.ConfigFilePath); err != nil {
		logger.Error("error when saving USB automount configuration", zap.Error(err), zap.String("path", config.ConfigFilePath))
	}
}

func (s *usbService) ExecUSBAutoMountShell(state string) {
	if state == "False" {
		if out, err := exec.Command("systemctl", "stop", "devmon@devmon").CombinedOutput(); err != nil {
			logger.Error("error when stopping devmon@devmon", zap.Error(err), zap.String("output", string(out)))
		}
		if out, err := exec.Command("systemctl", "disable", "devmon@devmon").CombinedOutput(); err != nil {
			logger.Error("error when disabling devmon@devmon", zap.Error(err), zap.String("output", string(out)))
		}
		if out, err := exec.Command("udevil", "clean").CombinedOutput(); err != nil {
			logger.Error("error when running udevil clean", zap.Error(err), zap.String("output", string(out)))
		}
	} else {
		if out, err := exec.Command("systemctl", "enable", "devmon@devmon").CombinedOutput(); err != nil {
			logger.Error("error when enabling devmon@devmon", zap.Error(err), zap.String("output", string(out)))
		}
		if out, err := exec.Command("systemctl", "start", "devmon@devmon").CombinedOutput(); err != nil {
			logger.Error("error when starting devmon@devmon", zap.Error(err), zap.String("output", string(out)))
		}
	}
}

func (s *usbService) GetSysInfo() host.InfoStat {
	info, _ := host.Info()
	return *info
}

func (s *usbService) GetDeviceTree() (string, error) {
	deviceTreeFilePath := "/proc/device-tree/model"

	if _, err := os.Stat(deviceTreeFilePath); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}

	// read string from deviceTreeFilePath
	deviceTree, err := os.ReadFile(deviceTreeFilePath)
	if err != nil {
		return "", err
	}

	return string(deviceTree), nil
}

func NewUSBService() USBService {
	return &usbService{}
}
