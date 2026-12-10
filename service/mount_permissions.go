// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/IceWhaleTech/CasaOS-Common/utils/logger"
	"go.uber.org/zap"
)

const (
	MountStatusOK                = "OK"
	MountStatusWarnSDStorage     = "WARN_SD_STORAGE"
	MountStatusWarnNonPOSIXFS    = "WARN_NON_POSIX_FS"
	MountStatusErrPermMismatch   = "ERR_PERMISSION_MISMATCH"
	MountStatusInfoReadOnly      = "INFO_READ_ONLY"
	MountStatusNotFound          = "NOT_FOUND"
	MountStatusErrPathNotAllowed = "ERR_PATH_NOT_ALLOWED"
)

var (
	defaultAllowedRoots = []string{"/DATA/AppData", "/DATA", "/mnt", "/media"}

	blacklistedPaths = []string{
		"/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
		"/var", "/boot", "/dev", "/proc", "/sys", "/root", "/home",
		"/run", "/var/run/docker.sock",
	}

	nonPOSIXFSTypes = map[string]struct{}{
		"vfat":    {},
		"exfat":   {},
		"ntfs":    {},
		"ntfs3":   {},
		"fuseblk": {},
		"msdos":   {},
		"fat":     {},
		"cifs":    {},
		"smb3":    {},
	}
)

// MountInspectItem describes one host bind mount to inspect.
type MountInspectItem struct {
	Path      string `json:"path"`
	TargetUID int    `json:"target_uid"`
	TargetGID int    `json:"target_gid"`
	ReadOnly  bool   `json:"read_only"`
}

// MountInspectResult reports real disk, filesystem, ownership and semaphore status.
type MountInspectResult struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	Device     string `json:"device"`
	MountPoint string `json:"mount_point"`
	FSType     string `json:"fs_type"`
	IsPOSIX    bool   `json:"is_posix"`
	OnRootFS   bool   `json:"on_root_fs"`
	Size       uint64 `json:"size"`
	Avail      uint64 `json:"avail"`
	OwnerUID   int    `json:"owner_uid"`
	OwnerGID   int    `json:"owner_gid"`
	Mode       string `json:"mode"`
	TargetUID  int    `json:"target_uid"`
	TargetGID  int    `json:"target_gid"`
	ReadOnly   bool   `json:"read_only"`
	Status     string `json:"status"`
	CanFix     bool   `json:"can_fix"`
	Message    string `json:"message,omitempty"`
}

// MountPrepareRequest requests safe pre-creation of a new app bind mount directory.
type MountPrepareRequest struct {
	Path      string `json:"path"`
	TargetUID int    `json:"target_uid"`
	TargetGID int    `json:"target_gid"`
	ReadOnly  bool   `json:"read_only"`
}

// MountPrepareResult reports whether a directory was newly created or already existed.
type MountPrepareResult struct {
	Action  string             `json:"action"` // "created", "existing", "skipped"
	Inspect MountInspectResult `json:"inspect"`
}

// MountFixRequest requests explicit ownership correction triggered by the user.
type MountFixRequest struct {
	Path      string `json:"path"`
	TargetUID int    `json:"target_uid"`
	TargetGID int    `json:"target_gid"`
	Recursive bool   `json:"recursive"`
	Confirm   bool   `json:"confirm"`
}

type procMountEntry struct {
	Device     string
	MountPoint string
	FSType     string
}

func allowedStorageRoots() []string {
	if raw := strings.TrimSpace(os.Getenv("TOAST_STORAGE_ALLOWED_ROOTS")); raw != "" {
		parts := strings.Split(raw, ",")
		roots := make([]string, 0, len(parts))
		for _, p := range parts {
			if cleaned := filepath.Clean(strings.TrimSpace(p)); cleaned != "" && filepath.IsAbs(cleaned) && cleaned != "/" {
				roots = append(roots, cleaned)
			}
		}
		if len(roots) > 0 {
			return roots
		}
	}
	return defaultAllowedRoots
}

func validateUIDGID(uid, gid int) error {
	if uid < 0 || uid > 65535 || gid < 0 || gid > 65535 {
		return fmt.Errorf("invalid uid:gid %d:%d", uid, gid)
	}
	return nil
}

// resolveNearestExisting resolves symlinks on the deepest existing ancestor of p
// and appends any remaining non-existent path segments.
func resolveNearestExisting(p string) (string, error) {
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) {
		return "", errors.New("path must be absolute")
	}

	var tail []string
	cur := cleaned
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isBlacklistedPath(resolved string) bool {
	cleaned := filepath.Clean(resolved)
	for _, b := range blacklistedPaths {
		if cleaned == b {
			return true
		}
		if b != "/" && strings.HasPrefix(cleaned, b+"/") {
			return true
		}
	}
	return false
}

func isUnderAllowedRoot(resolved string, roots []string) bool {
	for _, root := range roots {
		resolvedRoot, err := resolveNearestExisting(root)
		if err != nil {
			resolvedRoot = filepath.Clean(root)
		}
		rel, err := filepath.Rel(resolvedRoot, resolved)
		if err != nil {
			continue
		}
		if rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// ValidateStorageMutationPath enforces allowlist, blacklist, and anti-symlink traversal.
func ValidateStorageMutationPath(rawPath string, roots []string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", errors.New("path is required")
	}
	resolved, err := resolveNearestExisting(rawPath)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	if isBlacklistedPath(resolved) {
		return "", fmt.Errorf("path %q is protected by system blacklist", resolved)
	}
	if len(roots) == 0 {
		roots = allowedStorageRoots()
	}
	if !isUnderAllowedRoot(resolved, roots) {
		return "", fmt.Errorf("path %q is outside allowed storage roots", resolved)
	}
	return resolved, nil
}

func readMountsTable(procMountsPath string) []procMountEntry {
	f, err := os.Open(procMountsPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var entries []procMountEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		mp := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[1])
		entries = append(entries, procMountEntry{
			Device:     fields[0],
			MountPoint: filepath.Clean(mp),
			FSType:     strings.ToLower(fields[2]),
		})
	}
	return entries
}

func findMountForPath(resolved string, entries []procMountEntry) procMountEntry {
	var best procMountEntry
	bestLen := -1
	for _, e := range entries {
		mp := e.MountPoint
		if mp == "/" {
			if bestLen < 1 {
				best = e
				bestLen = 1
			}
			continue
		}
		if resolved == mp || strings.HasPrefix(resolved, mp+"/") {
			if len(mp) > bestLen {
				best = e
				bestLen = len(mp)
			}
		}
	}
	return best
}

func isPOSIXFS(fsType string) bool {
	if fsType == "" {
		return true
	}
	_, nonPOSIX := nonPOSIXFSTypes[strings.ToLower(fsType)]
	return !nonPOSIX
}

// InspectMounts inspects a batch of host paths against /proc/mounts, Statfs, and os.Stat.
func InspectMounts(items []MountInspectItem) []MountInspectResult {
	return inspectMountsWithConfig(items, "/proc/mounts", allowedStorageRoots())
}

func inspectMountsWithConfig(items []MountInspectItem, procMountsPath string, roots []string) []MountInspectResult {
	mounts := readMountsTable(procMountsPath)
	results := make([]MountInspectResult, 0, len(items))

	for _, item := range items {
		res := MountInspectResult{
			Path:      item.Path,
			TargetUID: item.TargetUID,
			TargetGID: item.TargetGID,
			ReadOnly:  item.ReadOnly,
			OwnerUID:  -1,
			OwnerGID:  -1,
			IsPOSIX:   true,
		}

		resolved, err := resolveNearestExisting(item.Path)
		if err != nil {
			res.Status = MountStatusErrPathNotAllowed
			res.Message = err.Error()
			results = append(results, res)
			continue
		}

		m := findMountForPath(resolved, mounts)
		res.Device = m.Device
		res.MountPoint = m.MountPoint
		res.FSType = m.FSType
		res.IsPOSIX = isPOSIXFS(m.FSType)
		res.OnRootFS = m.MountPoint == "/"

		statTarget := resolved
		if fi, statErr := os.Stat(resolved); statErr == nil {
			res.Exists = true
			res.Mode = fmt.Sprintf("%04o", fi.Mode().Perm())
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				res.OwnerUID = int(st.Uid)
				res.OwnerGID = int(st.Gid)
			}
		} else {
			statTarget = filepath.Dir(resolved)
		}

		var sfs syscall.Statfs_t
		if err := syscall.Statfs(statTarget, &sfs); err == nil && sfs.Blocks > 0 {
			bsize := uint64(sfs.Bsize)
			res.Size = sfs.Blocks * bsize
			res.Avail = sfs.Bavail * bsize
		}

		_, allowedErr := ValidateStorageMutationPath(item.Path, roots)
		pathAllowed := allowedErr == nil

		switch {
		case item.ReadOnly:
			res.Status = MountStatusInfoReadOnly
		case !res.IsPOSIX:
			res.Status = MountStatusWarnNonPOSIXFS
			res.Message = fmt.Sprintf("filesystem %q does not support POSIX permissions", res.FSType)
		case !res.Exists:
			res.Status = MountStatusNotFound
			res.CanFix = pathAllowed
		case item.TargetUID >= 0 && res.OwnerUID >= 0 && (res.OwnerUID != item.TargetUID || (item.TargetGID >= 0 && res.OwnerGID != item.TargetGID)):
			res.Status = MountStatusErrPermMismatch
			res.CanFix = pathAllowed && res.IsPOSIX
			res.Message = fmt.Sprintf("owner %d:%d differs from container %d:%d", res.OwnerUID, res.OwnerGID, item.TargetUID, item.TargetGID)
		case res.OnRootFS:
			res.Status = MountStatusWarnSDStorage
			res.Message = "mount resides on root filesystem instead of dedicated storage"
		default:
			res.Status = MountStatusOK
		}

		results = append(results, res)
	}

	return results
}

// PrepareMount creates a new bind-mount directory with target ownership before
// container start. Existing directories are NEVER chowned automatically.
func PrepareMount(req MountPrepareRequest) (MountPrepareResult, error) {
	return prepareMountWithConfig(req, "/proc/mounts", allowedStorageRoots())
}

func prepareMountWithConfig(req MountPrepareRequest, procMountsPath string, roots []string) (MountPrepareResult, error) {
	if req.ReadOnly {
		inspected := inspectMountsWithConfig([]MountInspectItem{{
			Path:      req.Path,
			TargetUID: req.TargetUID,
			TargetGID: req.TargetGID,
			ReadOnly:  true,
		}}, procMountsPath, roots)
		return MountPrepareResult{Action: "skipped", Inspect: inspected[0]}, nil
	}

	resolved, err := ValidateStorageMutationPath(req.Path, roots)
	if err != nil {
		return MountPrepareResult{}, err
	}

	if _, statErr := os.Stat(resolved); statErr == nil {
		// Directory already exists: never chown automatically.
		inspected := inspectMountsWithConfig([]MountInspectItem{{
			Path:      resolved,
			TargetUID: req.TargetUID,
			TargetGID: req.TargetGID,
			ReadOnly:  false,
		}}, procMountsPath, roots)
		return MountPrepareResult{Action: "existing", Inspect: inspected[0]}, nil
	}

	mounts := readMountsTable(procMountsPath)
	m := findMountForPath(resolved, mounts)
	if !isPOSIXFS(m.FSType) {
		return MountPrepareResult{}, fmt.Errorf("cannot prepare POSIX permissions on %q filesystem", m.FSType)
	}

	if err := os.MkdirAll(resolved, 0o755); err != nil {
		return MountPrepareResult{}, err
	}

	if req.TargetUID >= 0 && req.TargetGID >= 0 {
		if err := validateUIDGID(req.TargetUID, req.TargetGID); err != nil {
			return MountPrepareResult{}, err
		}
		if err := os.Chown(resolved, req.TargetUID, req.TargetGID); err != nil {
			logger.Error("failed to chown new mount directory", zap.String("path", resolved), zap.Int("uid", req.TargetUID), zap.Int("gid", req.TargetGID), zap.Error(err))
			return MountPrepareResult{}, err
		}
		logger.Info("prepared new mount directory with target ownership",
			zap.String("path", resolved),
			zap.Int("uid", req.TargetUID),
			zap.Int("gid", req.TargetGID),
		)
	}

	inspected := inspectMountsWithConfig([]MountInspectItem{{
		Path:      resolved,
		TargetUID: req.TargetUID,
		TargetGID: req.TargetGID,
		ReadOnly:  false,
	}}, procMountsPath, roots)

	return MountPrepareResult{Action: "created", Inspect: inspected[0]}, nil
}

// FixMountPermissions applies explicit ownership changes requested by the user.
func FixMountPermissions(req MountFixRequest) (MountInspectResult, error) {
	return fixMountPermissionsWithConfig(req, "/proc/mounts", allowedStorageRoots())
}

func fixMountPermissionsWithConfig(req MountFixRequest, procMountsPath string, roots []string) (MountInspectResult, error) {
	if !req.Confirm {
		return MountInspectResult{}, errors.New("explicit confirmation (confirm=true) is required")
	}
	if err := validateUIDGID(req.TargetUID, req.TargetGID); err != nil {
		return MountInspectResult{}, err
	}

	resolved, err := ValidateStorageMutationPath(req.Path, roots)
	if err != nil {
		return MountInspectResult{}, err
	}

	if _, err := os.Stat(resolved); err != nil {
		return MountInspectResult{}, fmt.Errorf("target path does not exist: %w", err)
	}

	mounts := readMountsTable(procMountsPath)
	m := findMountForPath(resolved, mounts)
	if !isPOSIXFS(m.FSType) {
		return MountInspectResult{}, fmt.Errorf("filesystem %q does not support chown", m.FSType)
	}

	if req.Recursive {
		err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			// Never follow or mutate symlinks.
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			return os.Chown(p, req.TargetUID, req.TargetGID)
		})
	} else {
		err = os.Chown(resolved, req.TargetUID, req.TargetGID)
	}
	if err != nil {
		return MountInspectResult{}, err
	}

	logger.Info("fixed mount permissions",
		zap.String("path", resolved),
		zap.Int("uid", req.TargetUID),
		zap.Int("gid", req.TargetGID),
		zap.Bool("recursive", req.Recursive),
	)

	inspected := inspectMountsWithConfig([]MountInspectItem{{
		Path:      resolved,
		TargetUID: req.TargetUID,
		TargetGID: req.TargetGID,
		ReadOnly:  false,
	}}, procMountsPath, roots)

	return inspected[0], nil
}
