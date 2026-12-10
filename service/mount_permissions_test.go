// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/IceWhaleTech/CasaOS-Common/utils/logger"
)

func TestValidateStorageMutationPathGuardrails(t *testing.T) {
	root := t.TempDir()
	allowed := []string{root}

	// Valid subpath under allowed root
	sub := filepath.Join(root, "toast-isp", "data")
	resolved, err := ValidateStorageMutationPath(sub, allowed)
	if err != nil {
		t.Fatalf("expected valid path, got error: %v", err)
	}
	if resolved != sub {
		t.Fatalf("expected %q, got %q", sub, resolved)
	}

	// Root itself must be rejected
	if _, err := ValidateStorageMutationPath(root, allowed); err == nil {
		t.Fatalf("expected root directory itself to be rejected")
	}

	// Blacklisted paths must be rejected
	for _, bad := range []string{"/", "/etc", "/etc/passwd", "/var/run/docker.sock", "/usr/bin"} {
		if _, err := ValidateStorageMutationPath(bad, allowed); err == nil {
			t.Fatalf("expected blacklisted path %q to be rejected", bad)
		}
	}

	// Symlink traversal outside allowed root must be rejected
	escapeLink := filepath.Join(root, "escape")
	if err := os.Symlink("/etc", escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateStorageMutationPath(filepath.Join(escapeLink, "hosts"), allowed); err == nil {
		t.Fatalf("expected symlink escape to be rejected")
	}
}

func TestInspectAndPrepareMount(t *testing.T) {
	logger.LogInit(t.TempDir(), "test", "log")
	root := t.TempDir()
	allowed := []string{root}

	mountsFile := filepath.Join(t.TempDir(), "mounts")
	mountsContent := "/dev/sda1 " + root + " ext4 rw,noatime 0 0\n"
	if err := os.WriteFile(mountsFile, []byte(mountsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Prepare new directory (using current uid/gid so non-root test passes chown)
	uid := os.Getuid()
	gid := os.Getgid()
	newDir := filepath.Join(root, "toast-isp", "data")

	prep, err := prepareMountWithConfig(MountPrepareRequest{
		Path:      newDir,
		TargetUID: uid,
		TargetGID: gid,
	}, mountsFile, allowed)
	if err != nil {
		t.Fatalf("prepareMountWithConfig failed: %v", err)
	}
	if prep.Action != "created" {
		t.Fatalf("expected action=created, got %q", prep.Action)
	}
	if prep.Inspect.Status != MountStatusOK {
		t.Fatalf("expected status=OK, got %q (%s)", prep.Inspect.Status, prep.Inspect.Message)
	}

	// Existing directory with different target UID should report mismatch and NOT auto-chown
	prep2, err := prepareMountWithConfig(MountPrepareRequest{
		Path:      newDir,
		TargetUID: uid + 1,
		TargetGID: gid + 1,
	}, mountsFile, allowed)
	if err != nil {
		t.Fatalf("second prepareMountWithConfig failed: %v", err)
	}
	if prep2.Action != "existing" {
		t.Fatalf("expected action=existing, got %q", prep2.Action)
	}
	if prep2.Inspect.Status != MountStatusErrPermMismatch {
		t.Fatalf("expected ERR_PERMISSION_MISMATCH, got %q", prep2.Inspect.Status)
	}
	if !prep2.Inspect.CanFix {
		t.Fatalf("expected CanFix=true for allowed POSIX mismatch")
	}

	// Non-POSIX filesystem should warn and block prepare
	exfatFile := filepath.Join(t.TempDir(), "mounts_exfat")
	if err := os.WriteFile(exfatFile, []byte("/dev/sdb1 "+root+" exfat rw 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inspected := inspectMountsWithConfig([]MountInspectItem{{
		Path:      newDir,
		TargetUID: uid,
		TargetGID: gid,
	}}, exfatFile, allowed)
	if inspected[0].Status != MountStatusWarnNonPOSIXFS {
		t.Fatalf("expected WARN_NON_POSIX_FS, got %q", inspected[0].Status)
	}

	// FixPermissions requires confirm=true
	if _, err := fixMountPermissionsWithConfig(MountFixRequest{
		Path:      newDir,
		TargetUID: uid,
		TargetGID: gid,
		Confirm:   false,
	}, mountsFile, allowed); err == nil {
		t.Fatalf("expected confirm=false to be rejected")
	}
}
