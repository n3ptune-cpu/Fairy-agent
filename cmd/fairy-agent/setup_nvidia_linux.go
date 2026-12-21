//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const nvidiaUnitDir = "/etc/systemd/system/fairy-agent.service.d"
const nvidiaDropInName = "60-fairy-nvidia-devices.conf"

func setupNvidia(prepareOnly bool) (string, error) {
	if os.Geteuid() != 0 {
		return "", errors.New("run this command as root")
	}
	paths, err := nvidiaDevicePaths("/dev")
	if err != nil {
		return "", err
	}
	changed, err := writeNvidiaDropIn(nvidiaUnitDir, paths)
	if err != nil {
		return "", err
	}
	// A manual refresh reapplies even an unchanged file, for example after a
	// previous daemon-reload was interrupted. New installs reload later.
	if !prepareOnly && (changed || len(paths) > 0) {
		ctl, err := nvidiaSystemctl()
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		for _, args := range [][]string{{"daemon-reload"}, {"try-restart", "fairy-agent.service"}} {
			if output, err := exec.CommandContext(ctx, ctl, args...).CombinedOutput(); err != nil {
				return "", fmt.Errorf("systemctl %s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
			}
		}
	}
	if len(paths) == 0 {
		return "No NVIDIA control device and GPU found.", nil
	}
	return fmt.Sprintf("Configured Fairy's NVIDIA device access for %d GPU(s).", len(paths)-1), nil
}

func nvidiaDevicePaths(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var control string
	var gpus []string
	for _, entry := range entries {
		if !nvidiaDevicePath(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // the driver removed the device during discovery
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeCharDevice == 0 {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if entry.Name() == "nvidiactl" {
			control = path
		} else {
			gpus = append(gpus, path)
		}
	}
	if control == "" || len(gpus) == 0 {
		return nil, nil
	}
	return append([]string{control}, gpus...), nil
}

func writeNvidiaDropIn(dir string, paths []string) (bool, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if len(paths) == 0 {
			return false, nil
		}
		if err := os.Mkdir(dir, 0755); err != nil && !errors.Is(err, fs.ErrExist) {
			return false, err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return false, fmt.Errorf("unsafe systemd drop-in directory: %s", dir)
	}
	destination := filepath.Join(dir, nvidiaDropInName)
	if len(paths) == 0 {
		err := os.Remove(destination)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	var contents strings.Builder
	contents.WriteString("# Managed by fairy-agent setup-nvidia.\n[Service]\n")
	for _, path := range paths {
		fmt.Fprintf(&contents, "DeviceAllow=%s rw\n", path)
	}
	// Never follow a symlink already at the destination.
	if info, err := os.Lstat(destination); err == nil && info.Mode().IsRegular() {
		if old, err := os.ReadFile(destination); err == nil && string(old) == contents.String() {
			return false, nil
		}
	}
	f, err := os.CreateTemp(dir, ".fairy-nvidia-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(contents.String())
	if writeErr == nil {
		writeErr = f.Chmod(0644)
	}
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return false, err
	}
	if err := os.Rename(f.Name(), destination); err != nil {
		return false, err
	}
	return true, nil
}

func nvidiaSystemctl() (string, error) {
	for _, path := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", errors.New("systemctl not found")
}
