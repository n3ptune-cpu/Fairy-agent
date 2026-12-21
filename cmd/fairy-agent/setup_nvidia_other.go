//go:build !linux

package main

import "errors"

func setupNvidia(bool) (string, error) {
	return "", errors.New("NVIDIA service device setup is only available on Linux with systemd")
}
