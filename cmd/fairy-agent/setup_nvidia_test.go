package main

import "testing"

func TestNvidiaDevicePath(t *testing.T) {
	for _, name := range []string{"nvidiactl", "nvidia0", "nvidia12"} {
		if !nvidiaDevicePath(name) {
			t.Errorf("skipped %s", name)
		}
	}
	for _, name := range []string{"nvidia", "nvidia-uvm", "nvidia-caps", "nvidia-modeset", "nvidia١", "nvidia0 rw", "nvidia0\nDeviceAllow=/dev/mem"} {
		if nvidiaDevicePath(name) {
			t.Errorf("accepted %q", name)
		}
	}
}
