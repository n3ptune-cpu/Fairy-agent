package agent

import (
	"path/filepath"
	"testing"
)

func TestFanFloorLease(t *testing.T) {
	dir := t.TempDir()
	lease := fanFloorLease{Percent: 60, Issued: 1000, Expires: 1300}
	if err := writeFanFloorLease(dir, "cpu", lease); err != nil {
		t.Fatal(err)
	}
	var read fanFloorLease
	if !readFanFloorFile(filepath.Join(dir, "cpu.json"), &read) || read != lease {
		t.Fatalf("unexpected lease: %#v", read)
	}
	if !validFanFloorLease(read, 1299) || validFanFloorLease(read, 1300) || validFanFloorLease(read, 999) {
		t.Fatal("wrong expiry or start boundary")
	}
	read.Percent = 0
	if err := writeFanFloorLease(dir, "cpu", read); err != nil {
		t.Fatal(err)
	}
	if !readFanFloorFile(filepath.Join(dir, "cpu.json"), &read) || validFanFloorLease(read, 1100) {
		t.Fatal("cleared minimum remained active")
	}
	read.Percent, read.Expires = 60, 1301
	if validFanFloorLease(read, 1100) {
		t.Fatal("accepted a lease longer than five minutes")
	}
}
