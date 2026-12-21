package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/n3ptune-cpu/Fairy-agent/pkg/agent/api"
)

const fanFloorLifetime = 5 * time.Minute

type fanFloorLease struct {
	Percent int   `json:"percent"`
	Issued  int64 `json:"issued"`
	Expires int64 `json:"expires"`
}

func fanFloorDir() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	return `C:\ProgramData\FairyFanControl`
}

func readFanFloorFile(path string, value any) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	return err == nil && len(data) <= 1024 && json.Unmarshal(data, value) == nil
}

func (a *Agent) fanFloorChannels() []string {
	dir := fanFloorDir()
	if dir == "" || !a.hasCtl {
		return nil
	}
	var channels []string
	if !readFanFloorFile(filepath.Join(dir, "channels.json"), &channels) {
		return nil
	}
	out := make([]string, 0, len(channels))
	seen := map[string]bool{}
	for _, channel := range channels {
		if api.ValidFanFloorChannel(channel) && !seen[channel] {
			out = append(out, channel)
			seen[channel] = true
		}
	}
	return out
}

func (a *Agent) acceptsFanFloor(channel string) bool {
	for _, c := range a.fanFloorChannels() {
		if c == channel {
			return true
		}
	}
	return false
}

func (a *Agent) fanFloors(w http.ResponseWriter, _ *http.Request) {
	type row struct {
		Channel string `json:"channel"`
		Percent int    `json:"percent"`
		Expires int64  `json:"expires,omitempty"`
	}
	rows := []row{}
	now := time.Now().Unix()
	for _, channel := range a.fanFloorChannels() {
		r := row{Channel: channel}
		var lease fanFloorLease
		if readFanFloorFile(filepath.Join(fanFloorDir(), "requests", channel+".json"), &lease) &&
			validFanFloorLease(lease, now) {
			r.Percent, r.Expires = lease.Percent, lease.Expires
		}
		rows = append(rows, r)
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": rows})
}

func validFanFloorLease(lease fanFloorLease, now int64) bool {
	return lease.Percent > 0 && lease.Percent <= 100 && lease.Issued > 0 &&
		lease.Issued <= now && now < lease.Expires &&
		lease.Expires-lease.Issued <= int64(fanFloorLifetime/time.Second)
}

func (a *Agent) setFanFloor(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Channel  string        `json:"channel"`
		Percent  *int          `json:"percent"`
		Approval *api.Approval `json:"approval"`
	}
	req := api.ApprovalRequest{Verb: api.ApproveFanFloor, Source: &body.Channel}
	if decodeStrictBody(r, &body) != nil {
		writeJSON(w, 400, map[string]string{"error": "Invalid fan minimum request"})
		return
	}
	req.Percent = body.Percent
	if _, err := req.Canonical(); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if !a.acceptsFanFloor(body.Channel) {
		writeJSON(w, 404, map[string]string{"error": "This fan group is not enabled on the PC"})
		return
	}
	if _, ref := a.d.Approval.Admit(req, body.Approval); ref != nil {
		writeRefusal(w, ref)
		return
	}
	now := time.Now()
	lease := fanFloorLease{Percent: *body.Percent, Issued: now.Unix(), Expires: now.Add(fanFloorLifetime).Unix()}
	if err := writeFanFloorLease(filepath.Join(fanFloorDir(), "requests"), body.Channel, lease); err != nil {
		writeJSON(w, 503, map[string]string{"error": "Could not write the local Fan Control request"})
		return
	}
	writeJSON(w, 202, map[string]any{"queued": true})
}

func writeFanFloorLease(dir, channel string, lease fanFloorLease) error {
	f, err := os.CreateTemp(dir, ".floor-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := json.NewEncoder(f).Encode(lease)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, channel+".json"))
}
