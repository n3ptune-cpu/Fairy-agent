package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/n3ptune-cpu/Fairy-agent/pkg/agent/api"
)

func desktopDir() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\FairyDesktop`
	}
	return "/var/lib/fairy-desktop"
}
func (a *Agent) desktopEnabled() bool { return a.hasCtl && desktopReady(a.desktopInbox) }
func desktopReady(dir string) bool {
	return desktopConsentFresh(dir, "enabled")
}
func desktopConsentFresh(dir, name string) bool {
	info, err := os.Lstat(filepath.Join(dir, "consent", name))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	age := time.Since(info.ModTime())
	return age >= 0 && age < 15*time.Second
}
func (a *Agent) desktopLockEnabled() bool {
	return a.hasCtl && desktopConsentFresh(a.desktopInbox, "allow-lock")
}

func (a *Agent) desktopLock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Approval *api.Approval `json:"approval"`
	}
	if decodeStrictBody(r, &body) != nil {
		writeJSON(w, 400, map[string]string{"error": "Invalid desktop lock request"})
		return
	}
	req := api.ApprovalRequest{Verb: api.ApproveDesktopLock}
	if _, ref := a.d.Approval.Admit(req, body.Approval); ref != nil {
		writeRefusal(w, ref)
		return
	}
	if err := queueDesktopRequest(a.desktopInbox, "lock", ""); err != nil {
		writeJSON(w, 503, map[string]string{"error": "Desktop inbox unavailable. Check the tray installation."})
		return
	}
	writeJSON(w, 202, map[string]bool{"queued": true})
}

func (a *Agent) desktopNotify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Message string `json:"message"`
	}
	if decodeStrictBody(r, &body) != nil || strings.TrimSpace(body.Message) == "" || utf8.RuneCountInString(body.Message) > 240 || strings.IndexFunc(body.Message, func(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) }) >= 0 {
		writeJSON(w, 400, map[string]string{"error": "Use 1–240 printable characters on one line"})
		return
	}
	if !a.desktopEnabled() {
		writeJSON(w, 404, map[string]string{"error": "Desktop notifications are off"})
		return
	}
	if err := queueDesktop(a.desktopInbox, body.Message); err != nil {
		writeJSON(w, 503, map[string]string{"error": "Desktop inbox unavailable. Check the tray installation."})
		return
	}
	writeJSON(w, 202, map[string]bool{"queued": true})
}

// No tokens or user-controlled paths cross into the interactive session.
// The desktop user has read-only access. Expired notices are never displayed.
func queueDesktop(dir, message string) error {
	return queueDesktopRequest(dir, "notice", message)
}
func queueDesktopRequest(dir, kind, message string) error {
	f, err := os.CreateTemp(filepath.Join(dir, "inbox"), kind+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	raw, err := json.Marshal(map[string]any{"message": message, "expires": time.Now().Add(time.Minute).Unix()})
	if err == nil {
		_, err = f.Write(raw)
	}
	if err == nil && runtime.GOOS != "windows" {
		err = f.Chmod(0640)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	path := f.Name() + ".json"
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	time.AfterFunc(65*time.Second, func() { _ = os.Remove(path) })
	// Clean up any previous service instance's expired notices.
	files, _ := filepath.Glob(filepath.Join(dir, "inbox", kind+"-*.tmp.json"))
	for _, old := range files {
		if info, e := os.Lstat(old); e == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 2*time.Minute {
			_ = os.Remove(old)
		}
	}
	return nil
}
