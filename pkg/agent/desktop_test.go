package agent

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDesktopConsent(t *testing.T) {
	a := New(mustParse(t, ""), Tokens{Read: readTok, Control: ctlTok}, Deps{})
	a.desktopInbox = t.TempDir()
	for _, dir := range []string{"consent", "inbox"} {
		if e := os.Mkdir(filepath.Join(a.desktopInbox, dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	handler := a.Handler()
	post := func(tok, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/desktop/notify", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d %s, expected %d", w.Code, w.Body, want)
		}
	}
	const msg = `{"message":"Maintenance at 8"}`
	post(ctlTok, msg, 404)
	file := filepath.Join(a.desktopInbox, "consent", "enabled")
	if e := os.WriteFile(file, []byte("on"), 0600); e != nil {
		t.Fatal(e)
	}
	post(readTok, msg, 401)
	post(ctlTok, `{"message":"a","message":"b"}`, 400)
	post(ctlTok, `{"message":"a\nb"}`, 400)
	post(ctlTok, msg, 202)
	paths, _ := filepath.Glob(filepath.Join(a.desktopInbox, "inbox", "*.json"))
	if len(paths) != 1 {
		t.Fatal(paths)
	}
	b, _ := os.ReadFile(paths[0])
	var notice struct {
		Message string
		Expires int64
	}
	if json.Unmarshal(b, &notice) != nil || notice.Message != "Maintenance at 8" || notice.Expires <= time.Now().Unix() {
		t.Fatal(string(b))
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	post(ctlTok, msg, 404)
}

func TestDesktopLockRefusesWithoutPasskeyTrust(t *testing.T) {
	a := New(mustParse(t, ""), Tokens{Read: readTok, Control: ctlTok}, Deps{})
	a.desktopInbox = t.TempDir()
	for _, dir := range []string{"consent", "inbox"} {
		if err := os.Mkdir(filepath.Join(a.desktopInbox, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	handler := a.Handler()
	post := func(path, token, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d %s, expected %d", path, w.Code, w.Body, want)
		}
	}
	if err := os.WriteFile(filepath.Join(a.desktopInbox, "consent", "enabled"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	post("/desktop/lock", ctlTok, "{}", 404)
	if err := os.WriteFile(filepath.Join(a.desktopInbox, "consent", "allow-lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	post("/desktop/lock", readTok, "{}", 401)
	post("/desktop/lock", ctlTok, "{}", 409)
	post("/approval/challenge", ctlTok, `{"verb":"desktop_lock"}`, 409)
	paths, err := os.ReadDir(filepath.Join(a.desktopInbox, "inbox"))
	if err != nil || len(paths) != 0 {
		t.Fatalf("refused lock wrote to inbox: %v, %v", paths, err)
	}
}
