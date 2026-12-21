#!/usr/bin/python3
"""Fairy desktop companion. Run as the signed-in desktop user."""
import fcntl
import json
import os
import subprocess
import time
from pathlib import Path
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")
gi.require_version("Notify", "0.7")
from gi.repository import Gtk, GLib, AyatanaAppIndicator3 as Indicator, Notify

root = Path("/var/lib/fairy-desktop")
consent = root / "consent/enabled"
prefs = Path(GLib.get_user_config_dir()) / "fairy-desktop/notifications"
lock = (Path(GLib.get_user_runtime_dir()) / "fairy-tray.lock").open("a")
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit(0)
since = time.time()
lock_since = since
seen_locks = set()
lock_consent = root / "consent/allow-lock"
lock_pref = prefs.with_name("allow-lock")
session = os.environ.get("XDG_SESSION_ID")
seen = set()
Notify.init("Fairy Agent")
icon = Indicator.Indicator.new("fairy-agent", "fairy-agent-tray",
                               Indicator.IndicatorCategory.APPLICATION_STATUS)
icon.set_status(Indicator.IndicatorStatus.ACTIVE)
menu = Gtk.Menu()
status = Gtk.MenuItem(label="Fairy Agent")
status.set_sensitive(False)
toggle = Gtk.MenuItem(label="Start agent")
alerts = Gtk.CheckMenuItem(label="Allow desktop notifications")
alerts.set_active(prefs.is_file())
allow_lock = Gtk.CheckMenuItem(label="Allow remote lock")
allow_lock.set_sensitive(bool(session))
allow_lock.set_active(bool(session) and lock_pref.is_file())
startup = Path(GLib.get_user_config_dir()) / "autostart/fairy-agent-tray.desktop"
login = Gtk.CheckMenuItem(label="Start tray at sign-in")
login.set_active(startup.is_file())
quit_item = Gtk.MenuItem(label="Exit tray")
for item in (status, toggle, alerts, allow_lock, login, quit_item):
    menu.append(item)
menu.show_all()
icon.set_menu(menu)


def change_preference(item):
    global since
    since = time.time()
    if item.get_active():
        prefs.parent.mkdir(parents=True, exist_ok=True)
        prefs.touch(mode=0o600)
    else:
        prefs.unlink(missing_ok=True)
        consent.unlink(missing_ok=True)


def change_lock_preference(item):
    global lock_since
    lock_since = time.time()
    if item.get_active():
        lock_pref.parent.mkdir(parents=True, exist_ok=True)
        lock_pref.touch(mode=0o600)
    else:
        lock_pref.unlink(missing_ok=True)
        lock_consent.unlink(missing_ok=True)


def refresh_lock():
    if not session or not allow_lock.get_active():
        return
    try:
        lock_consent.touch(mode=0o644)
        paths = set((root / "inbox").glob("lock-*.tmp.json"))
        seen_locks.intersection_update(paths)
        for path in sorted(paths - seen_locks):
            seen_locks.add(path)
            info = path.stat()
            if info.st_mtime >= lock_since and info.st_size <= 4096:
                request = json.loads(path.read_text(encoding="utf-8"))
                if request["expires"] > time.time():
                    subprocess.run(["/usr/bin/loginctl", "lock-session", "--", session],
                                   timeout=2, check=True)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
        lock_consent.unlink(missing_ok=True)
        print(type(err).__name__, flush=True)


def refresh():
    refresh_lock()
    try:
        state = subprocess.run(["/usr/bin/systemctl", "is-active", "fairy-agent.service"],
                               capture_output=True, text=True, timeout=1).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        state = "unknown"
    status.set_label("Fairy Agent · " + state)
    toggle.set_sensitive(state in ("active", "inactive", "failed"))
    toggle.set_label("Stop agent" if state == "active" else "Start agent")
    if not alerts.get_active():
        return True
    try:
        consent.touch(mode=0o644)
        paths = set((root / "inbox").glob("notice-*.tmp.json"))
        seen.intersection_update(paths)
        for path in sorted(paths - seen):
            info = path.stat()
            if info.st_mtime >= since and info.st_size <= 4096:
                msg = json.loads(path.read_text(encoding="utf-8"))
                if msg["expires"] > time.time():
                    Notify.Notification.new("Fairy | Administrator message",
                        GLib.markup_escape_text(msg["message"]), "fairy-agent-tray").show()
            seen.add(path)
    except (OSError, ValueError, KeyError, GLib.Error) as err:
        status.set_label("Fairy · Desktop inbox unavailable")
        print(type(err).__name__, flush=True)
    return True


def set_login(item):
    if item.get_active():
        startup.parent.mkdir(parents=True, exist_ok=True)
        startup.write_text("[Desktop Entry]\nType=Application\nName=Fairy Agent\n"
                           "Exec=/usr/local/bin/fairy-tray\nTerminal=false\n", encoding="utf-8")
    else:
        startup.unlink(missing_ok=True)


def service_action(item):
    action = "stop" if item.get_label() == "Stop agent" else "start"
    subprocess.Popen(["/usr/bin/systemctl", action, "fairy-agent.service"])


toggle.connect("activate", service_action)
login.connect("toggled", set_login)
alerts.connect("toggled", change_preference)
allow_lock.connect("toggled", change_lock_preference)
quit_item.connect("activate", lambda *_: Gtk.main_quit())
refresh()
GLib.timeout_add_seconds(3, refresh)
try:
    Gtk.main()
finally:
    consent.unlink(missing_ok=True)
    lock_consent.unlink(missing_ok=True)
    Notify.uninit()
