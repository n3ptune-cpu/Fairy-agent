#!/bin/sh
set -eu
user=${1:?Pass the desktop login name}
id "$user" >/dev/null
test "$(id -u)" = 0
test "$(id -u "$user")" != 0
command -v setfacl >/dev/null
root=/var/lib/fairy-desktop
# Reuse only a directory that root made (a second run), never one planted by another account.
if [ -e "$root" ] || [ -L "$root" ]; then
  [ ! -L "$root" ] && [ -d "$root" ] && [ "$(stat -c %u "$root")" = 0 ] || { echo "$root is not root's directory" >&2; exit 1; }
else
  mkdir -m 755 "$root"
fi
install -d -o fairy-agent -g fairy-agent -m 0700 "$root/inbox"
setfacl -m "u:$user:rx,d:u:$user:r--" "$root/inbox"
install -d -o "$user" -g fairy-agent -m 0750 "$root/consent"
install -m 0755 "$(dirname "$0")/fairy-tray.py" /usr/local/bin/fairy-tray
install -D -m 0644 "$(dirname "$0")/fairy-agent-tray.svg" /usr/local/share/icons/hicolor/scalable/apps/fairy-agent-tray.svg
install -d /etc/systemd/system/fairy-agent.service.d
printf '[Service]\nReadWritePaths=/var/lib/fairy-desktop/inbox\n' > /etc/systemd/system/fairy-agent.service.d/desktop.conf
systemctl daemon-reload
# Start at sign-in. Written as the user, so root follows no link in their home.
runuser -u "$user" -- sh -c 'd="$HOME/.config/autostart"; mkdir -p "$d" && printf "[Desktop Entry]\nType=Application\nName=Fairy Agent\nExec=/usr/local/bin/fairy-tray\nTerminal=false\n" > "$d/fairy-agent-tray.desktop"'
echo 'Restart fairy-agent when ready. Run fairy-tray as the desktop user.'
