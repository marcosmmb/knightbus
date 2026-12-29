#!/usr/bin/env bash
# Native Tauri, Debian packaging, and an isolated X11 login for the GUI smoke test.
set -euo pipefail
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libssl-dev pkg-config \
    desktop-file-utils dpkg-dev dbus-daemon xvfb xauth xdotool iproute2
