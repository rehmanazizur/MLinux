#!/usr/bin/env sh
# MLinux lightweight installer for Linux / macOS.
#
#   ./install.sh              # install into an isolated venv + add a launcher
#   ./install.sh --service    # additionally install & start a systemd user service
#   ./install.sh --uninstall  # remove everything
#
# Fast: one venv, wheels only, a single launcher on your PATH. No root required.
set -eu

APP_HOME="${MLINUX_HOME:-$HOME/.local/share/mlinux}"
VENV="$APP_HOME/venv"
BIN_DIR="$HOME/.local/bin"
LAUNCHER="$BIN_DIR/mlinux"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

uninstall() {
    echo "Removing MLinux…"
    systemctl --user disable --now mlinux.service 2>/dev/null || true
    rm -f "$HOME/.config/systemd/user/mlinux.service" "$LAUNCHER"
    rm -rf "$APP_HOME"
    echo "Done. (Your data in ~/.mlinux was left intact — delete it manually if you want.)"
    exit 0
}

[ "${1:-}" = "--uninstall" ] && uninstall

# --- pick a Python -------------------------------------------------------
PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || { echo "ERROR: python3 not found. Install Python 3.10+ and retry." >&2; exit 1; }
echo "Using $($PY --version) at $PY"

# --- create venv + install ----------------------------------------------
echo "Creating virtual environment at $VENV …"
mkdir -p "$APP_HOME" "$BIN_DIR"
"$PY" -m venv "$VENV"
# shellcheck disable=SC1091
. "$VENV/bin/activate"
python -m pip install --quiet --upgrade pip
echo "Installing MLinux and dependencies (wheels only, this is quick)…"
python -m pip install --quiet --only-binary=:all: "$SRC_DIR" \
    || python -m pip install --quiet "$SRC_DIR"

# --- launcher ------------------------------------------------------------
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env sh
exec "$VENV/bin/python" -m mlinux "\$@"
EOF
chmod +x "$LAUNCHER"
echo "Launcher installed: $LAUNCHER"
case ":$PATH:" in
    *":$BIN_DIR:"*) : ;;
    *) echo "NOTE: add $BIN_DIR to your PATH (e.g. echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.profile)";;
esac

# --- optional systemd user service --------------------------------------
if [ "${1:-}" = "--service" ]; then
    UNIT_DIR="$HOME/.config/systemd/user"
    mkdir -p "$UNIT_DIR"
    cat > "$UNIT_DIR/mlinux.service" <<EOF
[Unit]
Description=MLinux fleet manager dashboard
After=network-online.target

[Service]
ExecStart=$VENV/bin/python -m mlinux --host 127.0.0.1 --port 8760
Restart=on-failure

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now mlinux.service
    echo "systemd user service 'mlinux' enabled and started."
    echo "  logs:   journalctl --user -u mlinux -f"
fi

echo
echo "MLinux installed. Try it:"
echo "  mlinux                                    # start the dashboard"
echo "  mlinux --import inventory.example.yaml    # import your hosts first"
echo "Then open http://127.0.0.1:8760"
