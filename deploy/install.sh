#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

[[ $EUID -ne 0 ]] && error "This installer must be run as root."
python3 --version &>/dev/null || error "Python 3 not found."
if ! python3 -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)"; then
    error "Python 3.10+ required"
fi
info "Python $(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")') detected"

info "Installing PyYAML..."
pip3 install --break-system-packages --quiet PyYAML 2>/dev/null || pip3 install --quiet PyYAML

info "Installing nfs-monitor package..."
pip3 install --break-system-packages --quiet "$PROJECT_DIR" 2>/dev/null || pip3 install --quiet "$PROJECT_DIR"

CONFIG_DIR="/etc/nfs-monitor"
mkdir -p "$CONFIG_DIR"
if [[ ! -f "$CONFIG_DIR/config.yaml" ]]; then
    cp "$PROJECT_DIR/config.yaml" "$CONFIG_DIR/config.yaml"
    info "Config installed to $CONFIG_DIR/config.yaml"
else
    warn "Config already exists — not overwriting"
fi

mkdir -p /var/log/nfs-monitor && chmod 750 /var/log/nfs-monitor
info "Log directory: /var/log/nfs-monitor"

cp "$SCRIPT_DIR/nfs-monitor.service" /etc/systemd/system/nfs-monitor.service
systemctl daemon-reload
info "systemd service installed"

cp "$SCRIPT_DIR/logrotate-nfs-monitor" /etc/logrotate.d/nfs-monitor
info "logrotate config installed"

echo ""
info "Installation complete!"
echo ""
echo "  Quick start:"
echo "    1. Edit config:         vi /etc/nfs-monitor/config.yaml"
echo "    2. Test with a scan:    nfs-monitor scan"
echo "    3. Start the daemon:    systemctl start nfs-monitor"
echo "    4. Enable on boot:      systemctl enable nfs-monitor"
echo "    5. Check status:        nfs-monitor status"
echo "    6. View recent events:  nfs-monitor tail -n 20"
echo ""
