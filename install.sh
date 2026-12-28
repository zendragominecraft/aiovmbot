#!/usr/bin/env bash
set -euo pipefail
[ -r /dev/tty ] && exec < /dev/tty

REPO_RAW="${REPO_RAW:-https://raw.githubusercontent.com/zendragominecraft/aiovmbot/main}"
INSTALL_DIR="${INSTALL_DIR:-/root}"
SERVICE_NAME="zenxcloud-bot"

echo "======================================================="
echo "  ZenXCloud Bot Installer (Universal)"
echo "======================================================="
[ "$(id -u)" = "0" ] || { echo "Run as root."; exit 1; }

# --- Host detection ---
echo ""
echo "==> Detecting host capabilities..."
HOST_TYPE="unknown"
if [ -f /proc/user_beancounters ]; then
  HOST_TYPE="openvz"
elif [ -f /.dockerenv ]; then
  HOST_TYPE="docker-guest"
elif command -v systemd-detect-virt >/dev/null 2>&1; then
  VIRT=$(systemd-detect-virt 2>/dev/null || echo none)
  case "$VIRT" in
    kvm|qemu) HOST_TYPE="kvm-guest" ;;
    lxc|lxd|incus) HOST_TYPE="lxc-guest" ;;
    docker|podman) HOST_TYPE="docker-guest" ;;
    openvz) HOST_TYPE="openvz" ;;
    none) HOST_TYPE="bare-metal" ;;
    *) HOST_TYPE="$VIRT" ;;
  esac
fi
INIT_SYSTEM="unknown"
[ -r /proc/1/comm ] && INIT_SYSTEM=$(tr -d '\n' < /proc/1/comm)
CGROUP_MODE="none"
[ -f /sys/fs/cgroup/cgroup.controllers ] && CGROUP_MODE="v2"
[ -d /sys/fs/cgroup/memory ] && [ "$CGROUP_MODE" = "none" ] && CGROUP_MODE="v1"
echo "   Host: $HOST_TYPE | init: $INIT_SYSTEM | cgroups: $CGROUP_MODE"

LXC_OK="no"
if [ "$HOST_TYPE" != "openvz" ] && [ "$INIT_SYSTEM" = "systemd" ] && [ "$CGROUP_MODE" != "none" ]; then
  if [ -w /sys/fs/cgroup/cgroup.procs ] 2>/dev/null || [ -w /sys/fs/cgroup/memory ] 2>/dev/null; then
    LXC_OK="yes"
  fi
fi

KVM_OK="no"
if [ "$HOST_TYPE" != "openvz" ] && [ -e /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && grep -qE '(vmx|svm)' /proc/cpuinfo 2>/dev/null; then
  KVM_OK="yes"
fi

echo "   LXC: $LXC_OK | KVM: $KVM_OK"

if [ "$LXC_OK" = "no" ] && [ "$KVM_OK" = "no" ]; then
  echo "⚠️  Neither LXC nor KVM usable on this host. Bot will install but zendeploy disabled."
  read -rp "Continue anyway? [y/N]: " CONT || true
  [[ "${CONT:-N}" =~ ^[Yy]$ ]] || exit 1
fi

# --- Prompts ---
echo ""
read -rsp "1) Discord bot token: " DISCORD_TOKEN; echo ""
[ -n "$DISCORD_TOKEN" ] || { echo "❌ Token empty"; exit 1; }

echo ""
read -rp "2) Do you have a dedicated public IPv4? [y/N]: " HAS_IPV4 || true
HAS_IPV4="${HAS_IPV4:-N}"

if [[ "$HAS_IPV4" =~ ^[Yy]$ ]]; then
  PUB_IP="$(curl -fsSL --max-time 8 https://api.ipify.org 2>/dev/null || curl -fsSL --max-time 8 https://ifconfig.me 2>/dev/null || true)"
  if [ -z "$PUB_IP" ]; then read -rp "   Enter public IPv4: " PUB_IP; fi
  echo "   ✓ Public IP: $PUB_IP"
  WEBSSH_URL="http://${PUB_IP}:5000"
  WANT_CF="N"
else
  echo ""
  read -rp "3) WebSSH public URL (e.g. https://ssh.example.com): " WEBSSH_URL
  [ -n "$WEBSSH_URL" ] || { echo "❌ Empty"; exit 1; }
  echo ""
  read -rp "4) Install cloudflared (Cloudflare Tunnel)? [y/N]: " WANT_CF || true
  WANT_CF="${WANT_CF:-N}"
fi

echo ""
read -rp "5) Main admin Discord ID: " ADMIN_ID
[ -n "$ADMIN_ID" ] || { echo "❌ Empty"; exit 1; }

# --- Install ---
echo ""
echo "======================================================="
echo "  Installing packages..."
echo "======================================================="
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  curl ca-certificates gnupg lsb-release git \
  python3 python3-pip python3-venv \
  socat iptables iproute2 || true

if [ "$LXC_OK" = "yes" ]; then
  echo "==> Installing LXD..."
  DEBIAN_FRONTEND=noninteractive apt-get install -y lxd || true
fi

if [ "$KVM_OK" = "yes" ]; then
  echo "==> Installing KVM/libvirt..."
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    qemu-system-x86 qemu-utils ovmf \
    libvirt-daemon-system libvirt-clients virtinst \
    cloud-image-utils cloud-init \
    libguestfs-tools genisoimage || true
fi

echo "==> Installing Python modules..."
pip3 install --break-system-packages -U \
  discord.py python-dotenv requests paramiko flask argon2-cffi aiohttp || true

echo "==> Creating 32 GiB swap (if missing)..."
if ! swapon --show=NAME --noheadings 2>/dev/null | grep -q swap; then
  fallocate -l 32G /swapfile2 2>/dev/null || dd if=/dev/zero of=/swapfile2 bs=1M count=32768 status=none
  chmod 600 /swapfile2
  mkswap /swapfile2 >/dev/null
  swapon /swapfile2
  grep -q '/swapfile2' /etc/fstab || echo '/swapfile2 none swap sw 0 0' >> /etc/fstab
fi

echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-zenxcloud.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

if [ "$LXC_OK" = "yes" ]; then
  echo "==> Initialising LXD..."
  systemctl enable --now lxd >/dev/null 2>&1 || true
  if ! lxc profile show default >/dev/null 2>&1; then
    lxd init --auto --storage-backend=dir >/dev/null 2>&1 || true
  fi
  if ! lxc profile show default 2>/dev/null | grep -qE '^\s+root:\s*$'; then
    POOL=$(lxc storage list --format csv 2>/dev/null | head -1 | cut -d, -f1)
    [ -z "$POOL" ] && POOL=default
    lxc storage create "$POOL" dir >/dev/null 2>&1 || true
    lxc profile device add default root disk path=/ pool="$POOL" >/dev/null 2>&1 || true
  fi
  if ! lxc profile show default 2>/dev/null | grep -qE '^\s+type:\s*nic'; then
    NET=$(lxc network list --format csv 2>/dev/null | awk -F, '$2=="bridge" && toupper($3)=="YES"{print $1; exit}')
    [ -z "$NET" ] && NET=lxdbr0
    lxc network create "$NET" >/dev/null 2>&1 || true
    lxc profile device add default eth0 nic network="$NET" name=eth0 >/dev/null 2>&1 || true
  fi
fi

if [ "$KVM_OK" = "yes" ]; then
  echo "==> Setting up KVM/libvirt..."
  systemctl enable --now libvirtd >/dev/null 2>&1 || true
  virsh net-list --all 2>/dev/null | grep -q default || virsh net-start default 2>/dev/null || true
  virsh net-autostart default 2>/dev/null || true
  mkdir -p /var/lib/libvirt/images
  if [ ! -s /var/lib/libvirt/images/ubuntu-22.04.qcow2 ]; then
    echo "==> Downloading Ubuntu 22.04 cloud image..."
    curl -fL --retry 3 -o /var/lib/libvirt/images/ubuntu-22.04.qcow2 \
      https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img || true
  fi
fi

if [[ "$WANT_CF" =~ ^[Yy]$ ]]; then
  echo "==> Installing cloudflared..."
  if ! command -v cloudflared >/dev/null 2>&1; then
    curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | gpg --dearmor -o /usr/share/keyrings/cloudflare-main.gpg
    echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" > /etc/apt/sources.list.d/cloudflared.list
    apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y cloudflared || true
  fi
  echo "   Run: cloudflared tunnel login"
  echo "   Then: cloudflared service install <TOKEN>"
  echo "   Route tunnel to http://localhost:5000"
fi

echo "==> Downloading bot files..."
cd "$INSTALL_DIR"
for f in bot.py zendeploy_addon.py zenpanel_addon.py invite_addon.py antimine_addon.py webssh.html .env.example; do
  curl -fsSL "$REPO_RAW/$f" -o "$INSTALL_DIR/$f"
done

echo "==> Writing .env..."
cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env" 2>/dev/null || touch "$INSTALL_DIR/.env"
sed -i "s|^DISCORD_TOKEN=.*|DISCORD_TOKEN=$DISCORD_TOKEN|" "$INSTALL_DIR/.env"
sed -i "s|^MAIN_ADMIN_ID=.*|MAIN_ADMIN_ID=$ADMIN_ID|" "$INSTALL_DIR/.env"
sed -i "s|^WEBSSH_URL_FORMAT=.*|WEBSSH_URL_FORMAT=$WEBSSH_URL|" "$INSTALL_DIR/.env"
{
  echo ""
  echo "# Capabilities written by install.sh"
  echo "HOST_TYPE=$HOST_TYPE"
  echo "HOST_LXC=$LXC_OK"
  echo "HOST_KVM=$KVM_OK"
} >> "$INSTALL_DIR/.env"
chmod 600 "$INSTALL_DIR/.env"


echo "==> Installing CPU guard (auto-stop VMs/containers >25% host CPU)..."
curl -fsSL "$REPO_RAW/vm-cpu-guard.sh" -o /usr/local/sbin/vm-cpu-guard.sh || true
chmod +x /usr/local/sbin/vm-cpu-guard.sh || true

cat > /etc/systemd/system/vm-cpu-guard.service <<'GUARD_UNIT'
[Unit]
Description=Auto-stop VMs/containers using too much CPU
After=network.target libvirtd.service lxd.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vm-cpu-guard.sh 25 300
GUARD_UNIT

cat > /etc/systemd/system/vm-cpu-guard.timer <<'GUARD_TIMER'
[Unit]
Description=Run vm-cpu-guard every 2 minutes

[Timer]
OnBootSec=3min
OnUnitActiveSec=2min
Unit=vm-cpu-guard.service

[Install]
WantedBy=timers.target
GUARD_TIMER

systemctl daemon-reload
systemctl enable --now vm-cpu-guard.timer || true

echo "==> Creating systemd service..."
cat > /etc/systemd/system/${SERVICE_NAME}.service <<UNIT
[Unit]
Description=ZenXCloud Discord Bot
After=network.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/python3 $INSTALL_DIR/bot.py
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now ${SERVICE_NAME}

echo "==> Waiting for startup..."
sleep 10
systemctl status ${SERVICE_NAME} --no-pager -l | head -12 || true
journalctl -u ${SERVICE_NAME} -n 15 --no-pager | tail -10 || true

echo ""
echo "======================================================="
echo "  ✅ Install complete"
echo "======================================================="
echo "Host: $HOST_TYPE | LXC: $LXC_OK | KVM: $KVM_OK"
echo "Admin: $ADMIN_ID | WebSSH: $WEBSSH_URL"
echo "Logs: journalctl -u ${SERVICE_NAME} -f"
echo "======================================================="
