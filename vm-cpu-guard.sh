#!/usr/bin/env bash
set -euo pipefail

THRESHOLD="${1:-25}"      # % of total host CPU (20-30 recommended)
COOLDOWN="${2:-300}"      # seconds before same VM can be auto-stopped again
STATE_DIR="/run/vm-cpu-guard"
DB="/root/vps.db"
mkdir -p "$STATE_DIR"

CORES=$(nproc)
HOST_CAP_NS=$(( CORES * 1000000000 ))

kvm_cpu_ns() {
  virsh domstats "$1" --cpu-total 2>/dev/null \
    | awk -F= '/cpu\.time=/{print $2}' | head -1
}

lxc_cpu_ns() {
  local c="$1"
  for p in \
    "/sys/fs/cgroup/system.slice/lxc/$c/cpu.stat" \
    "/sys/fs/cgroup/lxc.payload.$c/cpu.stat" \
    "/sys/fs/cgroup/cpu,cpuacct/lxc/$c/cpuacct.usage"
  do
    if [ -r "$p" ]; then
      case "$p" in
        *cpu.stat) awk '/usage_usec/{print $2*1000}' "$p"; return ;;
        *) cat "$p"; return ;;
      esac
    fi
  done
  lxc-cgroup -n "$c" cpuacct.usage 2>/dev/null || echo 0
}

mark_stopped() {
  local name="$1"
  python3 - "$DB" "$name" <<'PY'
import sqlite3, sys
db, name = sys.argv[1], sys.argv[2]
c = sqlite3.connect(db)
c.execute("UPDATE vps SET status='stopped' WHERE container_name=?", (name,))
c.commit(); c.close()
PY
}

stop_kvm() {
  local name="$1"
  virsh destroy "$name" 2>/dev/null && {
    echo "$(date -Is) STOPPED KVM $name" >> "$STATE_DIR/actions.log"
    mark_stopped "$name"
  }
}

stop_lxc() {
  local name="$1"
  lxc stop "$name" --force 2>/dev/null || true
  echo "$(date -Is) STOPPED LXC $name" >> "$STATE_DIR/actions.log"
  mark_stopped "$name"
}

check_one() {
  local kind="$1" name="$2" t1 t2 dt cpu_pct last now
  local lastfile="$STATE_DIR/${kind}_${name}.last"

  t1=$([ "$kind" = "KVM" ] && kvm_cpu_ns "$name" || lxc_cpu_ns "$name")
  t1=${t1:-0}
  sleep 2
  t2=$([ "$kind" = "KVM" ] && kvm_cpu_ns "$name" || lxc_cpu_ns "$name")
  t2=${t2:-0}

  dt=$(( t2 - t1 ))
  [ "$dt" -le 0 ] && return 0

  cpu_pct=$(( dt * 100 / (HOST_CAP_NS * 2) ))
  echo "$kind $name: ${cpu_pct}%"

  if [ "$cpu_pct" -ge "$THRESHOLD" ]; then
    last=0
    [ -f "$lastfile" ] && last=$(cat "$lastfile" 2>/dev/null || echo 0)
    now=$(date +%s)
    if [ $(( now - last )) -lt "$COOLDOWN" ]; then
      return 0
    fi
    [ "$kind" = "KVM" ] && stop_kvm "$name" || stop_lxc "$name"
    date +%s > "$lastfile"
  fi
}

for vm in $(virsh list --name --state-running 2>/dev/null || true); do
  check_one KVM "$vm" || true
done

for c in $(lxc list status=running --format csv -c n 2>/dev/null | tr -d '"' | grep -v '^$' || true); do
  check_one LXC "$c" || true
done
