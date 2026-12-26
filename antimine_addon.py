#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Anti-mining / anti-abuse watchdog for ZenXCloud.
Scans running VMs/containers every 60s and acts on abuse."""
import asyncio, re, sqlite3, subprocess
from datetime import datetime, timezone
from pathlib import Path

DB = '/root/vps.db'
SCAN_INTERVAL = 60           # seconds between scans
CPU_ABUSE_PCT = 90           # sustained CPU % threshold
CPU_ABUSE_STRIKES = 3        # consecutive scans above threshold before action
MINING_PROC_RE = re.compile(
    r'\b(xmrig|minerd|cpuminer|cgminer|ethminer|t-rex|nbminer|phoenixminer|'
    r'lolminer|kawpowminer|srbminer|teamredminer|gminer|nheqminer|ccminer|'
    r'bfgminer|bminer|nanominer|rigel|wildrig|verusminer)\b', re.I)
MINING_POOL_PORTS = {3333, 4444, 5555, 7777, 14433, 14444, 45700, 3357, 3032, 8080, 8081}
SAFE_PORTS = {22, 80, 443, 53, 123, 20, 21, 25, 587, 993, 995}

strike_count = {}     # container -> consecutive high CPU scans
killed_log = []       # recent kills

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS abuse_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT,
        container_name TEXT,
        user_id TEXT,
        reason TEXT,
        detail TEXT,
        action TEXT
    );
    """)
    c.commit(); c.close()

def log_abuse(container, user_id, reason, detail, action):
    c = db()
    c.execute("INSERT INTO abuse_log (ts,container_name,user_id,reason,detail,action) VALUES (?,?,?,?,?,?)",
              (datetime.now(timezone.utc).isoformat(), container, str(user_id), reason, detail[:500], action))
    c.commit(); c.close()

def get_vps(name):
    c = db()
    r = c.execute("SELECT * FROM vps WHERE container_name=?", (str(name),)).fetchone()
    c.close()
    return dict(r) if r else None

def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode, ((r.stdout or '') + (r.stderr or '')).strip()
    except Exception as e:
        return 1, str(e)

def is_kvm(name):
    return run(f"virsh dominfo {name}", 15)[0] == 0

def is_lxc(name):
    return run(f"lxc info {name}", 15)[0] == 0

def list_running():
    names = set()
    rc, out = run("virsh list --name --state-running", 15)
    if rc == 0:
        for line in out.splitlines():
            if line.strip(): names.add(line.strip())
    rc, out = run("lxc list status=running --format csv -c n", 15)
    if rc == 0:
        for line in out.splitlines():
            if line.strip(): names.add(line.strip())
    return names

def exec_in(name, cmd):
    if is_lxc(name):
        return run(f"lxc exec {name} -- sh -c {cmd!r}", 30)
    elif is_kvm(name):
        # try virsh qemu-agent first, fallback to ssh via socat if available
        rc, out = run(f"virsh qemu-agent-command {name} '{{\"execute\":\"guest-exec\",\"arguments\":{{\"path\":\"/bin/sh\",\"arg\":[\"-c\",{cmd!r}]}}}}'", 30)
        if rc == 0: return 0, out
        return 1, "no agent"
    return 1, "unknown"

def get_cpu_usage(name):
    if is_lxc(name):
        rc, out = run(f"lxc info {name}", 20)
        m = re.search(r'CPU usage.*?([0-9.]+)%', out)
        if m: return float(m.group(1))
    elif is_kvm(name):
        rc, out = run(f"virsh domstats {name} --cpu-total", 20)
        m = re.search(r'cpu\.time=(\d+)', out)
        if m:
            current = int(m.group(1))
            prev = get_cpu_usage._prev.get(name, current)
            get_cpu_usage._prev[name] = current
            # time diff over ~60s; assume 1 core at 100% = 10^9 ns per second
            delta = current - prev
            pct = (delta / 10**9) / 60 * 100  # rough estimate
            return min(100.0, max(0.0, pct))
    return 0.0
get_cpu_usage._prev = {}

def find_mining_procs(name):
    if is_lxc(name):
        rc, out = run(f"lxc exec {name} -- ps auxww", 20)
        matches = MINING_PROC_RE.findall(out)
        return matches
    elif is_kvm(name):
        # try ssh via existing socat forward in port_forwards
        c = db()
        r = c.execute("SELECT host_port FROM port_forwards WHERE vps_container=? AND vps_port=22", (name,)).fetchone()
        c.close()
        if not r: return []
        port = int(r['host_port'])
        # we can't easily ssh without password; use `virsh qemu-agent-command` if available
        rc, out = run(
            f"virsh qemu-agent-command {name} '{{\"execute\":\"guest-exec\","
            f"\"arguments\":{{\"path\":\"/bin/ps\",\"arg\":[\"auxww\"]}}}}'", 20)
        return MINING_PROC_RE.findall(out)
    return []

def find_pool_connections(name):
    """Detect outbound connections to mining pool ports."""
    if is_lxc(name):
        rc, out = run(f"lxc exec {name} -- ss -tnp", 15)
    elif is_kvm(name):
        rc, out = run(f"virsh qemu-agent-command {name} '{{\"execute\":\"guest-exec\","
                      f"\"arguments\":{{\"path\":\"/bin/ss\",\"arg\":[\"-tnp\"]}}}}'", 20)
    else:
        return []
    suspects = []
    for line in out.splitlines():
        m = re.search(r':(\d+)\s+', line)
        if m:
            port = int(m.group(1))
            if port in MINING_POOL_PORTS and port not in SAFE_PORTS:
                suspects.append(port)
    return suspects

def kill_mining_procs(name, procs):
    if is_lxc(name):
        for proc in set(procs):
            run(f"lxc exec {name} -- pkill -9 -f {proc}", 15)
    elif is_kvm(name):
        for proc in set(procs):
            run(f"virsh qemu-agent-command {name} '{{\"execute\":\"guest-exec\","
                f"\"arguments\":{{\"path\":\"/usr/bin/pkill\",\"arg\":[\"-9\",\"-f\",\"{proc}\"]}}}}'", 15)

def suspend_vm(name):
    if is_lxc(name):
        run(f"lxc stop {name} --force", 30)
    elif is_kvm(name):
        run(f"virsh destroy {name}", 30)

async def watchdog():
    while True:
        try:
            names = list_running()
            for name in names:
                v = get_vps(name)
                if not v: continue
                uid = v.get('user_id', '0')

                # 1) Mining process check
                procs = find_mining_procs(name)
                if procs:
                    kill_mining_procs(name, procs)
                    log_abuse(name, uid, "mining", f"Killed: {', '.join(set(procs))}", "killed")
                    print(f"[antimine] {name}: killed miners {set(procs)}")

                # 2) Mining pool port check
                pools = find_pool_connections(name)
                if pools:
                    log_abuse(name, uid, "pool", f"Ports: {pools}", "logged")
                    print(f"[antimine] {name}: suspicious pool ports {pools}")

                # 3) Sustained CPU abuse
                cpu = get_cpu_usage(name)
                if cpu > CPU_ABUSE_PCT:
                    strike_count[name] = strike_count.get(name, 0) + 1
                    print(f"[antimine] {name}: high CPU {cpu:.1f}% strike {strike_count[name]}/{CPU_ABUSE_STRIKES}")
                    if strike_count[name] >= CPU_ABUSE_STRIKES:
                        suspend_vm(name)
                        log_abuse(name, uid, "cpu_abuse", f"Sustained >{CPU_ABUSE_PCT}% CPU ({cpu:.1f}%)", "suspended")
                        print(f"[antimine] {name}: SUSPENDED due to sustained CPU abuse")
                        strike_count[name] = 0
                else:
                    strike_count[name] = 0

        except Exception as e:
            print(f"[antimine] scan error: {e}")
        await asyncio.sleep(SCAN_INTERVAL)

def attach(bot):
    init_db()
    _started = {"flag": False}

    async def _on_ready():
        if _started["flag"]:
            return
        _started["flag"] = True
        asyncio.ensure_future(watchdog())
        print("✅ antimine_addon watchdog started")

    bot.add_listener(_on_ready, "on_ready")
    print("✅ antimine_addon attached")

    @bot.command(name="abuse_log", aliases=["abuse", "zenabuse"])
    async def abuse_log_cmd(ctx, limit: int = 15):
        if not (ctx.author.guild_permissions.administrator or ctx.author.id in getattr(bot, 'owner_ids', set())):
            return await ctx.send("Admin only.")
        c = db()
        rows = c.execute("SELECT * FROM abuse_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        c.close()
        if not rows:
            return await ctx.send("No abuse logged yet.")
        lines = [f"`{r['ts'][:16]}` **{r['container_name']}** — {r['reason']}: {r['detail'][:60]} → `{r['action']}`"
                 for r in rows]
        e = discord.Embed(title="🚨 Recent Abuse Log", description="\n".join(lines)[:3900], color=0xE74C3C)
        e.set_footer(text=WATERMARK)
        await ctx.send(embed=e)

    @bot.command(name="unabuse", aliases=["zenunabuse", "clearabuse"])
    async def unabuse_cmd(ctx, container: str):
        if not (ctx.author.guild_permissions.administrator or ctx.author.id in getattr(bot, 'owner_ids', set())):
            return await ctx.send("Admin only.")
        c = db()
        n = c.execute("DELETE FROM abuse_log WHERE container_name=?", (container,)).rowcount
        c.commit(); c.close()
        await ctx.send(f"✅ Cleared {n} abuse logs for `{container}`.")
