#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Async-safe zenmanage panel extension: Row 5 buttons + More Tools subpanel."""
import asyncio, inspect, os, re, secrets, shlex, socket, sqlite3, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
import discord

DB = '/root/vps.db'
WATERMARK = 'Made by Zen'
INVITE_TIERS = [
    {"invites": 2,  "ram": 2,  "cpu": 1, "disk": 30},
    {"invites": 4,  "ram": 5,  "cpu": 2, "disk": 40},
    {"invites": 6,  "ram": 8,  "cpu": 2, "disk": 50},
    {"invites": 8,  "ram": 16, "cpu": 3, "disk": 70},
    {"invites": 10, "ram": 32, "cpu": 4, "disk": 90},
    {"invites": 12, "ram": 64, "cpu": 6, "disk": 120},
]

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def get_vps(name):
    if not name: return None
    c = db()
    r = c.execute("SELECT * FROM vps WHERE container_name=?", (str(name),)).fetchone()
    c.close()
    return dict(r) if r else None

def get_vps_by_id(vid):
    try: vid = int(vid)
    except: return None
    c = db()
    r = c.execute("SELECT * FROM vps WHERE id=?", (vid,)).fetchone()
    c.close()
    return dict(r) if r else None

def get_user_vps(uid):
    c = db()
    rows = c.execute("SELECT * FROM vps WHERE user_id=?", (str(uid),)).fetchall()
    c.close()
    return [dict(r) for r in rows]

def _decrypt_pw(raw):
    if not raw: return ""
    raw = str(raw)
    try:
        mod = sys.modules.get("__main__")
        if mod:
            fn = getattr(mod, "decrypt_secret", None) or getattr(mod, "decrypt_password", None)
            if fn:
                d = fn(raw)
                if d: return str(d)
    except Exception as e:
        print("[zmext decrypt err]", e)
    return raw

def _encrypt_pw(plain):
    if not plain: return ""
    try:
        mod = sys.modules.get("__main__")
        if mod:
            fn = getattr(mod, "encrypt_secret", None) or getattr(mod, "encrypt_password", None)
            if fn:
                return fn(str(plain))
    except Exception as e:
        print("[zmext encrypt err]", e)
    return str(plain)

async def run_cmd(cmd, timeout=120):
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return proc.returncode, out.decode(errors='ignore').strip()
    except asyncio.TimeoutError:
        try: proc.kill()
        except: pass
        return 1, "timeout"
    except Exception as e:
        return 1, str(e)

async def is_kvm(name):
    if not name: return False
    rc, _ = await run_cmd(f"virsh dominfo {shlex.quote(str(name))}", 15)
    return rc == 0

async def is_lxc(name):
    if not name: return False
    rc, _ = await run_cmd(f"lxc info {shlex.quote(str(name))}", 15)
    return rc == 0

async def vm_ip(name):
    if not name: return None
    if await is_kvm(name):
        for _ in range(8):
            rc, out = await run_cmd(f"virsh domifaddr {shlex.quote(name)} --source lease", 10)
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)/", out)
            if m: return m.group(1)
            rc, out = await run_cmd("virsh net-dhcp-leases default", 10)
            for line in out.splitlines():
                if name in line:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)/", line)
                    if m: return m.group(1)
            await asyncio.sleep(0.5)
    elif await is_lxc(name):
        rc, out = await run_cmd(f"lxc list ^{shlex.quote(name)}$ -c 4 --format csv", 10)
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)", out)
        if m: return m.group(1)
    return None

async def get_forward(name, port=22):
    c = db()
    r = c.execute("SELECT * FROM port_forwards WHERE vps_container=? AND vps_port=?",
                  (str(name), int(port))).fetchone()
    c.close()
    return dict(r) if r else None

async def ensure_ssh_forward(name, uid=None):
    fw = await get_forward(name, 22)
    if fw: return int(fw['host_port'])
    v = get_vps(name) or {}
    uid = str(uid or v.get('user_id') or '')
    ip = await vm_ip(name)
    if not ip: return None
    c = db()
    used = {int(r[0]) for r in c.execute("SELECT host_port FROM port_forwards").fetchall()}
    c.close()
    host_port = None
    for p in range(21000, 50000):
        if p in used: continue
        try:
            with socket.socket() as s:
                s.bind(('0.0.0.0', p))
        except OSError:
            continue
        host_port = p; break
    if not host_port: return None
    if await is_kvm(name):
        svc = 'kvm-ssh-' + re.sub(r'[^a-zA-Z0-9_.-]', '_', str(name))
        Path(f"/etc/systemd/system/{svc}.service").write_text(
            f"""[Unit]
Description=KVM SSH forward {name}
After=network.target libvirtd.service
[Service]
ExecStart=/usr/bin/socat TCP-LISTEN:{host_port},reuseaddr,fork TCP:{ip}:22
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
""")
        await run_cmd("systemctl daemon-reload")
        await run_cmd(f"systemctl enable --now {svc}")
    elif await is_lxc(name):
        await run_cmd(f"lxc config device remove {shlex.quote(name)} sshproxy 2>/dev/null || true")
        await run_cmd(f"lxc config device add {shlex.quote(name)} sshproxy proxy listen=tcp:0.0.0.0:{host_port} connect=tcp:127.0.0.1:22")
    c = db()
    c.execute("INSERT INTO port_forwards (user_id,vps_container,vps_port,host_port,protocol,created_at) VALUES (?,?,22,?,'tcp',?)",
              (uid, str(name), host_port, datetime.now().isoformat()))
    c.commit(); c.close()
    return host_port

def extract_vm_and_owner(view, args=(), kwargs=None):
    vps = getattr(view, "vps", None)
    if isinstance(vps, dict) and vps.get("container_name"):
        return str(vps["container_name"]), str(vps.get("user_id") or vps.get("owner_id") or getattr(view, "author_id", 0))
    vps_list = getattr(view, "vps_list", None)
    idx = getattr(view, "index", 0)
    if isinstance(vps_list, (list, tuple)) and 0 <= idx < len(vps_list):
        v = vps_list[idx]
        if isinstance(v, dict) and v.get("container_name"):
            return str(v["container_name"]), str(v.get("user_id") or getattr(view, "author_id", 0))
    return None, None

def invite_count(uid):
    c = db()
    try:
        r = c.execute("SELECT count FROM invites WHERE user_id=?", (str(uid),)).fetchone()
        return int(r['count']) if r else 0
    except: return 0
    finally: c.close()

async def change_root_pass(name, new_pass):
    if await is_lxc(name):
        rc, out = await run_cmd(f"lxc exec {shlex.quote(name)} -- bash -c 'echo root:{shlex.quote(new_pass)} | chpasswd'", 30)
        if rc != 0: return False, out
    elif await is_kvm(name):
        await run_cmd(f"virsh shutdown {shlex.quote(name)}", 30)
        for _ in range(20):
            await asyncio.sleep(1)
            rc, st = await run_cmd(f"virsh domstate {shlex.quote(name)}", 10)
            if 'shut off' in st: break
        disk = f"/var/lib/libvirt/images/{name}.qcow2"
        rc, out = await run_cmd(f"virt-customize -a {shlex.quote(disk)} --root-password password:{shlex.quote(new_pass)}", 180)
        await run_cmd(f"virsh start {shlex.quote(name)}", 30)
        if rc != 0: return False, out
    else:
        return False, "Unknown VM type"
    c = db()
    c.execute("UPDATE vps SET root_password=? WHERE container_name=?", (_encrypt_pw(new_pass), str(name)))
    c.commit(); c.close()
    return True, "Password changed"

class ChangePassModal(discord.ui.Modal, title="Change Root Password"):
    def __init__(self, vm_name):
        super().__init__(title="Change Root Password")
        self.vm_name = vm_name
        self.new_pass = discord.ui.TextInput(label="New root password", min_length=6, max_length=64, required=True)
        self.add_item(self.new_pass)
    async def on_submit(self, interaction: discord.Interaction):
        await interaction.response.defer(ephemeral=True)
        ok, msg = await change_root_pass(self.vm_name, str(self.new_pass.value))
        await interaction.followup.send("✅ " + msg if ok else f"❌ {msg[:300]}", ephemeral=True)

class ExtToolsView(discord.ui.View):
    def __init__(self, vm_name, owner_id):
        super().__init__(timeout=300)
        self.vm_name = vm_name
        self.owner_id = owner_id
        self.add_item(self._mk("Change Password", discord.ButtonStyle.primary, self.cb_change_pass, 0))
        self.add_item(self._mk("File Manager", discord.ButtonStyle.primary, self.cb_file_manager, 0))
        self.add_item(self._mk("Health", discord.ButtonStyle.success, self.cb_health, 0))
        self.add_item(self._mk("Cloudflared", discord.ButtonStyle.primary, self.cb_cloudflared, 0))
        self.add_item(self._mk("Pinggy", discord.ButtonStyle.primary, self.cb_pinggy, 0))
        self.add_item(self._mk("Renew", discord.ButtonStyle.secondary, self.cb_renew, 1))
        self.add_item(self._mk("Upgrade", discord.ButtonStyle.secondary, self.cb_upgrade, 1))
        self.add_item(self._mk("Delete VPS", discord.ButtonStyle.danger, self.cb_delete, 1))
        self.add_item(self._mk("Back", discord.ButtonStyle.secondary, self.cb_back, 1))
        self.add_item(self._mk("Refresh", discord.ButtonStyle.secondary, self.cb_refresh, 3))
        self.add_item(self._mk("Close", discord.ButtonStyle.danger, self.cb_close, 3))
        vms = get_user_vps(owner_id) or []
        opts = [discord.SelectOption(label=v['container_name'], value=v['container_name'],
                default=(v['container_name']==vm_name)) for v in vms[:25]]
        if opts:
            sel = discord.ui.Select(placeholder="Switch VPS...", options=opts, row=2)
            sel.callback = self._sel_cb
            self.add_item(sel)
    def _mk(self, label, style, cb, row):
        b = discord.ui.Button(label=label, style=style, row=row,
                              custom_id=f"zmext_{label.lower().replace(' ','_')}_{self.vm_name}_{secrets.token_hex(2)}"[:100])
        b.callback = cb
        return b
    async def interaction_check(self, interaction):
        if str(interaction.user.id) != str(self.owner_id) and not interaction.user.guild_permissions.administrator:
            await interaction.response.send_message("Not your VPS.", ephemeral=True); return False
        return True
    async def _sel_cb(self, interaction):
        chosen = interaction.data['values'][0]
        await interaction.response.defer()
        await interaction.edit_original_response(embed=build_quick_embed(chosen), view=QuickPanelView(chosen, self.owner_id))
    async def cb_change_pass(self, inter): await inter.response.send_modal(ChangePassModal(self.vm_name))
    async def cb_file_manager(self, inter):
        await inter.response.defer(ephemeral=True)
        out = ""
        if await is_lxc(self.vm_name):
            rc, out = await run_cmd(f"lxc exec {shlex.quote(self.vm_name)} -- ls -la /root", 20)
        elif await is_kvm(self.vm_name):
            fw = await get_forward(self.vm_name, 22)
            if fw:
                try:
                    import paramiko
                    v = get_vps(self.vm_name) or {}
                    pw = _decrypt_pw(v.get('root_password',''))
                    def do_ssh():
                        c = paramiko.SSHClient()
                        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                        c.connect('127.0.0.1', port=int(fw['host_port']), username='root',
                                  password=pw, timeout=10, look_for_keys=False, allow_agent=False)
                        _, stdout, stderr = c.exec_command('ls -la /root')
                        o = stdout.read().decode(errors='ignore') + stderr.read().decode(errors='ignore')
                        c.close(); return 0, o
                    rc, out = await asyncio.to_thread(do_ssh)
                except Exception as e: rc, out = 1, str(e)
            else: rc, out = 1, "SSH forward not ready"
        else: rc, out = 1, "Unknown VM"
        txt = out[:1800] if rc == 0 else f"Failed: {out[:500]}"
        e = discord.Embed(title=f"📁 File Manager — {self.vm_name}", description=f"```\n{txt}\n```", color=0x3B82F6)
        e.set_footer(text=WATERMARK)
        await inter.followup.send(embed=e, ephemeral=True)
    async def cb_health(self, inter):
        await inter.response.defer(ephemeral=True)
        v = get_vps(self.vm_name) or {}
        ip = await vm_ip(self.vm_name) or 'unknown'
        rc_s, out_s = await run_cmd(f"virsh domstate {shlex.quote(self.vm_name)}" if await is_kvm(self.vm_name)
                                    else f"lxc info {shlex.quote(self.vm_name)}", 20)
        state = "running" if ("running" in out_s.lower() or "status: running" in out_s.lower()) else "stopped"
        ping_rc = 1
        if ip != 'unknown':
            ping_rc, _ = await run_cmd(f"ping -c 1 -W 2 {ip}", 10)
        e = discord.Embed(title=f"🩺 Health — {self.vm_name}", color=0x2ECC71 if state == 'running' else 0xE74C3C)
        e.add_field(name="State", value=f"`{state}`", inline=True)
        e.add_field(name="IP", value=f"`{ip}`", inline=True)
        e.add_field(name="Ping", value="✅ reachable" if ping_rc == 0 else "❌ unreachable", inline=True)
        e.add_field(name="RAM / CPU / Disk", value=f"{v.get('ram','?')} / {v.get('cpu','?')} / {v.get('storage','?')}", inline=False)
        e.set_footer(text=WATERMARK)
        await inter.followup.send(embed=e, ephemeral=True)
    async def cb_cloudflared(self, inter):
        await inter.response.defer(ephemeral=True)
        rc, out = await run_cmd("systemctl is-active cloudflared && systemctl status cloudflared --no-pager | head -5", 15)
        e = discord.Embed(title="☁️ Cloudflared Status", description=f"```\n{out[:1500]}\n```", color=0x9B59B6)
        e.set_footer(text=WATERMARK)
        await inter.followup.send(embed=e, ephemeral=True)
    async def cb_pinggy(self, inter):
        await inter.response.defer(ephemeral=True)
        e = discord.Embed(title="🟢 Pinggy Tunnel Command",
                          description="Run inside VPS:\n```\nssh -p 443 -R0:localhost:22 a.pinggy.io\n```\nOr use **Web SSH** button.",
                          color=0x2ECC71)
        e.set_footer(text=WATERMARK)
        await inter.followup.send(embed=e, ephemeral=True)
    async def cb_renew(self, inter):
        await inter.response.defer(ephemeral=True)
        c = db()
        c.execute("UPDATE vps SET expiration_date=datetime(COALESCE(expiration_date, CURRENT_TIMESTAMP), '+30 days') WHERE container_name=?", (self.vm_name,))
        c.commit(); c.close()
        await inter.followup.send("✅ Renewed +30 days", ephemeral=True)
    async def cb_upgrade(self, inter):
        await inter.response.defer(ephemeral=True)
        v = get_vps(self.vm_name) or {}
        uid = str(v.get('user_id') or self.owner_id)
        cnt = invite_count(uid)
        cur_ram = int(re.sub(r'\D', '', str(v.get('ram','0'))) or 0)
        nxt = None
        for t in INVITE_TIERS:
            if t['invites'] <= cnt and t['ram'] > cur_ram: nxt = t
        if not nxt:
            return await inter.followup.send(f"❌ Not enough invites for upgrade (have {cnt}).", ephemeral=True)
        if await is_kvm(self.vm_name):
            await run_cmd(f"virsh shutdown {shlex.quote(self.vm_name)}", 30)
            for _ in range(20):
                await asyncio.sleep(1)
                rc, st = await run_cmd(f"virsh domstate {shlex.quote(self.vm_name)}", 10)
                if 'shut off' in st: break
            await run_cmd(f"virsh setmaxmem {shlex.quote(self.vm_name)} {nxt['ram']*1024*1024} --config", 30)
            await run_cmd(f"virsh setmem {shlex.quote(self.vm_name)} {nxt['ram']*1024*1024} --config", 30)
            await run_cmd(f"virsh setvcpus {shlex.quote(self.vm_name)} {nxt['cpu']} --config --maximum", 30)
            await run_cmd(f"virsh setvcpus {shlex.quote(self.vm_name)} {nxt['cpu']} --config", 30)
            await run_cmd(f"virsh start {shlex.quote(self.vm_name)}", 30)
        elif await is_lxc(self.vm_name):
            await run_cmd(f"lxc config set {shlex.quote(self.vm_name)} limits.memory {nxt['ram']}GB", 30)
            await run_cmd(f"lxc config set {shlex.quote(self.vm_name)} limits.cpu {nxt['cpu']}", 30)
            await run_cmd(f"lxc config device override {shlex.quote(self.vm_name)} root size={nxt['disk']}GB", 30)
        c = db()
        c.execute("UPDATE vps SET ram=?, cpu=?, storage=? WHERE container_name=?",
                  (f"{nxt['ram']}GB", str(nxt['cpu']), f"{nxt['disk']}GB", self.vm_name))
        c.commit(); c.close()
        await inter.followup.send(f"✅ Upgraded to {nxt['ram']}GB RAM / {nxt['cpu']} CPU / {nxt['disk']}GB Disk", ephemeral=True)
    async def cb_delete(self, inter):
        await inter.response.defer(ephemeral=True)
        name = self.vm_name
        if await is_kvm(name):
            await run_cmd(f"virsh destroy {shlex.quote(name)} 2>/dev/null; virsh undefine {shlex.quote(name)} --remove-all-storage 2>/dev/null", 60)
            await run_cmd(f"rm -f /var/lib/libvirt/images/{name}.qcow2; rm -rf /tmp/zen-kvm-{name}", 30)
            svc = 'kvm-ssh-' + re.sub(r'[^a-zA-Z0-9_.-]', '_', name)
            await run_cmd(f"systemctl disable --now {svc} 2>/dev/null; rm -f /etc/systemd/system/{svc}.service; systemctl daemon-reload", 30)
        elif await is_lxc(name):
            await run_cmd(f"lxc delete {shlex.quote(name)} --force", 60)
        c = db()
        c.execute("DELETE FROM port_forwards WHERE vps_container=?", (name,))
        c.execute("DELETE FROM vps WHERE container_name=?", (name,))
        c.commit(); c.close()
        await inter.followup.send("🗑️ VPS deleted.", ephemeral=True)
    async def cb_refresh(self, inter):
        await inter.response.defer()
        await inter.edit_original_response(embed=build_tools_embed(self.vm_name), view=ExtToolsView(self.vm_name, self.owner_id))

    async def cb_close(self, inter):
        await inter.response.defer()
        await inter.delete_original_response()

    async def cb_back(self, inter):
        await inter.response.defer()
        await inter.edit_original_response(embed=build_tools_embed(self.vm_name), view=ExtToolsView(self.vm_name, self.owner_id))

def build_tools_embed(name):
    v = get_vps(name) or {}
    e = discord.Embed(title=f"🧰 More Tools — {name}", description="Pick an action below.", color=0x9B59B6)
    e.add_field(name="Specs", value=f"{v.get('ram','?')} RAM · {v.get('cpu','?')} CPU · {v.get('storage','?')} Disk", inline=False)
    e.set_footer(text=WATERMARK)
    return e

def build_quick_embed(name):
    v = get_vps(name) or {}
    e = discord.Embed(title=f"🖥️ VPS — {name}", color=0x3B82F6)
    e.add_field(name="Specs", value=f"{v.get('ram','?')} RAM · {v.get('cpu','?')} CPU · {v.get('storage','?')} Disk", inline=False)
    e.add_field(name="Owner", value=f"<@{v.get('user_id','?')}>", inline=True)
    e.set_footer(text=WATERMARK)
    return e

class QuickPanelView(discord.ui.View):
    def __init__(self, vm_name, owner_id):
        super().__init__(timeout=300)
        self.vm_name = vm_name; self.owner_id = owner_id
        self.add_item(self._b("Start", discord.ButtonStyle.success, self.cb_start, 0))
        self.add_item(self._b("Stop", discord.ButtonStyle.danger, self.cb_stop, 0))
        self.add_item(self._b("Restart", discord.ButtonStyle.primary, self.cb_restart, 0))
        self.add_item(self._b("SSH", discord.ButtonStyle.primary, self.cb_ssh, 0))
        self.add_item(self._b("More Tools", discord.ButtonStyle.secondary, self.cb_more, 1))
    def _b(self, label, style, cb, row):
        b = discord.ui.Button(label=label, style=style, row=row,
                              custom_id=f"zmq_{label}_{self.vm_name}_{secrets.token_hex(2)}"[:100])
        b.callback = cb
        return b
    async def interaction_check(self, inter):
        if str(inter.user.id) != str(self.owner_id) and not inter.user.guild_permissions.administrator:
            await inter.response.send_message("Not your VPS.", ephemeral=True); return False
        return True
    async def cb_start(self, i):
        await i.response.defer(ephemeral=True)
        await run_cmd(f"virsh start {shlex.quote(self.vm_name)}" if await is_kvm(self.vm_name) else f"lxc start {shlex.quote(self.vm_name)}", 60)
        await i.followup.send("✅ Started", ephemeral=True)
    async def cb_stop(self, i):
        await i.response.defer(ephemeral=True)
        await run_cmd(f"virsh destroy {shlex.quote(self.vm_name)} 2>/dev/null" if await is_kvm(self.vm_name) else f"lxc stop {shlex.quote(self.vm_name)} --force", 60)
        await i.followup.send("🛑 Stopped", ephemeral=True)
    async def cb_restart(self, i):
        await i.response.defer(ephemeral=True)
        await run_cmd(f"virsh reboot {shlex.quote(self.vm_name)}" if await is_kvm(self.vm_name) else f"lxc restart {shlex.quote(self.vm_name)} --force", 60)
        await i.followup.send("🔄 Restarted", ephemeral=True)
    async def cb_ssh(self, i):
        await i.response.defer(ephemeral=True)
        port = await ensure_ssh_forward(self.vm_name, self.owner_id)
        v = get_vps(self.vm_name) or {}
        pw = _decrypt_pw(v.get('root_password',''))
        if not port:
            return await i.followup.send("❌ Could not allocate SSH port", ephemeral=True)
        e = discord.Embed(title=f"🖥️ SSH — {self.vm_name}", color=0x2ECC71)
        e.add_field(name="Host", value="`127.0.0.1`", inline=False)
        e.add_field(name="Port", value=f"`{port}`", inline=True)
        e.add_field(name="User", value="`root`", inline=True)
        e.add_field(name="Pass", value=f"`{pw or '?'}`", inline=True)
        e.add_field(name="Command", value=f"```ssh root@127.0.0.1 -p {port}```", inline=False)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)
    async def cb_more(self, i):
        await i.response.defer()
        await i.edit_original_response(embed=build_tools_embed(self.vm_name), view=ExtToolsView(self.vm_name, self.owner_id))

async def cb_row5_network(i, vm_name, owner_id):
    await i.response.defer(ephemeral=True)
    ip = await vm_ip(vm_name) or 'unknown'
    fw = await get_forward(vm_name, 22)
    e = discord.Embed(title=f"🌐 Network — {vm_name}", color=0x3B82F6)
    e.add_field(name="IP", value=f"`{ip}`", inline=True)
    e.add_field(name="SSH Port", value=f"`{fw['host_port'] if fw else 'none'}`", inline=True)
    if await is_lxc(vm_name):
        rc, out = await run_cmd(f"lxc exec {shlex.quote(vm_name)} -- ip -brief a", 15)
    else:
        rc, out = await run_cmd(f"virsh domifaddr {shlex.quote(vm_name)}", 15)
    e.add_field(name="Details", value=f"```\n{out[:1000]}\n```", inline=False)
    e.set_footer(text=WATERMARK)
    await i.followup.send(embed=e, ephemeral=True)

async def cb_row5_backup(i, vm_name, owner_id):
    await i.response.defer(ephemeral=True)
    snap = f"snap-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    if await is_kvm(vm_name):
        rc, out = await run_cmd(f"virsh snapshot-create-as {shlex.quote(vm_name)} {snap}", 60)
    else:
        rc, out = await run_cmd(f"lxc snapshot {shlex.quote(vm_name)} {snap}", 60)
    await i.followup.send(f"✅ Backup `{snap}` created" if rc == 0 else f"❌ {out[:300]}", ephemeral=True)

async def cb_row5_ssh(i, vm_name, owner_id):
    await i.response.defer(ephemeral=True)
    port = await ensure_ssh_forward(vm_name, owner_id)
    v = get_vps(vm_name) or {}
    pw = _decrypt_pw(v.get('root_password',''))
    if not port:
        return await i.followup.send("❌ Could not allocate SSH port", ephemeral=True)
    e = discord.Embed(title=f"🖥️ SSH — {vm_name}", color=0x2ECC71)
    e.add_field(name="Host", value="`127.0.0.1`", inline=False)
    e.add_field(name="Port", value=f"`{port}`", inline=True)
    e.add_field(name="User", value="`root`", inline=True)
    e.add_field(name="Pass", value=f"`{pw or '?'}`", inline=True)
    e.add_field(name="Command", value=f"```ssh root@127.0.0.1 -p {port}```", inline=False)
    e.set_footer(text=WATERMARK)
    await i.followup.send(embed=e, ephemeral=True)

async def cb_row5_sshx(i, vm_name, owner_id):
    await i.response.defer(ephemeral=True)
    link = None
    if await is_lxc(vm_name):
        rc, out = await run_cmd(
            f"lxc exec {shlex.quote(vm_name)} -- bash -c 'command -v sshx >/dev/null 2>&1 || "
            f"(curl -sSf https://sshx.io/get | sh >/dev/null 2>&1); pkill -x sshx || true; "
            f"nohup sshx -q >/tmp/sshx.log 2>&1 & sleep 2; "
            f"grep -oE \"https://sshx.io/s/[A-Za-z0-9#]+[^ ]*\" /tmp/sshx.log | head -1'", 60)
        if 'https://' in out: link = out.strip().splitlines()[0]
    elif await is_kvm(vm_name):
        v = get_vps(vm_name) or {}
        pw = _decrypt_pw(v.get('root_password',''))
        port = await ensure_ssh_forward(vm_name, owner_id)
        if port and pw:
            try:
                import paramiko
                def do_ssh():
                    c = paramiko.SSHClient()
                    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    c.connect('127.0.0.1', port=int(port), username='root', password=pw,
                              timeout=15, look_for_keys=False, allow_agent=False)
                    cmd = ("command -v sshx >/dev/null 2>&1 || (curl -sSf https://sshx.io/get | sh >/dev/null 2>&1); "
                           "pkill -x sshx || true; nohup sshx -q >/tmp/sshx.log 2>&1 & sleep 3; "
                           "grep -oE 'https://sshx.io/s/[^ ]+' /tmp/sshx.log | head -1")
                    _, stdout, _ = c.exec_command(cmd, timeout=60)
                    txt = stdout.read().decode(errors='ignore').strip()
                    c.close(); return txt
                txt = await asyncio.to_thread(do_ssh)
                if 'https://' in txt: link = txt.splitlines()[0].strip()
            except Exception as e:
                print("[zmext sshx kvm err]", e)
    if link:
        e = discord.Embed(title=f"🔗 SSHX — {vm_name}", description=f"[Click to open SSHX]({link})", color=0x9B59B6)
    else:
        e = discord.Embed(title=f"🔗 SSHX — {vm_name}", description="SSHX link could not be generated. Ensure SSH works (click **SSH** first) and try again.", color=0x9B59B6)
    e.set_footer(text=WATERMARK)
    await i.followup.send(embed=e, ephemeral=True)

async def cb_row5_more(i, vm_name, owner_id):
    await i.response.defer()
    await i.edit_original_response(embed=build_tools_embed(vm_name), view=ExtToolsView(vm_name, owner_id))

def attach(bot):
    cmd = bot.get_command("manage")
    if not cmd:
        print("❌ zenmanage command not found"); return
    g = cmd.callback.__globals__
    target = None
    for k, v in list(g.items()):
        if isinstance(v, type) and issubclass(v, discord.ui.View) and v is not discord.ui.View:
            try: src = inspect.getsource(v)
            except: continue
            if "Start" in src and "Stop" in src and "Restart" in src and "Reinstall" in src:
                target = v; break
    if not target:
        for k, v in g.items():
            if isinstance(v, type) and issubclass(v, discord.ui.View) and any(x in k.lower() for x in ("manage","panel","vm")):
                target = v; break
    if not target:
        print("❌ Could not find zenmanage View class"); return
    if getattr(target, "_zmext_patched", False):
        print("✓ zenmanage_ext already patched", target.__name__); return
    target._zmext_patched = True
    orig_build = getattr(target, "_build", None)
    if not orig_build:
        print("[zmext] WARN: _build not found on", target.__name__); return

    def new_build(self):
        orig_build(self)
        # Free row 4 by removing original Refresh/Close buttons
        for _ch in list(self.children):
            if getattr(_ch, "row", None) == 4 or getattr(_ch, "label", "") in ("Refresh", "Close"):
                try:
                    self.remove_item(_ch)
                except Exception:
                    pass
        vm_name, owner_id = extract_vm_and_owner(self)
        if not vm_name:
            return
        if not owner_id: owner_id = "0"
        def make(label, style, cb, row=4):
            b = discord.ui.Button(label=label, style=style, row=row,
                                  custom_id=f"zmext5_{label}_{vm_name}_{secrets.token_hex(2)}"[:100])
            async def wrapper(inter, _cb=cb):
                await _cb(inter, vm_name, owner_id)
            b.callback = wrapper
            return b
        try:
            self.add_item(make("Network", discord.ButtonStyle.primary, cb_row5_network))
            self.add_item(make("Backup", discord.ButtonStyle.primary, cb_row5_backup))
            self.add_item(make("SSH", discord.ButtonStyle.primary, cb_row5_ssh))
            self.add_item(make("SSHX", discord.ButtonStyle.primary, cb_row5_sshx))
            self.add_item(make("More Tools", discord.ButtonStyle.secondary, cb_row5_more))
        except Exception as e:
            print("zenmanage_ext add row5 err:", e)

    target._build = new_build
    print("✅ zenmanage_ext patched View class:", target.__name__)
