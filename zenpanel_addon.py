#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Standalone ZenPanel — clean command with all VPS actions (no monkey-patching)."""
import asyncio, re, secrets, shlex, socket, sqlite3, subprocess, sys, time
from datetime import datetime
from pathlib import Path
import discord
from discord.ext import commands

DB = '/root/vps.db'
WATERMARK = 'Made by Zen'

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def get_vps(name):
    if not name: return None
    c = db(); r = c.execute("SELECT * FROM vps WHERE container_name=?", (str(name),)).fetchone(); c.close()
    return dict(r) if r else None

def get_user_vps(uid):
    c = db(); rows = c.execute("SELECT * FROM vps WHERE user_id=?", (str(uid),)).fetchall(); c.close()
    return [dict(r) for r in rows]

def _decrypt_pw(raw):
    if not raw: return ""
    try:
        mod = sys.modules.get("__main__")
        if mod:
            fn = getattr(mod, "decrypt_secret", None) or getattr(mod, "decrypt_password", None)
            if fn:
                d = fn(str(raw))
                if d: return str(d)
    except Exception: pass
    return str(raw)

def _encrypt_pw(plain):
    if not plain: return ""
    try:
        mod = sys.modules.get("__main__")
        if mod:
            fn = getattr(mod, "encrypt_secret", None) or getattr(mod, "encrypt_password", None)
            if fn: return fn(str(plain))
    except Exception: pass
    return str(plain)

async def run_cmd(cmd, timeout=120):
    try:
        proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return proc.returncode, out.decode(errors='ignore').strip()
    except asyncio.TimeoutError:
        try: proc.kill()
        except: pass
        return 1, "timeout"
    except Exception as e:
        return 1, str(e)

async def is_kvm(name):
    return (await run_cmd(f"virsh dominfo {shlex.quote(str(name))}", 15))[0] == 0

async def is_lxc(name):
    return (await run_cmd(f"lxc info {shlex.quote(str(name))}", 15))[0] == 0

async def vm_ip(name):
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

async def ensure_ssh_forward(name, uid):
    c = db()
    r = c.execute("SELECT host_port FROM port_forwards WHERE vps_container=? AND vps_port=22", (str(name),)).fetchone()
    c.close()
    if r: return int(r['host_port'])
    v = get_vps(name) or {}
    ip = await vm_ip(name)
    if not ip: return None
    c = db(); used = {int(x[0]) for x in c.execute("SELECT host_port FROM port_forwards").fetchall()}; c.close()
    for p in range(21000, 50000):
        if p in used: continue
        try:
            with socket.socket() as s: s.bind(('0.0.0.0', p))
            host_port = p; break
        except OSError: continue
    else: return None
    if await is_kvm(name):
        svc = 'kvm-ssh-' + re.sub(r'[^a-zA-Z0-9_.-]', '_', str(name))
        Path(f"/etc/systemd/system/{svc}.service").write_text(f"""[Unit]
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
              (str(uid), str(name), host_port, datetime.now().isoformat()))
    c.commit(); c.close()
    return host_port

def build_embed(name):
    v = get_vps(name) or {}
    e = discord.Embed(title=f"🖥️ ZenPanel — {name}", color=0x3B82F6)
    e.add_field(name="Owner", value=f"<@{v.get('user_id','?')}>", inline=True)
    e.add_field(name="Specs", value=f"{v.get('ram','?')} RAM · {v.get('cpu','?')} CPU · {v.get('storage','?')} Disk", inline=False)
    e.add_field(name="Status", value=f"`{v.get('status','?')}`", inline=True)
    e.set_footer(text=WATERMARK)
    return e

class ZenPanelView(discord.ui.View):
    def __init__(self, vm_name, owner_id):
        super().__init__(timeout=600)
        self.vm_name = vm_name; self.owner_id = str(owner_id)
        # Row 0 — power
        self.add_item(self._btn("Start", discord.ButtonStyle.success, self.cb_start, 0))
        self.add_item(self._btn("Stop", discord.ButtonStyle.danger, self.cb_stop, 0))
        self.add_item(self._btn("Restart", discord.ButtonStyle.primary, self.cb_restart, 0))
        self.add_item(self._btn("Reinstall", discord.ButtonStyle.danger, self.cb_reinstall, 0))
        self.add_item(self._btn("Stats", discord.ButtonStyle.secondary, self.cb_stats, 0))
        # Row 1 — access
        self.add_item(self._btn("SSH", discord.ButtonStyle.primary, self.cb_ssh, 1))
        self.add_item(self._btn("Ports", discord.ButtonStyle.primary, self.cb_ports, 1))
        self.add_item(self._btn("Network", discord.ButtonStyle.primary, self.cb_network, 1))
        self.add_item(self._btn("Backup", discord.ButtonStyle.primary, self.cb_backup, 1))
        self.add_item(self._btn("Health", discord.ButtonStyle.success, self.cb_health, 1))
        # Row 2 — tools
        self.add_item(self._btn("Password", discord.ButtonStyle.primary, self.cb_password, 2))
        self.add_item(self._btn("Files", discord.ButtonStyle.primary, self.cb_files, 2))
        self.add_item(self._btn("Cloudflared", discord.ButtonStyle.secondary, self.cb_cloudflared, 2))
        self.add_item(self._btn("Pinggy", discord.ButtonStyle.secondary, self.cb_pinggy, 2))
        self.add_item(self._btn("Renew", discord.ButtonStyle.secondary, self.cb_renew, 2))
        # Row 3 — admin
        self.add_item(self._btn("Upgrade", discord.ButtonStyle.secondary, self.cb_upgrade, 3))
        self.add_item(self._btn("Delete VPS", discord.ButtonStyle.danger, self.cb_delete, 3))
        self.add_item(self._btn("Refresh", discord.ButtonStyle.secondary, self.cb_refresh, 3))
        self.add_item(self._btn("Close", discord.ButtonStyle.danger, self.cb_close, 3))
        # Row 4 — switch dropdown
        vms = get_user_vps(owner_id) or []
        opts = [discord.SelectOption(label=v['container_name'], value=v['container_name'],
                                     default=(v['container_name']==vm_name)) for v in vms[:25]]
        if opts:
            sel = discord.ui.Select(placeholder="Switch VPS...", options=opts, row=4)
            sel.callback = self.cb_switch
            self.add_item(sel)

    def _btn(self, label, style, cb, row):
        b = discord.ui.Button(label=label, style=style, row=row,
                              custom_id=f"zp_{label}_{self.vm_name}_{secrets.token_hex(2)}"[:100])
        b.callback = cb
        return b

    async def interaction_check(self, inter):
        if str(inter.user.id) != self.owner_id and not inter.user.guild_permissions.administrator:
            await inter.response.send_message("Not your VPS.", ephemeral=True); return False
        return True

    async def cb_start(self, i):
        await i.response.defer(ephemeral=True)
        if await is_kvm(self.vm_name): await run_cmd(f"virsh start {shlex.quote(self.vm_name)}", 60)
        else: await run_cmd(f"lxc start {shlex.quote(self.vm_name)}", 60)
        await i.followup.send("✅ Started", ephemeral=True)

    async def cb_stop(self, i):
        await i.response.defer(ephemeral=True)
        if await is_kvm(self.vm_name): await run_cmd(f"virsh destroy {shlex.quote(self.vm_name)} 2>/dev/null", 60)
        else: await run_cmd(f"lxc stop {shlex.quote(self.vm_name)} --force", 60)
        await i.followup.send("🛑 Stopped", ephemeral=True)

    async def cb_restart(self, i):
        await i.response.defer(ephemeral=True)
        if await is_kvm(self.vm_name): await run_cmd(f"virsh reboot {shlex.quote(self.vm_name)}", 60)
        else: await run_cmd(f"lxc restart {shlex.quote(self.vm_name)} --force", 60)
        await i.followup.send("🔄 Restarted", ephemeral=True)

    async def cb_reinstall(self, i):
        await i.response.defer(ephemeral=True)
        await i.followup.send("⏳ Reinstall requires admin (`zendeploy` a new one or use the original panel).", ephemeral=True)

    async def cb_stats(self, i):
        await i.response.defer(ephemeral=True)
        await i.followup.send(embed=build_embed(self.vm_name), ephemeral=True)

    async def cb_ssh(self, i):
        await i.response.defer(ephemeral=True)
        port = await ensure_ssh_forward(self.vm_name, self.owner_id)
        v = get_vps(self.vm_name) or {}
        pw = _decrypt_pw(v.get('root_password',''))
        if not port: return await i.followup.send("❌ Could not allocate SSH port", ephemeral=True)
        e = discord.Embed(title=f"🖥️ SSH — {self.vm_name}", color=0x2ECC71)
        e.add_field(name="Host", value="`127.0.0.1`", inline=False)
        e.add_field(name="Port", value=f"`{port}`", inline=True)
        e.add_field(name="User", value="`root`", inline=True)
        e.add_field(name="Pass", value=f"`{pw or '?'}`", inline=True)
        e.add_field(name="Command", value=f"```ssh root@127.0.0.1 -p {port}```", inline=False)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_ports(self, i):
        await i.response.defer(ephemeral=True)
        c = db(); rows = c.execute("SELECT host_port, vps_port, protocol FROM port_forwards WHERE vps_container=?", (self.vm_name,)).fetchall(); c.close()
        lines = [f"`{r['host_port']}` → `{r['vps_port']}/{r['protocol']}`" for r in rows] or "No forwarded ports."
        e = discord.Embed(title=f"🔌 Ports — {self.vm_name}", description="\n".join(lines), color=0x9B59B6)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_network(self, i):
        await i.response.defer(ephemeral=True)
        ip = await vm_ip(self.vm_name) or 'unknown'
        rc, out = await run_cmd(f"lxc exec {shlex.quote(self.vm_name)} -- ip -brief a" if await is_lxc(self.vm_name) else f"virsh domifaddr {shlex.quote(self.vm_name)}", 15)
        e = discord.Embed(title=f"🌐 Network — {self.vm_name}", color=0x3B82F6)
        e.add_field(name="IP", value=f"`{ip}`", inline=True)
        e.add_field(name="Details", value=f"```\n{out[:900]}\n```", inline=False)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_backup(self, i):
        await i.response.defer(ephemeral=True)
        snap = f"snap-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        if await is_kvm(self.vm_name): rc, out = await run_cmd(f"virsh snapshot-create-as {shlex.quote(self.vm_name)} {snap}", 60)
        else: rc, out = await run_cmd(f"lxc snapshot {shlex.quote(self.vm_name)} {snap}", 60)
        await i.followup.send(f"✅ Backup `{snap}` created" if rc == 0 else f"❌ {out[:300]}", ephemeral=True)

    async def cb_health(self, i):
        await i.response.defer(ephemeral=True)
        ip = await vm_ip(self.vm_name) or 'unknown'
        v = get_vps(self.vm_name) or {}
        rc, out = await run_cmd(f"virsh domstate {shlex.quote(self.vm_name)}" if await is_kvm(self.vm_name) else f"lxc info {shlex.quote(self.vm_name)}", 20)
        state = "running" if "running" in out.lower() else "stopped"
        e = discord.Embed(title=f"🩺 Health — {self.vm_name}", color=0x2ECC71 if state == 'running' else 0xE74C3C)
        e.add_field(name="State", value=f"`{state}`", inline=True)
        e.add_field(name="IP", value=f"`{ip}`", inline=True)
        e.add_field(name="Specs", value=f"{v.get('ram','?')} / {v.get('cpu','?')} CPU / {v.get('storage','?')} Disk", inline=False)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_password(self, i):
        await i.response.send_message("Use the original `zenmanage` panel's **Password** button to change root password.", ephemeral=True)

    async def cb_files(self, i):
        await i.response.defer(ephemeral=True)
        if await is_lxc(self.vm_name):
            rc, out = await run_cmd(f"lxc exec {shlex.quote(self.vm_name)} -- ls -la /root", 20)
            txt = out[:1800] if rc == 0 else f"Failed: {out[:400]}"
        else:
            txt = "File manager for KVM requires SSH forward — use SSH button, then connect via terminal."
        e = discord.Embed(title=f"📁 Files — {self.vm_name}", description=f"```\n{txt}\n```", color=0x3B82F6)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_cloudflared(self, i):
        await i.response.defer(ephemeral=True)
        rc, out = await run_cmd("systemctl is-active cloudflared && systemctl status cloudflared --no-pager | head -5", 15)
        e = discord.Embed(title="☁️ Cloudflared", description=f"```\n{out[:1500]}\n```", color=0x9B59B6)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_pinggy(self, i):
        await i.response.defer(ephemeral=True)
        e = discord.Embed(title="🟢 Pinggy", description="Run inside VPS:\n```\nssh -p 443 -R0:localhost:22 a.pinggy.io\n```", color=0x2ECC71)
        e.set_footer(text=WATERMARK)
        await i.followup.send(embed=e, ephemeral=True)

    async def cb_renew(self, i):
        await i.response.defer(ephemeral=True)
        c = db(); c.execute("UPDATE vps SET expiration_date=datetime(COALESCE(expiration_date, CURRENT_TIMESTAMP), '+30 days') WHERE container_name=?", (self.vm_name,)); c.commit(); c.close()
        await i.followup.send("✅ Renewed +30 days", ephemeral=True)

    async def cb_upgrade(self, i):
        await i.response.defer(ephemeral=True)
        await i.followup.send("Use `zenclaim` or admin `zendeploy` to re-provision with higher specs.", ephemeral=True)

    async def cb_delete(self, i):
        await i.response.defer(ephemeral=True)
        name = self.vm_name
        # KVM
        if await is_kvm(name):
            await run_cmd(f"virsh destroy {shlex.quote(name)} 2>/dev/null || true", 30)
            rc, out = await run_cmd(
                f"virsh undefine {shlex.quote(name)} --remove-all-storage --snapshots-metadata --nvram 2>/dev/null "
                f"|| virsh undefine {shlex.quote(name)} --remove-all-storage 2>/dev/null "
                f"|| virsh undefine {shlex.quote(name)} 2>/dev/null || true", 60
            )
            await run_cmd(f"rm -f /var/lib/libvirt/images/{name}.qcow2; rm -rf /tmp/zen-kvm-{name}", 20)
            svc = 'kvm-ssh-' + re.sub(r'[^a-zA-Z0-9_.-]', '_', name)
            await run_cmd(f"systemctl disable --now {svc} 2>/dev/null || true; rm -f /etc/systemd/system/{svc}.service; systemctl daemon-reload", 30)
        # LXC
        elif await is_lxc(name):
            await run_cmd(f"lxc stop {shlex.quote(name)} --force 2>/dev/null || true", 60)
            await run_cmd(f"lxc delete {shlex.quote(name)} --force 2>/dev/null || true", 60)
        # DB cleanup
        c = db()
        c.execute("DELETE FROM port_forwards WHERE vps_container=?", (name,))
        c.execute("DELETE FROM vps WHERE container_name=?", (name,))
        c.commit(); c.close()
        await i.followup.send(f"🗑️ Deleted `{name}` (KVM/LXC + DB)", ephemeral=True)

    async def cb_refresh(self, i):
        await i.response.defer()
        await i.edit_original_response(embed=build_embed(self.vm_name), view=ZenPanelView(self.vm_name, self.owner_id))

    async def cb_close(self, i):
        await i.response.defer()
        await i.delete_original_response()

    async def cb_switch(self, i):
        chosen = i.data['values'][0]
        await i.response.defer()
        await i.edit_original_response(embed=build_embed(chosen), view=ZenPanelView(chosen, self.owner_id))

def attach(bot):
    @bot.command(name="zenpanel", aliases=["vpspanel", "zpanel"])
    async def zenpanel_cmd(ctx, *, name: str = None):
        """Open ZenPanel for a VPS you own."""
        vms = get_user_vps(ctx.author.id)
        if not vms and ctx.author.guild_permissions.administrator:
            c = db(); vms = [dict(r) for r in c.execute("SELECT * FROM vps").fetchall()]; c.close()
        if not vms:
            return await ctx.send("❌ You don't own any VPS.")
        if name:
            vms = [v for v in vms if v['container_name'] == name]
            if not vms: return await ctx.send(f"❌ No VM named `{name}` owned by you.")
        target = vms[0]
        embed = build_embed(target['container_name'])
        await ctx.send(embed=embed, view=ZenPanelView(target['container_name'], target['user_id']))
    print("✅ zenpanel_addon attached (command: zenpanel / panel / vpspanel)")

def autoload(bot):
    attach(bot)
