#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Upgrade ManageView._build with full 20-button panel (no duplicate messages)."""
import asyncio, re, secrets, shlex, socket, sqlite3, sys
from datetime import datetime
from pathlib import Path
import discord

DB = '/root/vps.db'
WATERMARK = 'Made by Zen'

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def _row_to_dict(r):
    if r is None: return None
    if isinstance(r, dict): return r
    try: return dict(r)
    except Exception: return None

def get_vps(name):
    if not name: return None
    c = db(); r = c.execute("SELECT * FROM vps WHERE container_name=?", (str(name),)).fetchone(); c.close()
    return _row_to_dict(r)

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


async def vm_actual_state(name):
    if await is_kvm(name):
        rc, out = await run_cmd(f"virsh domstate {shlex.quote(str(name))}", 10)
        st = out.strip().lower()
        if 'running' in st:
            return 'running'
        if 'shut off' in st or 'stopped' in st:
            return 'stopped'
        return st or 'unknown'
    if await is_lxc(name):
        rc, out = await run_cmd(f"lxc info {shlex.quote(str(name))} | awk '/^Status:/ {{print $2}}'", 10)
        st = out.strip().lower()
        if 'running' in st:
            return 'running'
        if 'stopped' in st:
            return 'stopped'
        return st or 'unknown'
    return 'unknown'

async def sync_vm_status(name):
    st = await vm_actual_state(name)
    if st in ('running', 'stopped'):
        c = db()
        c.execute("UPDATE vps SET status=? WHERE container_name=?", (st, str(name)))
        c.commit(); c.close()
    return st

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
    if r: return int(r[0])
    v = get_vps(name) or {}
    ip = await vm_ip(name)
    if not ip: return None
    c = db(); used = {int(x[0]) for x in c.execute("SELECT host_port FROM port_forwards").fetchall()}; c.close()
    host_port = None
    for p in range(21000, 50000):
        if p in used: continue
        try:
            with socket.socket() as s: s.bind(('0.0.0.0', p))
            host_port = p; break
        except OSError: continue
    if not host_port: return None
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
    e = discord.Embed(title=f"Managing {name}", color=0x5865F2)
    e.add_field(name="Owner", value=f"<@{v.get('user_id','?')}>", inline=True)
    e.add_field(name="Allocation", value=f"{v.get('ram','?')} RAM\n{v.get('cpu','?')} vCPU\n{v.get('storage','?')} disk\n`{v.get('os_version','?')}`", inline=False)
    e.add_field(name="Status", value=f"`{v.get('status','?')}`", inline=True)
    e.set_footer(text=f"{WATERMARK} • {datetime.now().strftime('%H:%M:%S')}")
    return e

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

def attach(bot):
    main_mod = sys.modules.get('__main__')
    if not main_mod or not hasattr(main_mod, 'ManageView'):
        print("⚠️ ManageView not found in __main__")
        return
    ManageView = main_mod.ManageView

    def new_build(self):
        self.clear_items()
        try:
            vps = _row_to_dict(self.vps) or {}
        except Exception:
            vps = _row_to_dict(self.vps_list[self.index]) if getattr(self, 'vps_list', None) else {}
        if not vps:
            return
        vm_name = str(vps.get('container_name') or '')
        owner_id = str(vps.get('user_id') or getattr(self, 'author_id', '0'))
        vps_list = [_row_to_dict(v) for v in getattr(self, 'vps_list', []) if v]
        self.vps_list = vps_list

        async def refresh(inter):
            for vv in getattr(self, 'vps_list', []):
                if isinstance(vv, dict) and vv.get('container_name'):
                    vv['status'] = await sync_vm_status(vv['container_name'])
            self._build()
            embed = await self.render() if hasattr(self, 'render') else build_embed(vm_name)
            try:
                await inter.message.edit(embed=embed, view=self)
            except Exception:
                pass

        async def cb_start(inter):
            await inter.response.defer(ephemeral=True)
            st = await vm_actual_state(vm_name)
            if st == 'running':
                await sync_vm_status(vm_name)
                await inter.followup.send("✅ VM is already running — status synced.", ephemeral=True)
                await refresh(inter)
                return
            rc, out = await run_cmd(f"virsh start {shlex.quote(vm_name)}" if await is_kvm(vm_name) else f"lxc start {shlex.quote(vm_name)}", 60)
            st2 = await sync_vm_status(vm_name)
            if rc == 0 or st2 == 'running':
                await inter.followup.send("✅ Started", ephemeral=True)
            else:
                await inter.followup.send(f"❌ {out[:200]}", ephemeral=True)
            await refresh(inter)

        async def cb_stop(inter):
            await inter.response.defer(ephemeral=True)
            st = await vm_actual_state(vm_name)
            if st == 'stopped':
                await sync_vm_status(vm_name)
                await inter.followup.send("🛑 VM is already stopped — status synced.", ephemeral=True)
                await refresh(inter)
                return
            rc, out = await run_cmd(f"virsh destroy {shlex.quote(vm_name)}" if await is_kvm(vm_name) else f"lxc stop {shlex.quote(vm_name)} --force", 60)
            st2 = await sync_vm_status(vm_name)
            if rc == 0 or st2 == 'stopped':
                await inter.followup.send("🛑 Stopped", ephemeral=True)
            else:
                await inter.followup.send(f"❌ {out[:200]}", ephemeral=True)
            await refresh(inter)

        async def cb_restart(inter):
            await inter.response.defer(ephemeral=True)
            st = await vm_actual_state(vm_name)
            if st != 'running':
                rc, out = await run_cmd(f"virsh start {shlex.quote(vm_name)}" if await is_kvm(vm_name) else f"lxc start {shlex.quote(vm_name)}", 60)
            else:
                rc, out = await run_cmd(f"virsh reboot {shlex.quote(vm_name)}" if await is_kvm(vm_name) else f"lxc restart {shlex.quote(vm_name)} --force", 60)
            await sync_vm_status(vm_name)
            await inter.followup.send("🔄 Restarted" if rc == 0 else f"❌ {out[:200]}", ephemeral=True)
            await refresh(inter)

        async def cb_reinstall(inter):
            await inter.response.defer(ephemeral=True)
            await inter.followup.send("Use `zendeploy` to redeploy or Delete VPS + create new.", ephemeral=True)

        async def cb_stats(inter):
            await inter.response.defer(ephemeral=True)
            await inter.followup.send(embed=build_embed(vm_name), ephemeral=True)

        async def cb_network(inter):
            await inter.response.defer(ephemeral=True)
            ip = await vm_ip(vm_name) or 'unknown'
            rc, out = await run_cmd(f"lxc exec {shlex.quote(vm_name)} -- ip -brief a" if await is_lxc(vm_name) else f"virsh domifaddr {shlex.quote(vm_name)}", 15)
            e = discord.Embed(title=f"🌐 Network — {vm_name}", color=0x3B82F6)
            e.add_field(name="IP", value=f"`{ip}`", inline=True)
            e.add_field(name="Details", value=f"```\n{out[:900]}\n```", inline=False)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_backup(inter):
            await inter.response.defer(ephemeral=True)
            snap = f"snap-{datetime.now().strftime('%Y%m%d%H%M%S')}"
            if await is_kvm(vm_name): rc, out = await run_cmd(f"virsh snapshot-create-as {shlex.quote(vm_name)} {snap}", 60)
            else: rc, out = await run_cmd(f"lxc snapshot {shlex.quote(vm_name)} {snap}", 60)
            await inter.followup.send(f"✅ Backup `{snap}` created" if rc == 0 else f"❌ {out[:300]}", ephemeral=True)

        async def cb_password(inter):
            await inter.response.defer(ephemeral=True)
            v = get_vps(vm_name) or {}
            pw = _decrypt_pw(v.get('root_password',''))
            await inter.followup.send(f"🔑 Root password for `{vm_name}`: `{pw or '?'}`", ephemeral=True)

        async def cb_change_pass(inter):
            await inter.response.send_modal(ChangePassModal(vm_name))

        async def cb_files(inter):
            await inter.response.defer(ephemeral=True)
            if await is_lxc(vm_name):
                rc, out = await run_cmd(f"lxc exec {shlex.quote(vm_name)} -- ls -la /root", 20)
                txt = out[:1800] if rc == 0 else f"Failed: {out[:400]}"
            else:
                txt = "KVM file manager requires SSH — use SSH button."
            e = discord.Embed(title=f"📁 Files — {vm_name}", description=f"```\n{txt}\n```", color=0x3B82F6)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_ssh(inter):
            await inter.response.defer(ephemeral=True)
            port = await ensure_ssh_forward(vm_name, owner_id)
            v = get_vps(vm_name) or {}
            pw = _decrypt_pw(v.get('root_password',''))
            if not port: return await inter.followup.send("❌ Could not allocate SSH port", ephemeral=True)
            e = discord.Embed(title=f"🖥️ SSH — {vm_name}", color=0x2ECC71)
            e.add_field(name="Host", value="`127.0.0.1`", inline=False)
            e.add_field(name="Port", value=f"`{port}`", inline=True)
            e.add_field(name="User", value="`root`", inline=True)
            e.add_field(name="Pass", value=f"`{pw or '?'}`", inline=True)
            e.add_field(name="Command", value=f"```ssh root@127.0.0.1 -p {port}```", inline=False)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_sshx(inter):
            await inter.response.defer(ephemeral=True)
            link = None
            if await is_lxc(vm_name):
                rc, out = await run_cmd(
                    f"lxc exec {shlex.quote(vm_name)} -- bash -c 'command -v sshx >/dev/null 2>&1 || "
                    f"(curl -sSf https://sshx.io/get | sh >/dev/null 2>&1); pkill -x sshx || true; "
                    f"nohup sshx -q >/tmp/sshx.log 2>&1 & sleep 2; "
                    f"grep -oE \"https://sshx.io/s/[A-Za-z0-9#]+[^ ]*\" /tmp/sshx.log | head -1'", 60)
                if 'https://' in out: link = out.strip().splitlines()[0]
            elif await is_kvm(vm_name):
                # KVM: connect over SSH through the socat port forward, run sshx inside guest
                port = await ensure_ssh_forward(vm_name, owner_id)
                v = get_vps(vm_name) or {}
                pw = _decrypt_pw(v.get('root_password',''))
                if port and pw:
                    try:
                        import paramiko
                        def _do_ssh():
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
                        txt = await asyncio.to_thread(_do_ssh)
                        if 'https://' in txt: link = txt.splitlines()[0].strip()
                    except Exception as e:
                        print("[zenpanel sshx kvm err]", e)
            if link:
                e = discord.Embed(title=f"🔗 SSHX — {vm_name}", description=f"[Click to open SSHX]({link})", color=0x9B59B6)
            else:
                e = discord.Embed(title=f"🔗 SSHX — {vm_name}", description="SSHX link could not be generated. Click **SSH** first to create port forward, then SSHX.", color=0x9B59B6)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_cloudflared(inter):
            await inter.response.defer(ephemeral=True)
            rc, out = await run_cmd("systemctl is-active cloudflared && systemctl status cloudflared --no-pager | head -5", 15)
            e = discord.Embed(title="☁️ Cloudflared", description=f"```\n{out[:1500]}\n```", color=0x9B59B6)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_pinggy(inter):
            await inter.response.defer(ephemeral=True)
            e = discord.Embed(title="🟢 Pinggy", description="Run inside VPS:\n```\nssh -p 443 -R0:localhost:22 a.pinggy.io\n```", color=0x2ECC71)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_ports(inter):
            await inter.response.defer(ephemeral=True)
            c = db(); rows = c.execute("SELECT host_port, vps_port, protocol FROM port_forwards WHERE vps_container=?", (vm_name,)).fetchall(); c.close()
            lines = [f"`{r[0]}` → `{r[1]}/{r[2]}`" for r in rows] or "No forwarded ports."
            e = discord.Embed(title=f"🔌 Ports — {vm_name}", description="\n".join(lines), color=0x9B59B6)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_health(inter):
            await inter.response.defer(ephemeral=True)
            ip = await vm_ip(vm_name) or 'unknown'
            v = get_vps(vm_name) or {}
            rc, out = await run_cmd(f"virsh domstate {shlex.quote(vm_name)}" if await is_kvm(vm_name) else f"lxc info {shlex.quote(vm_name)}", 20)
            state = "running" if "running" in out.lower() else "stopped"
            e = discord.Embed(title=f"🩺 Health — {vm_name}", color=0x2ECC71 if state == 'running' else 0xE74C3C)
            e.add_field(name="State", value=f"`{state}`", inline=True)
            e.add_field(name="IP", value=f"`{ip}`", inline=True)
            e.add_field(name="Specs", value=f"{v.get('ram','?')} / {v.get('cpu','?')} CPU / {v.get('storage','?')} Disk", inline=False)
            e.set_footer(text=WATERMARK)
            await inter.followup.send(embed=e, ephemeral=True)

        async def cb_delete(inter):
            await inter.response.defer(ephemeral=True)
            if await is_kvm(vm_name):
                await run_cmd(f"virsh destroy {shlex.quote(vm_name)} 2>/dev/null || true", 30)
                await run_cmd(
                    f"virsh undefine {shlex.quote(vm_name)} --remove-all-storage --snapshots-metadata --nvram 2>/dev/null "
                    f"|| virsh undefine {shlex.quote(vm_name)} --remove-all-storage 2>/dev/null "
                    f"|| virsh undefine {shlex.quote(vm_name)} 2>/dev/null || true", 60
                )
                await run_cmd(f"rm -f /var/lib/libvirt/images/{vm_name}.qcow2; rm -rf /tmp/zen-kvm-{vm_name}", 20)
                svc = 'kvm-ssh-' + re.sub(r'[^a-zA-Z0-9_.-]', '_', vm_name)
                await run_cmd(f"systemctl disable --now {svc} 2>/dev/null || true; rm -f /etc/systemd/system/{svc}.service; systemctl daemon-reload", 30)
            elif await is_lxc(vm_name):
                await run_cmd(f"lxc stop {shlex.quote(vm_name)} --force 2>/dev/null || true", 60)
                await run_cmd(f"lxc delete {shlex.quote(vm_name)} --force 2>/dev/null || true", 60)
            c = db()
            c.execute("DELETE FROM port_forwards WHERE vps_container=?", (vm_name,))
            c.execute("DELETE FROM vps WHERE container_name=?", (vm_name,))
            c.commit(); c.close()
            await inter.followup.send(f"🗑️ Deleted `{vm_name}`", ephemeral=True)

        async def cb_refresh(inter):
            await inter.response.defer()
            await refresh(inter)

        async def cb_renew(inter):
            await inter.response.defer(ephemeral=True)
            c = db(); c.execute("UPDATE vps SET expiration_date=datetime(COALESCE(expiration_date, CURRENT_TIMESTAMP), '+30 days') WHERE container_name=?", (vm_name,)); c.commit(); c.close()
            await inter.followup.send("✅ Renewed +30 days", ephemeral=True)

        async def cb_upgrade(inter):
            await inter.response.defer(ephemeral=True)
            await inter.followup.send("Use `zenclaim` or `zendeploy` with higher specs.", ephemeral=True)

        async def cb_switch(inter):
            chosen = inter.data['values'][0]
            for idx, v in enumerate(self.vps_list):
                vd = _row_to_dict(v)
                if vd and vd.get('container_name') == chosen:
                    self.index = idx
                    break
            await inter.response.defer()
            await refresh(inter)

        def mk_btn(label, style, cb, row):
            b = discord.ui.Button(label=label, style=style, row=row,
                                  custom_id=f"mv_{label.replace(' ','_')}_{vm_name}_{secrets.token_hex(2)}"[:100])
            b.callback = cb
            return b

        # Row 0
        self.add_item(mk_btn("Reinstall", discord.ButtonStyle.danger, cb_reinstall, 0))
        self.add_item(mk_btn("Start", discord.ButtonStyle.success, cb_start, 0))
        self.add_item(mk_btn("Stop", discord.ButtonStyle.secondary, cb_stop, 0))
        self.add_item(mk_btn("Restart", discord.ButtonStyle.primary, cb_restart, 0))
        self.add_item(mk_btn("Stats", discord.ButtonStyle.primary, cb_stats, 0))
        # Row 1
        self.add_item(mk_btn("Network", discord.ButtonStyle.primary, cb_network, 1))
        self.add_item(mk_btn("Backup", discord.ButtonStyle.primary, cb_backup, 1))
        self.add_item(mk_btn("Password", discord.ButtonStyle.secondary, cb_password, 1))
        self.add_item(mk_btn("Change Password", discord.ButtonStyle.primary, cb_change_pass, 1))
        self.add_item(mk_btn("File Manager", discord.ButtonStyle.primary, cb_files, 1))
        # Row 2
        self.add_item(mk_btn("SSH", discord.ButtonStyle.primary, cb_ssh, 2))
        self.add_item(mk_btn("SSHX", discord.ButtonStyle.primary, cb_sshx, 2))
        self.add_item(mk_btn("Cloudflared", discord.ButtonStyle.primary, cb_cloudflared, 2))
        self.add_item(mk_btn("Pinggy", discord.ButtonStyle.primary, cb_pinggy, 2))
        self.add_item(mk_btn("Ports", discord.ButtonStyle.primary, cb_ports, 2))
        # Row 3
        self.add_item(mk_btn("Health", discord.ButtonStyle.success, cb_health, 3))
        self.add_item(mk_btn("Delete VPS", discord.ButtonStyle.danger, cb_delete, 3))
        self.add_item(mk_btn("Refresh", discord.ButtonStyle.secondary, cb_refresh, 3))
        self.add_item(mk_btn("Renew", discord.ButtonStyle.secondary, cb_renew, 3))
        self.add_item(mk_btn("Upgrade", discord.ButtonStyle.secondary, cb_upgrade, 3))
        # Row 4 — Switch VPS dropdown
        opts = []
        for v in vps_list[:25]:
            name = v.get('container_name')
            if name:
                opts.append(discord.SelectOption(label=name, value=name, default=(name == vm_name)))
        if not opts:
            opts = [discord.SelectOption(label=vm_name, value=vm_name, default=True)]
        sel = discord.ui.Select(placeholder=f"Switch VPS... (page 1/1)", options=opts, row=4)
        sel.callback = cb_switch
        self.add_item(sel)

    ManageView._build = new_build
    print("✅ ManageView._build patched with full 20-button panel (no listener, no duplicates)")

def autoload(bot):
    attach(bot)
