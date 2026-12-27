#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import asyncio, os, re, secrets, shlex, sys, uuid, sqlite3, subprocess, socket, random, time
from datetime import datetime
from pathlib import Path
import discord
from discord.ext import commands


async def _get_host_meminfo():
    try:
        with open('/proc/meminfo') as f:
            data = f.read()
        total_kb = int(re.search(r'MemTotal:\s+(\d+)', data).group(1))
        avail_kb = int(re.search(r'MemAvailable:\s+(\d+)', data).group(1))
        return total_kb // 1024, avail_kb // 1024
    except Exception:
        proc = await asyncio.create_subprocess_shell("free -m", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, _ = await proc.communicate()
        for line in out.decode().splitlines():
            if line.startswith('Mem:'):
                parts = line.split()
                return int(parts[1]), int(parts[6])
        return 0, 0

async def _get_kvm_assigned_mem_mb():
    proc = await asyncio.create_subprocess_shell(
        "for v in $(virsh list --all --name); do virsh dominfo \"$v\" 2>/dev/null | awk '/Max memory/ {print $3}'; done",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    out, _ = await proc.communicate()
    total_kb = sum(int(x) for x in out.decode().split() if x.isdigit())
    return total_kb // 1024

async def _get_lxc_assigned_mem_mb():
    proc = await asyncio.create_subprocess_shell(
        "for c in $(lxc list --format csv -c n); do lxc config get \"$c\" limits.memory 2>/dev/null; done",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    out, _ = await proc.communicate()
    total_mb = 0
    for val in out.decode().split():
        m = re.match(r'(\d+)(GB|MB|G|M|MiB|GiB)?', val.upper())
        if not m:
            continue
        num = int(m.group(1))
        unit = (m.group(2) or 'MB').upper()
        if unit in ('GB', 'G', 'GIB'):
            total_mb += num * 1024
        else:
            total_mb += num
    return total_mb

async def _check_memory_guardrail(requested_ram_gb: int):
    total_mb, avail_mb = await _get_host_meminfo()
    if total_mb == 0:
        return None
    kvm_mb = await _get_kvm_assigned_mem_mb()
    lxc_mb = await _get_lxc_assigned_mem_mb()
    assigned_mb = kvm_mb + lxc_mb
    requested_mb = requested_ram_gb * 1024
    limit_mb = int(total_mb * 0.80)
    if assigned_mb + requested_mb > limit_mb:
        return (f"❌ **Memory guardrail**: Host has {total_mb//1024} GiB total. "
                f"Already assigned: {assigned_mb//1024} GiB (KVM+LXC). "
                f"Requested: {requested_ram_gb} GiB. "
                f"Would exceed 80% limit ({limit_mb//1024} GiB). "
                f"Free up memory or reduce specs.")
    if avail_mb < 8192:
        return (f"❌ **Memory guardrail**: Host available RAM is low ({avail_mb//1024} GiB). "
                f"Try again later or free up resources.")
    if requested_ram_gb > 16 and os.getenv('ALLOW_BIG_VM') != '1':
        return (f"❌ **Memory guardrail**: Single VM cannot exceed 16 GB RAM. "
                f"Requested {requested_ram_gb} GB. Contact admin to override (set ALLOW_BIG_VM=1 in .env).")
    return None

PENDING_DEPLOYS = {}

def _main_mod():
    return sys.modules.get("__main__")

def _sanitize_name(raw: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", str(raw).lower()).strip("-")
    return (s[:18] or "vps") + "-" + uuid.uuid4().hex[:5]

def _parse_target(ctx, raw: str):
    """4th arg: @user mention or ID -> owner; plain text -> node name."""
    text = (raw or "").strip()
    m = re.match(r"<@!?(\d+)>", text)
    if m:
        uid = m.group(1)
        member = ctx.guild.get_member(int(uid)) if ctx.guild else None
        name = member.display_name if member else f"user{uid[-4:]}"
        return uid, name, "local"
    if text.isdigit() and len(text) >= 15:
        member = ctx.guild.get_member(int(text)) if ctx.guild else None
        name = member.display_name if member else f"user{text[-4:]}"
        return text, name, "local"
    node_name = text.lstrip("@").strip().lower() or "local"
    return str(ctx.author.id), ctx.author.display_name, node_name

def _resolve_node_id(node_name: str) -> int:
    mod = _main_mod()
    try:
        nodes = mod.get_nodes()
        if node_name and node_name not in ("local", "default"):
            for n in nodes:
                if str(n.get("name", "")).lower() == node_name.lower():
                    return int(n["id"])
        for n in nodes:
            if n.get("is_local"):
                return int(n["id"])
        if nodes:
            return int(nodes[0]["id"])
    except Exception:
        pass
    return 1

def _ensure_user_port_quota(user_id: str, ports: int = 20):
    try:
        c = sqlite3.connect('/root/vps.db')
        c.execute(
            "INSERT INTO port_allocations (user_id, allocated_ports) VALUES (?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET allocated_ports=MAX(allocated_ports, ?)",
            (str(user_id), int(ports), int(ports))
        )
        c.commit()
        c.close()
    except Exception as e:
        print("port_allocations error:", e)

def _save_vps_record(job, name, password, image, vtype="lxc"):
    mod = _main_mod()
    user_id = str(job["user_id"])
    node_id = _resolve_node_id(job.get("node", "local"))
    _ensure_user_port_quota(user_id, 20)
    enc_pw = password
    if mod and hasattr(mod, "encrypt_secret"):
        try:
            enc_pw = mod.encrypt_secret(password)
        except Exception:
            enc_pw = password

    try:
        db = Path("/root/vps.db")
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(vps)")]
        rec = {
            "user_id": user_id,
            "node_id": node_id,
            "container_name": name,
            "ram": f"{int(job['ram'])}GB",
            "cpu": str(int(job['cpu'])),
            "storage": f"{int(job['disk'])}GB",
            "config": f"{job['ram']}GB RAM / {job['cpu']} vCPU / {job['disk']}GB Disk ({vtype.upper()})",
            "os_version": image,
            "status": "running",
            "suspended": 0,
            "whitelisted": 0,
            "is_public": 1,
            "created_at": datetime.now().isoformat(),
            "shared_with": "[]",
            "suspension_history": "[]",
            "expiration_date": None,
            "root_password": enc_pw,
        }
        rec = {k: v for k, v in rec.items() if k in cols}
        existing = conn.execute("SELECT id FROM vps WHERE container_name=?", (name,)).fetchone()
        if existing:
            sets = ", ".join(f"{k}=?" for k in rec)
            conn.execute(f"UPDATE vps SET {sets} WHERE container_name=?", list(rec.values()) + [name])
        else:
            keys = ", ".join(rec.keys())
            qs = ", ".join("?" for _ in rec)
            conn.execute(f"INSERT INTO vps ({keys}) VALUES ({qs})", list(rec.values()))
        conn.commit()
        print(f"[DB] Saved {name} for user {user_id} (node {node_id})")
        conn.close()
        return True
    except Exception as e:
        print("[DB] sqlite save error:", repr(e))
    return False

async def _shell(cmd: str, timeout: int = 300) -> str:
    proc = await asyncio.create_subprocess_shell(
        cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError(f"Command timed out after {timeout}s")
    if proc.returncode != 0:
        msg = (err or out).decode(errors="ignore").strip()
        raise RuntimeError(msg[:400] or f"exit code {proc.returncode}")
    return out.decode(errors="ignore").strip()

async def _deploy_lxc(job: dict, node_id: int) -> str:
    mod = _main_mod()
    name = _sanitize_name(job["name"])
    image = job.get("os_image", "ubuntu:22.04")
    password = secrets.token_urlsafe(10)
    lxc_image = "images:ubuntu/24.04" if image.endswith("24.04") else image

    await _shell(f"lxc launch {shlex.quote(lxc_image)} {shlex.quote(name)}", timeout=300)
    for _ in range(30):
        await asyncio.sleep(1)
        try:
            st = await _shell(f"lxc info {shlex.quote(name)} | awk '/^Status:/ {{print $2}}'", timeout=10)
            if "running" in st.lower():
                break
        except Exception:
            pass

    await _shell(f"lxc config set {shlex.quote(name)} limits.cpu {int(job['cpu'])}", timeout=60)
    await _shell(f"lxc config set {shlex.quote(name)} limits.memory {int(job['ram'])}GB", timeout=60)
    try:
        await _shell(f"lxc config device override {shlex.quote(name)} root size={int(job['disk'])}GB", timeout=120)
    except Exception:
        pass

    ssh_ok = False
    if mod and hasattr(mod, "configure_ssh"):
        try:
            ssh_ok, _ = await mod.configure_ssh(name, node_id, password)
        except Exception:
            ssh_ok = False

    if not ssh_ok:
        script = (
            "export DEBIAN_FRONTEND=noninteractive; mkdir -p /run/sshd; "
            "(command -v sshd >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq openssh-server)) >/dev/null 2>&1; "
            f"echo 'root:{password}' | chpasswd; "
            "sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config; "
            "sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config; "
            "(systemctl restart ssh || systemctl restart sshd || service ssh restart) >/dev/null 2>&1 || true"
        )
        try:
            if mod and hasattr(mod, "container_shell"):
                await mod.container_shell(name, script, timeout=180, node_id=node_id)
            else:
                await _shell(f"lxc exec {shlex.quote(name)} -- sh -c {shlex.quote(script)}", timeout=180)
        except Exception:
            pass

    _save_vps_record(job, name, password, image, "lxc")
    return (f"**LXC Container Created**\nOwner: <@{job['user_id']}>\nName: `{name}`\n"
            f"RAM: `{job['ram']}GB` | CPU: `{job['cpu']}` | Disk: `{job['disk']}GB`\n"
            f"Root Password: `{password}`")

async def _deploy_kvm(job: dict, node_id: int) -> str:
    base_image = os.getenv("KVM_BASE_IMAGE", "/var/lib/libvirt/images/ubuntu-22.04.qcow2")
    if not os.path.exists(base_image):
        raise RuntimeError(f"KVM base image missing at `{base_image}`")
    if not os.path.exists("/dev/kvm"):
        raise RuntimeError("KVM unavailable (`/dev/kvm` missing on this host)")

    name = _sanitize_name(job["name"])
    disk_path = f"/var/lib/libvirt/images/{name}.qcow2"
    password = secrets.token_urlsafe(12)

    await _shell(f"qemu-img create -f qcow2 -F qcow2 -b {shlex.quote(base_image)} {shlex.quote(disk_path)} {int(job['disk'])}G", timeout=120)
    seed_dir = f"/tmp/zen-kvm-{name}"
    os.makedirs(seed_dir, exist_ok=True)
    user_data = f"""#cloud-config
hostname: {name}
disable_root: false
ssh_pwauth: true
write_files:
  - path: /etc/ssh/sshd_config.d/50-cloud-init.conf
    content: |
      PasswordAuthentication yes
      PermitRootLogin yes
  - path: /etc/ssh/sshd_config.d/60-root.conf
    content: |
      PasswordAuthentication yes
      PermitRootLogin yes
runcmd:
  - echo 'root:{password}' | chpasswd
  - systemctl restart ssh || systemctl restart sshd || true
"""
    with open(f"{seed_dir}/user-data", "w") as f:
        f.write(user_data)
    with open(f"{seed_dir}/meta-data", "w") as f:
        f.write(f"instance-id: {name}\nlocal-hostname: {name}\n")
    seed_iso = f"{seed_dir}/seed.iso"
    await _shell(f"cloud-localds {shlex.quote(seed_iso)} {shlex.quote(seed_dir + '/user-data')} {shlex.quote(seed_dir + '/meta-data')}", timeout=60)
    await _shell("virt-install " f"--name {shlex.quote(name)} --memory {int(job['ram']) * 1024} --vcpus {int(job['cpu'])} "
                 f"--disk path={shlex.quote(disk_path)},format=qcow2,bus=virtio --disk path={shlex.quote(seed_iso)},device=cdrom "
                 "--import --os-variant ubuntu22.04 --network network=default,model=virtio --graphics none --noautoconsole", timeout=300)

    ip = "unknown"
    for _ in range(30):
        await asyncio.sleep(2)
        try:
            out = await _shell(f"virsh domifaddr {shlex.quote(name)} --source lease", timeout=15)
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)/", out)
            if m:
                ip = m.group(1)
                break
        except Exception:
            pass

    _save_vps_record(job, name, password, "kvm:ubuntu-22.04", "kvm")
    return (f"**KVM VM Created**\nOwner: <@{job['user_id']}>\nName: `{name}`\n"
            f"RAM: `{job['ram']}GB` | CPU: `{job['cpu']}` | Disk: `{job['disk']}GB`\n"
            f"IP: `{ip}`\nRoot Password: `{password}`")

async def _run_deploy(interaction: discord.Interaction, job: dict, vtype: str):
    node_id = _resolve_node_id(job.get("node", "local"))
    msg = await interaction.followup.send(
        f"⏳ Deploying **{vtype.upper()}** VPS for <@{job['user_id']}> ({job['ram']}GB RAM / {job['cpu']} vCPU / {job['disk']}GB Disk)...", wait=True)
    try:
        res = await (_deploy_lxc(job, node_id) if vtype == "lxc" else _deploy_kvm(job, node_id))
        await msg.edit(content=f"✅ {res}")
    except Exception as e:
        await msg.edit(content=f"❌ Deploy failed: `{e}`")


class DeployTypeView(discord.ui.View):
    def __init__(self, job: dict, author_id: int):
        super().__init__(timeout=120)
        self.job = job
        self.author_id = author_id

        host_lxc = os.getenv("HOST_LXC", "yes").lower() in ("yes", "true", "1")
        host_kvm = os.getenv("HOST_KVM", "yes").lower() in ("yes", "true", "1")

        if host_lxc:
            b = discord.ui.Button(label="LXC (Container)", style=discord.ButtonStyle.primary, row=0)
            b.callback = self._lxc_cb
            self.add_item(b)
        else:
            b = discord.ui.Button(label="LXC (not available)", style=discord.ButtonStyle.secondary, disabled=True, row=0)
            self.add_item(b)

        if host_kvm:
            b = discord.ui.Button(label="KVM (Virtual Machine)", style=discord.ButtonStyle.success, row=0)
            b.callback = self._kvm_cb
            self.add_item(b)
        else:
            b = discord.ui.Button(label="KVM (not available)", style=discord.ButtonStyle.secondary, disabled=True, row=0)
            self.add_item(b)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message("This prompt is not for you.", ephemeral=True)
            return False
        return True

    async def _lxc_cb(self, interaction: discord.Interaction):
        await interaction.response.defer()
        PENDING_DEPLOYS.pop(self.author_id, None)
        self.stop()
        await _run_deploy(interaction, self.job, "lxc")

    async def _kvm_cb(self, interaction: discord.Interaction):
        await interaction.response.defer()
        PENDING_DEPLOYS.pop(self.author_id, None)
        self.stop()
        await _run_deploy(interaction, self.job, "kvm")


def _install_kvm_patch():
    mod = _main_mod()
    if not mod or not hasattr(mod, "create_port_forward"):
        return
    if getattr(mod, "_kvm_socat_patch", False):
        return
    mod._kvm_socat_patch = True
    orig_create = mod.create_port_forward

    def _run(cmd):
        return subprocess.run(cmd, shell=True, capture_output=True, text=True)

    def _is_kvm(name):
        return _run(f"virsh dominfo {shlex.quote(name)}").returncode == 0

    def _get_vm_ip(name):
        for _ in range(15):
            for src in ("lease", "arp"):
                r = _run(f"virsh domifaddr {shlex.quote(name)} --source {src}")
                if r.returncode == 0:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)/", r.stdout)
                    if m:
                        return m.group(1)
            r = _run("virsh net-dhcp-leases default")
            for line in r.stdout.splitlines():
                if name in line:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)/", line)
                    if m:
                        return m.group(1)
            time.sleep(1)
        return None

    async def _kvm_create_port_forward(user_id, container_name, vps_port=22, node_id=1, *args, **kwargs):
        if not _is_kvm(container_name):
            return await orig_create(user_id, container_name, vps_port, node_id, *args, **kwargs)

        db = Path("/root/vps.db")
        c = sqlite3.connect(db)
        svc = f"kvm-ssh-{re.sub(r'[^a-zA-Z0-9_.-]', '_', container_name)}"
        row = c.execute("SELECT host_port FROM port_forwards WHERE vps_container=? AND vps_port=?",
                        (str(container_name), int(vps_port))).fetchone()
        if row:
            hp = int(row[0])
            c.close()
            _run(f"systemctl enable --now {svc}")
            return hp

        vm_ip = _get_vm_ip(container_name)
        if not vm_ip:
            c.close()
            return None

        reserved = {int(r[0]) for r in c.execute("SELECT host_port FROM port_forwards").fetchall()}
        host_port = None
        for _ in range(200):
            pnum = random.randint(20000, 50000)
            if pnum in reserved:
                continue
            with socket.socket() as s:
                try:
                    s.bind(("0.0.0.0", pnum))
                    host_port = pnum
                    break
                except OSError:
                    continue
        if not host_port:
            c.close()
            return None

        unit = f"""[Unit]
Description=KVM SSH forward {container_name}
After=network.target libvirtd.service
[Service]
ExecStart=/usr/bin/socat TCP-LISTEN:{host_port},reuseaddr,fork TCP:{vm_ip}:{int(vps_port)}
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
"""
        Path(f"/etc/systemd/system/{svc}.service").write_text(unit)
        _run("systemctl daemon-reload")
        _run(f"systemctl enable --now {svc}")

        _ensure_user_port_quota(str(user_id), 20)
        c.execute(
            "INSERT INTO port_forwards (user_id, vps_container, vps_port, host_port, protocol, created_at) "
            "VALUES (?, ?, ?, ?, 'tcp', ?)",
            (str(user_id), str(container_name), int(vps_port), host_port, datetime.now().isoformat())
        )
        c.commit()
        c.close()
        return host_port

    mod.create_port_forward = _kvm_create_port_forward
    print("KVM socat port forward patch installed")

def attach(bot: commands.Bot):
    _install_kvm_patch()

    async def _deploy_impl(ctx, ram: int, cpu: int, disk: int, target: str):
        if ram < 1 or cpu < 1 or disk < 5:
            return await ctx.send("❌ Invalid specs. Example: `zendeploy 4 2 20 @user` (RAM CPU Disk)")
    # Host capability check

        # Host capability check
        host_lxc = os.getenv("HOST_LXC", "yes").lower() in ("yes", "true", "1")
        host_kvm = os.getenv("HOST_KVM", "yes").lower() in ("yes", "true", "1")
        if not host_lxc and not host_kvm:
            return await ctx.send(
                "❌ **This host cannot run LXC or KVM.**\n"
                "Deployment is not possible here (OpenVZ / unprivileged container / no nested virt).\n"
                "You can still use the bot for WebSSH and other commands."
            )

        # memory guardrail disabled by admin

        if cpu > 12:
            await ctx.send("⚠️ Warning: `cpu > 12` — host only has 12 cores. This can freeze the host.")

        target_uid, target_name, node_name = _parse_target(ctx, target)
        job = {
            "user_id": target_uid,
            "name": f"{target_name}-vps",
            "cpu": cpu,
            "ram": ram,
            "disk": disk,
            "node": node_name,
            "os_image": "ubuntu:22.04",
        }
        PENDING_DEPLOYS[ctx.author.id] = job
        embed = discord.Embed(
            title="Select Virtualization Type",
            description=(f"**Owner:** <@{target_uid}>\n"
                         f"**RAM:** `{ram}GB` | **CPU:** `{cpu}` | **Disk:** `{disk}GB`\n"
                         f"**Node:** `{node_name}`\n\nChoose **LXC** or **KVM**:"),
            color=discord.Color.blurple()
        )
        await ctx.send(embed=embed, view=DeployTypeView(job, ctx.author.id))

    bot.deploy_core = _deploy_impl

    @bot.command(name="deploy", aliases=["zencreate", "create-vps", "newvps"])
    @commands.has_permissions(administrator=True)
    async def deploy_cmd(ctx, ram: int, cpu: int, disk: int, *, target: str):
        await _deploy_impl(ctx, ram, cpu, disk, target)
    bot.deploy_core = _deploy_impl
