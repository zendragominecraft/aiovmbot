#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Invite tracking + tier claiming for ZenXCloud."""
import asyncio, sqlite3, time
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
MIN_AGE_DAYS = 3  # accounts younger than this don't count

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS invites (
        user_id TEXT PRIMARY KEY,
        count INTEGER DEFAULT 0,
        joins INTEGER DEFAULT 0,
        leaves INTEGER DEFAULT 0,
        updated_at TEXT
    );
    CREATE TABLE IF NOT EXISTS invite_uses (
        inviter_id TEXT,
        invited_id TEXT PRIMARY KEY,
        code TEXT,
        joined_at TEXT
    );
    """)
    c.commit(); c.close()

def get_count(uid):
    c = db()
    r = c.execute("SELECT count FROM invites WHERE user_id=?", (str(uid),)).fetchone()
    c.close()
    return int(r['count']) if r else 0

def record_invite(inviter_id, invited_id, code):
    c = db()
    if c.execute("SELECT 1 FROM invite_uses WHERE invited_id=?", (str(invited_id),)).fetchone():
        c.close(); return False
    now = datetime.now(timezone.utc).isoformat()
    c.execute("INSERT INTO invite_uses (inviter_id, invited_id, code, joined_at) VALUES (?,?,?,?)",
              (str(inviter_id), str(invited_id), code, now))
    c.execute("INSERT INTO invites (user_id, count, joins, updated_at) VALUES (?,1,1,?) "
              "ON CONFLICT(user_id) DO UPDATE SET count=count+1, joins=joins+1, updated_at=?",
              (str(inviter_id), now, now))
    c.commit(); c.close()
    return True

def remove_invite(invited_id):
    c = db()
    row = c.execute("SELECT inviter_id FROM invite_uses WHERE invited_id=?", (str(invited_id),)).fetchone()
    if not row: c.close(); return
    c.execute("DELETE FROM invite_uses WHERE invited_id=?", (str(invited_id),))
    c.execute("UPDATE invites SET count=MAX(0,count-1), leaves=leaves+1, updated_at=? WHERE user_id=?",
              (datetime.now(timezone.utc).isoformat(), row['inviter_id']))
    c.commit(); c.close()

def best_tier(count):
    best = None
    for t in INVITE_TIERS:
        if count >= t['invites']: best = t
    return best

def next_tier(count):
    for t in INVITE_TIERS:
        if count < t['invites']: return t
    return None

def attach(bot):
    init_db()
    cache = {}

    async def prime_cache(guild):
        try:
            invites = await guild.invites()
            cache[guild.id] = {i.code: i.uses for i in invites}
        except Exception as e:
            print(f"[invite] prime failed: {e}")

    async def _inv_on_ready():
        for g in bot.guilds:
            await prime_cache(g)
        print("✅ invite_addon cache primed")

    bot.add_listener(_inv_on_ready, "on_ready")

    async def _on_member_join(member):
        g = member.guild
        if g.id not in cache:
            await prime_cache(g)
            return
        before = dict(cache.get(g.id, {}))
        await asyncio.sleep(2)
        try:
            after_list = await g.invites()
        except Exception:
            return
        cache[g.id] = {i.code: i.uses for i in after_list}
        used = None
        for inv in after_list:
            if inv.uses > before.get(inv.code, 0):
                used = inv; break
        if used and used.inviter and used.inviter.id != member.id:
            age = (datetime.now(timezone.utc) - member.created_at).days
            if age >= MIN_AGE_DAYS:
                if record_invite(used.inviter.id, member.id, used.code):
                    cnt = get_count(used.inviter.id)
                    try:
                        await used.inviter.send(
                            f"✅ **+1 invite!** `{member.display_name}` joined with your link.\n"
                            f"**Total:** `{cnt}` — run `zeninvites` to see tiers."
                        )
                    except Exception: pass
            else:
                print(f"[invite] ignored {member} (account age {age}d < {MIN_AGE_DAYS})")

    async def _on_member_remove(member):
        age = (datetime.now(timezone.utc) - member.created_at).days
        if age < MIN_AGE_DAYS:
            remove_invite(member.id)

    @bot.command(name="invites", aliases=["inv", "zeninvites"])
    async def invites_cmd(ctx, user: discord.Member = None):
        t = user or ctx.author
        cnt = get_count(t.id)
        e = discord.Embed(title=f"📨 Invites — {t.display_name}",
                          description=f"**Valid invites:** `{cnt}`", color=0x3B82F6)
        lines = []
        for x in INVITE_TIERS:
            mark = "✅" if cnt >= x['invites'] else "🔒"
            lines.append(f"{mark} **{x['invites']}** → `{x['ram']}GB RAM · {x['cpu']} CPU · {x['disk']}GB disk`")
        e.add_field(name="🎁 Reward Tiers", value="\n".join(lines), inline=False)
        nxt = next_tier(cnt)
        if nxt:
            e.add_field(name="🎯 Next Tier",
                        value=f"`{nxt['invites']-cnt}` more invites for `{nxt['ram']}GB · {nxt['cpu']} CPU · {nxt['disk']}GB`",
                        inline=False)
        else:
            e.add_field(name="🎯 Next Tier", value="Top tier reached 🎉", inline=False)
        e.set_footer(text=WATERMARK)
        await ctx.send(embed=e)

    @bot.command(name="claim", aliases=["zenclaim", "claimvps"])
    async def claim_cmd(ctx):
        cnt = get_count(ctx.author.id)
        tier = best_tier(cnt)
        if not tier:
            return await ctx.send(f"❌ You need at least `{INVITE_TIERS[0]['invites']}` invites. You have `{cnt}`.")
        deploy_core = getattr(bot, "deploy_core", None)
        if deploy_core:
            await ctx.send(f"✅ Claiming tier: `{tier['ram']}GB RAM · {tier['cpu']} CPU · {tier['disk']}GB disk` — pick **LXC** or **KVM**:")
            await deploy_core(ctx, tier["ram"], tier["cpu"], tier["disk"], ctx.author.mention)
        else:
            await ctx.send(f"Run `zendeploy {tier['ram']} {tier['cpu']} {tier['disk']} {ctx.author.mention}` (deploy_core not loaded).")

    bot.add_listener(_on_member_join, "on_member_join")
    bot.add_listener(_on_member_remove, "on_member_remove")
    print("✅ invite_addon attached")
