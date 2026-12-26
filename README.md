# aiovmbot

ZenXCloud VPS Bot — LXC/KVM + WebSSH + invite tiers + anti-mining watchdog.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/zendragominecraft/aiovmbot/main/install.sh | sudo bash
```

## Prompts
1. Discord bot token
2. Dedicated public IPv4? [y/N]
3. WebSSH public URL (only if #2 = n)
4. Install cloudflared? [y/N] (only if #2 = n)
5. Main admin Discord ID

## Commands
- `zendeploy <RAM> <CPU> <Disk> @user`
- `zenmanage`
- `zeninvites` / `zenclaim`
- `zenabuse_log`
- `zenvps-delete <name>`
