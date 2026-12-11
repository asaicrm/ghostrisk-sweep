# What each finding means

Sweep sorts findings into three levels:

- **Investigate**: strong signs of remote operation. Review with HR and security.
- **Look**: settings or software worth a quick check.
- **Info**: context, such as approved tools or an inventory of AI tools.

## Remote control and laptop-farm signs

| Finding | Level | What it means | What to do |
|---|---|---|---|
| KVM-over-IP device connected (`kvm-usb-*`, `kvm-display`) | Investigate | A device such as PiKVM, TinyPilot, NanoKVM, JetKVM or GL.iNet Comet is plugged in. It captures the screen and sends keyboard and mouse input, so someone elsewhere can control the laptop without any remote-access software. The FBI describes these devices in North Korean IT worker laptop farms. | Ask the employee what it is. Few roles need one. |
| Linux USB gadget (`kvm-usb-linux-gadget`) | Look | A USB device identifies as a generic Linux gadget, the default for single-board KVMs. Some legitimate hardware uses it too. | Check what is plugged in. |
| Remote-access software running (`remote-access-*`) | Look | AnyDesk, TeamViewer, RustDesk, Chrome Remote Desktop, Splashtop and similar. Installed but not running is info. | If your organization doesn't use it, ask why it's there. Add approved tools to `allow`. |
| Astrill VPN running (`vpn-astrill`) | Investigate | Astrill appears in many North Korean IT worker investigations. Installed but not running is look. | Ask about it. |
| Other consumer VPN running (`vpn-*`) | Look | NordVPN, ExpressVPN, Surfshark and others hide where the laptop connects from. Common for personal use, which is why it's only look. | Check your acceptable-use policy. |
| Mouse-movement tool running (`jiggler-*`) | Look | Software that keeps the laptop looking active. | Usually a productivity issue, but part of the laptop-farm pattern. |
| Someone connected remotely right now (`remote-session-active`) | Look | An RDP, SSH or Screen Sharing session was active at scan time. | Confirm it was IT or the employee. |
| Built-in remote access turned on (`os-remote-enabled`) | Info | Remote Desktop, Screen Sharing, Remote Management or SSH is enabled. | Normal on many managed devices. |
| Unexpected time zone (`timezone-mismatch`) | Look | Only when you set expected regions. Travel is the usual reason. | Compare with travel records before asking. |
| Several signs together (`pattern-remote-operation`) | Investigate | Two or more of: remote-access software running, consumer VPN running, mouse jiggler running, active remote session. | This combination is what a remotely operated laptop looks like. Review before concluding anything. |

## AI agents

| Finding | Level | What it means | What to do |
|---|---|---|---|
| MCP servers configured (`ai-inventory`) | Info | Lists every MCP server per AI tool and user. | Compare with what you've approved. |
| Plain-text API key or password (`ai-secret-plaintext`) | Look | A config file holds a working credential (Anthropic, OpenAI, GitHub, Stripe, Slack, AWS, a database URL with a password, or a value in a field named like a key or token). The value is never shown. | Rotate the credential and load it from a secrets manager or environment variable. |
| Unpinned package (`ai-unpinned-package`) | Look | The server starts with `npx`, `uvx` or similar without a fixed version, so each launch can download new code. | Pin a version, for example `@scope/server@1.4.2`. |
| Unencrypted remote server (`ai-http-remote`) | Look | An MCP server is reached over `http://` on another host. | Use HTTPS. |
| Whole disk or home folder (`ai-broad-filesystem`) | Look | A filesystem server can read and change `/`, `C:\` or the entire home folder. | Limit it to project folders. |
| Runs commands (`ai-shell-server`) | Look | A shell, terminal or desktop-control server lets the agent run commands. | Make sure it asks before acting. |
| Claude Code skips permission prompts (`ai-claude-bypass`, `ai-claude-bash-allow`) | Look | `bypassPermissions` mode, or every shell command pre-approved. | Reserve for isolated environments. Use managed settings to block it. |
| Codex never asks or has no sandbox (`ai-codex-never-ask`, `ai-codex-full-access`) | Look | `approval_policy = "never"` or `sandbox_mode = "danger-full-access"`. | Use the default approval policy and sandbox. |
| VS Code or Cline auto-approve (`ai-vscode-autoapprove`, `ai-cline-autoapprove`) | Look | Tool calls run without confirmation. | Turn auto-approve off for tools that change things. |
| Databases or cloud services (`ai-data-access`) | Info | Agents can reach Postgres, Stripe, AWS, Salesforce and similar. | Review the access each one has. |
| Agent acts without asking (`pattern-unsupervised-agent`) | Look | Auto-approve is on and an agent can run commands or reach data. One malicious instruction hidden in a web page or document could do real damage. | Turn off auto-approve or remove the command and data access. |
| Local model server open to the network (`ai-local-model-*`) | Look | Ollama, LM Studio or llama.cpp listens on all interfaces, so anyone on the network can use it. Bound to localhost is info. | Bind it to `127.0.0.1`. For Ollama, unset `OLLAMA_HOST=0.0.0.0`. |
| Settings couldn't be read (`ai-config-unreadable`) | Info | The file exists but isn't valid JSON, or the scan lacked permission. | Run as SYSTEM or root to cover every user. |
| Claude Code organization policy installed (`ai-claude-managed`) | Info | A managed settings file applies your organization's rules. | Good. |
