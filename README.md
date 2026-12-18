# Switch 2 Offline Ethernet (simplified)

Small Windows tool that makes a wired PC <-> Switch 2 link look "online" to the console, but with **no internet**.

It does only two things:
- **DNS (udp/53)**: answers every `A` query with the PC's IP (nothing forwarded).
- **HTTP (tcp/80)**: replies to Nintendo's connection-test hosts with the expected response (`200` + `X-Organization: Nintendo`); everything else gets `404`.

No GUI, no DHCP, no startup task. Standard library only (Python 3.9+).

> Not affiliated with or endorsed by Nintendo. Use at your own risk. Based on the 90DNS connection-test behavior (Ave, https://gitlab.com/a/90dns).

## Requirements
- Windows 10/11 with a wired Ethernet port (USB Ethernet works).
- A Switch 2 (dock LAN port) and an Ethernet cable to the PC.
- Administrator rights to configure the adapter/firewall.
- Python 3.9+.

## Quick start
1. Plug the cable between the Switch 2 dock (LAN) and the PC.
2. In an **administrator** terminal, from this folder:
   ```powershell
   .\switch2-offline.cmd start
   ```
   This sets the adapter to a static IP (no gateway), adds firewall rules for DNS/HTTP/ping, prints the console settings, and runs the servers. Leave it running.
3. On the Switch 2: **System Settings > Internet > Internet Settings > Wired Connection > Change Settings** and enter:

   | Field | Value |
   | --- | --- |
   | IP Address Settings | Manual |
   | IP Address | `192.168.77.100` |
   | Subnet Mask | `255.255.255.0` |
   | Gateway | `192.168.77.1` |
   | DNS Settings | Manual: primary `192.168.77.1`, secondary `192.168.77.1` |
   | Proxy | Off |

   Run **Test Connection** — the terminal logs `connection check 200` and the console reports connected.
4. Press **Ctrl+C** to stop; the adapter is restored to automatic IP (use `--keep` to leave it configured).

## Commands
Run `python -m switch2_offline <command>` (or `.\switch2-offline.cmd <command>`).

| Command | What it does | Admin |
| --- | --- | --- |
| `start` | Configure adapter (if needed), run DNS+HTTP, restore on Ctrl+C. `--keep` leaves the adapter offline. | yes |
| `serve` | Run DNS+HTTP only (adapter must already be configured). | no |
| `setup` | Configure the adapter and firewall, then exit. | yes |
| `restore` | Restore automatic IP and remove firewall rules. | yes |
| `status` | Show adapter/link/firewall/isolation/console state. | no |
| `adapters` | List wired adapters and mark the default one. | no |

Options (see `-h`): `-a/--adapter NAME` (choose the wired adapter; list them with `adapters`), `--ip` (PC, default `192.168.77.1`), `--console-ip` (default `192.168.77.100`), `--prefix` (default `24`), `--log-dir`.

Example:
```powershell
python -m switch2_offline start -a "Ethernet 2"
python -m switch2_offline setup
python -m switch2_offline serve        # no admin
python -m switch2_offline restore
```

## How it stays offline
The adapter gets no gateway and `setup` refuses if routing/forwarding/ICS/NAT/a subnet clash could leak traffic. While running, isolation is re-checked every 10s (warnings logged as `NOT ISOLATED`). DNS is answered locally and HTTP only serves the Nintendo test — nothing is forwarded.

## Notes / troubleshooting
- Console can't get an IP: set the manual IP on the console (there is no DHCP in this simplified version).
- `administrator rights are needed`: run the terminal as Administrator.
- `refusing to set up: ...`: follow the message (disable ICS/routing/NAT or pick another `--ip`).
- Port 53/80 in use: stop the other program/copy using that port.
- Adapter left configured after a crash: `python -m switch2_offline restore`.

## Files
- `switch2_offline/services.py` — DNS + HTTP servers (`OfflineNet`).
- `switch2_offline/windows.py` — adapter/firewall/isolation via PowerShell.
- `switch2_offline/cli.py` — CLI.
- `switch2_offline/__init__.py` — defaults/helpers.

License: GPL-2.0-or-later (see `LICENSE`).
