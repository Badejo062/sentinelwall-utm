"""VPN — a WireGuard tunnel managed from inside the app (DEC-06).

Owner decision DEC-06 (Dec 29, 2026) scoped this module: a
WireGuard-based tunnel the owner controls from the console — import a
configuration, connect / disconnect, see the real status — with a
pf-based kill switch. It is built on the system WireGuard tools
(`wg` / `wg-quick`) when they are installed.

Honesty rules, same as the rest of the codebase:
- Tunnel status comes from real interface state (`wg show`). This
  module never reports "connected" without a live interface AND a
  recent handshake to point at.
- When the WireGuard tools are absent, the state is "not installed" —
  never a simulated tunnel.
- Starting or stopping a tunnel needs administrator rights.
  `wg-quick` is invoked WITHOUT sudo by design: if the platform
  refuses, the result says so and shows the exact command the owner
  can run in Terminal with admin rights. No silent privilege
  escalation anywhere in this module.
- Imported .conf files contain a private key. They are stored only
  in the app's local data directory with 0600 permissions, and the
  private key is never logged, audited, or shown in the console.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .pf import ANCHOR_NAME, PfDriver

# A handshake older than this is not evidence of a live tunnel.
HANDSHAKE_FRESH_SECONDS = 180

ADMIN_NOTE = (
    "Starting or stopping a WireGuard tunnel changes the machine's "
    "network interfaces, so macOS requires administrator rights. "
    "SentinelWall never asks for your password and never runs sudo "
    "silently: if the system refuses, run the shown command in "
    "Terminal yourself (it will ask for your admin password there)."
)

ADMIN_NOTE_WINDOWS = (
    "Starting or stopping a WireGuard tunnel installs or removes a "
    "Windows service, so Windows requires an elevated (administrator) "
    "prompt. SentinelWall never asks for your password and never "
    "elevates itself: if the system refuses, run the shown command "
    "in an elevated Command Prompt yourself. Windows has no "
    "wg-quick: wireguard.exe manages the tunnel as a service "
    "(/installtunnelservice and /uninstalltunnelservice)."
)


# ---------------------------------------------------------------------------
# WireGuard .conf parsing
# ---------------------------------------------------------------------------

def parse_config(text: str) -> dict:
    """Parse a WireGuard .conf into {interface: {...}, peers: [...]}.

    Raises ValueError with a plain-language message on anything that
    is not a usable client configuration."""
    sections: dict[str, dict] = {}
    peers: list[dict] = []
    current: dict | None = None
    current_name = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current_name = line[1:-1].strip().lower()
            current = {}
            if current_name == "peer":
                peers.append(current)
            else:
                sections[current_name] = current
            continue
        if current is None or "=" not in line:
            raise ValueError(f"Line outside a section or malformed: {raw!r}")
        key, _, value = line.partition("=")
        current[key.strip().lower()] = value.split("#")[0].strip()
    iface = sections.get("interface")
    if not iface:
        raise ValueError("This file has no [Interface] section — it does "
                         "not look like a WireGuard configuration.")
    if not iface.get("privatekey"):
        raise ValueError("The [Interface] section has no PrivateKey. "
                         "SentinelWall imports client configurations "
                         "that already carry their key.")
    if not peers:
        raise ValueError("This file has no [Peer] section — there is no "
                         "server to connect to.")
    for peer in peers:
        if not peer.get("publickey"):
            raise ValueError("A [Peer] section is missing its PublicKey.")
        if not peer.get("endpoint"):
            raise ValueError("A [Peer] section is missing its Endpoint "
                             "(the server address).")
    return {"interface": iface, "peers": peers}


def config_summary(parsed: dict) -> dict:
    """Non-secret view of a parsed config (safe for the console)."""
    peer = parsed["peers"][0]
    return {
        "endpoint": peer.get("endpoint", ""),
        "allowed_ips": peer.get("allowedips", ""),
        "addresses": parsed["interface"].get("address", ""),
        "dns": parsed["interface"].get("dns", ""),
        "peer_count": len(parsed["peers"]),
    }


def split_endpoint(endpoint: str) -> tuple[str, str]:
    """'vpn.example.com:51820' -> ('vpn.example.com', '51820')."""
    host, _, port = endpoint.rpartition(":")
    return (host or endpoint), (port or "51820")


# ---------------------------------------------------------------------------
# `wg show` parsing — the tunnel-status source of truth
# ---------------------------------------------------------------------------

_HANDSHAKE_UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}


def parse_handshake_age(text: str) -> int | None:
    """'1 minute, 20 seconds ago' -> 80. None when unparseable."""
    total = 0
    found = False
    for amount, unit in re.findall(r"(\d+)\s+(second|minute|hour|day)s?", text):
        total += int(amount) * _HANDSHAKE_UNITS[unit]
        found = True
    return total if found else None


def parse_wg_show(text: str) -> list[dict]:
    """Parse `wg show` output into interface records."""
    interfaces: list[dict] = []
    current: dict | None = None
    peer: dict | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("interface:"):
            current = {"name": line.split(":", 1)[1].strip(), "peers": []}
            interfaces.append(current)
            peer = None
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("peer:"):
            peer = {"public_key": stripped.split(":", 1)[1].strip()}
            current["peers"].append(peer)
        elif peer is not None and ":" in stripped:
            key, _, value = stripped.partition(":")
            key, value = key.strip(), value.strip()
            if key == "endpoint":
                peer["endpoint"] = value
            elif key == "allowed ips":
                peer["allowed_ips"] = value
            elif key == "latest handshake":
                peer["handshake_text"] = value
                peer["handshake_age_seconds"] = parse_handshake_age(value)
            elif key == "transfer":
                peer["transfer"] = value
        elif ":" in stripped:
            key, _, value = stripped.partition(":")
            if key.strip() == "listening port":
                current["listening_port"] = value.strip()
    return interfaces


# ---------------------------------------------------------------------------
# Kill switch — pf anchor rules (generation is pure; apply goes through
# the existing PfDriver and stays dry-run unless the caller says apply)
# ---------------------------------------------------------------------------

def render_kill_switch_rules(endpoint_host: str, endpoint_port: str,
                             tunnel_interface: str) -> str:
    """pf rules that pass traffic ONLY to the VPN endpoint (UDP) or
    out through the tunnel interface. Everything else out is dropped,
    so a dead tunnel cannot leak traffic onto the open network.

    Honest limits, stated in the generated file: the tunnel interface
    name must match the interface the tunnel actually created
    (wg0 on Linux, a utunN on macOS — check `wg show`), and these
    rules load into the same com.sentinelwall anchor as the firewall
    driver; loading them needs admin rights, like every pf apply."""
    return (
        "# SentinelWall UTM — VPN kill switch (generated, do not hand-edit).\n"
        "# Traffic may leave this machine ONLY to the VPN server itself\n"
        "# (UDP, so the tunnel can be established) or through the tunnel\n"
        f"# interface ({tunnel_interface}). If the tunnel drops, the\n"
        "# network goes quiet instead of leaking onto the open network.\n"
        "block drop out all\n"
        f"pass out quick proto udp from any to {endpoint_host} "
        f"port {endpoint_port}\n"
        f"pass out quick on {tunnel_interface} all\n"
        "pass out quick proto udp from any to any port 67\n"
        "# (DHCP renewal stays allowed so the local network itself works.)\n"
    )


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------

class VpnManager:
    """Owns VPN state under <data_dir>/vpn/.

    `which` and `run` are injectable so tests can fake the WireGuard
    tools; production uses shutil.which / subprocess.run.
    `is_windows` selects the Windows tool model (wireguard.exe
    tunnel services; no wg-quick exists there) and defaults to the
    real platform."""

    def __init__(self, config, store=None, which=None, run=None,
                 is_windows: bool | None = None):
        self.config = config
        self.store = store
        self.dir = Path(config.data_dir) / "vpn"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.meta_path = self.dir / "vpn.json"
        self.key_path = self.dir / "client.key"
        self._which = which or shutil.which
        self._run = run or self._default_run
        self._is_windows = (sys.platform.startswith("win")
                            if is_windows is None else is_windows)

    @staticmethod
    def _default_run(argv: list[str], timeout: int = 20,
                     input_text: str | None = None):
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout, input=input_text)

    # -- tools ------------------------------------------------------------
    def tools(self) -> dict:
        wg = self._which("wg")
        wg_quick = self._which("wg-quick")
        if self._is_windows:
            # Windows: wg.exe / wireguard.exe may live in the
            # standard install directory without being on PATH, and
            # wg-quick does not exist (tunnel-service model).
            from .platform import windows_vpn

            detected = windows_vpn.detect_tools(which=self._which)
            wg = wg or detected["wg"]
            return {"wg": wg, "wg_quick": None,
                    "wireguard": detected["wireguard"],
                    "installed": bool(wg),
                    "service_model": True}
        return {"wg": wg, "wg_quick": wg_quick,
                "installed": bool(wg and wg_quick)}

    # -- metadata -----------------------------------------------------------
    def _meta(self) -> dict:
        if self.meta_path.exists():
            try:
                return json.loads(self.meta_path.read_text())
            except (OSError, json.JSONDecodeError):
                return {}
        return {}

    def _save_meta(self, meta: dict) -> None:
        self.meta_path.write_text(json.dumps(meta, indent=2))

    def _audit(self, action: str, detail: dict) -> None:
        if self.store is not None:
            self.store.audit("vpn", action, detail)

    # -- imported configurations -------------------------------------------
    def import_config(self, name: str, text: str) -> dict:
        """Validate and store a WireGuard .conf (0600, local only).
        The private key inside is never returned, logged, or audited."""
        name = re.sub(r"[^A-Za-z0-9_-]+", "-", (name or "").strip()).strip("-")
        if not name:
            raise ValueError("Give the configuration a name, "
                             "for example 'office' or 'home-server'.")
        parsed = parse_config(text)
        dest = self.dir / f"{name}.conf"
        dest.write_text(text)
        os.chmod(dest, 0o600)
        meta = self._meta()
        meta.setdefault("configs", {})[name] = {
            **config_summary(parsed),
            "imported_at": time.time(),
        }
        self._save_meta(meta)
        self._audit("vpn_config_imported", {"name": name})
        return {"name": name, **config_summary(parsed)}

    def configs(self) -> list[dict]:
        meta = self._meta()
        out = []
        for name, info in sorted(meta.get("configs", {}).items()):
            out.append({"name": name, **info,
                        "file_present": (self.dir / f"{name}.conf").exists()})
        return out

    def remove_config(self, name: str) -> bool:
        dest = self.dir / f"{name}.conf"
        meta = self._meta()
        existed = name in meta.get("configs", {}) or dest.exists()
        if dest.exists():
            dest.unlink()
        meta.get("configs", {}).pop(name, None)
        self._save_meta(meta)
        if existed:
            self._audit("vpn_config_removed", {"name": name})
        return existed

    # -- client keypair ------------------------------------------------------
    def client_public_key(self) -> str | None:
        pub = self.dir / "client.pub"
        if pub.exists():
            return pub.read_text().strip() or None
        return None

    def generate_keypair(self) -> dict:
        """Generate a client keypair with `wg genkey` / `wg pubkey`.
        The private key is written 0600 and never returned."""
        tools = self.tools()
        if not tools["wg"]:
            return {"ok": False,
                    "reason": "WireGuard tools (wg) are not installed on "
                              "this machine, so no keypair can be "
                              "generated yet."}
        try:
            gen = self._run([tools["wg"], "genkey"])
            private = (gen.stdout or "").strip()
            if gen.returncode != 0 or not private:
                return {"ok": False,
                        "reason": f"wg genkey failed: "
                                  f"{(gen.stderr or '').strip()}"}
            # `wg pubkey` derives the public key from stdin.
            pub = self._run([tools["wg"], "pubkey"], timeout=10,
                            input_text=private)
            public = (pub.stdout or "").strip()
            if pub.returncode != 0 or not public:
                return {"ok": False,
                        "reason": "wg pubkey could not derive a public "
                                  "key from the generated private key."}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "reason": f"Could not run wg: {exc}"}
        self.key_path.write_text(private + "\n")
        os.chmod(self.key_path, 0o600)
        (self.dir / "client.pub").write_text(public + "\n")
        self._audit("vpn_keypair_generated", {"public_key": public})
        return {"ok": True, "public_key": public}

    # -- tunnel status (real interface state only) ---------------------------
    def interfaces(self) -> list[dict]:
        tools = self.tools()
        if not tools["wg"]:
            return []
        try:
            proc = self._run([tools["wg"], "show"])
        except (OSError, subprocess.SubprocessError):
            return []
        if proc.returncode != 0:
            return []
        return parse_wg_show(proc.stdout or "")

    def status(self) -> dict:
        tools = self.tools()
        base = {"tools": tools, "configs": self.configs(),
                "client_public_key": self.client_public_key(),
                "interfaces": []}
        if not tools["installed"]:
            return {**base, "state": "not installed",
                    "detail": "WireGuard tools (wg / wg-quick) are not "
                              "installed on this machine. Install "
                              "WireGuard to use the VPN; SentinelWall "
                              "does not simulate a tunnel."}
        ifaces = self.interfaces()
        base["interfaces"] = ifaces
        if not ifaces:
            return {**base, "state": "disconnected",
                    "detail": "WireGuard is installed and no tunnel "
                              "interface is up."}
        for iface in ifaces:
            for peer in iface.get("peers", []):
                age = peer.get("handshake_age_seconds")
                if age is not None and age <= HANDSHAKE_FRESH_SECONDS:
                    return {**base, "state": "connected",
                            "detail": f"Tunnel interface {iface['name']} "
                                      f"is up with a handshake {age} "
                                      "seconds old.",
                            "interface": iface["name"]}
        names = ", ".join(i["name"] for i in ifaces)
        return {**base, "state": "interface up — no recent handshake",
                "detail": f"Interface(s) {names} exist but no peer has "
                          "handshaken recently, so the tunnel is not "
                          "counted as connected."}

    # -- connect / disconnect --------------------------------------------------
    def _windows_service(self, verb: str, name: str) -> dict:
        """Windows connect/disconnect: wireguard.exe installs or
        removes the tunnel as a Windows service. There is no
        wg-quick on Windows. Run unelevated; a refusal returns the
        exact command for an elevated prompt — no sudo, no silent
        elevation, same honesty rule as everywhere else."""
        tools = self.tools()
        wireguard = tools.get("wireguard")
        if not wireguard:
            return {"ok": False, "needs_admin": False,
                    "reason": "wireguard.exe is not installed on this "
                              "machine (the WireGuard for Windows "
                              "installer provides it).",
                    "command": None}
        conf = self.dir / f"{name}.conf"
        if verb == "up":
            if not conf.exists():
                return {"ok": False, "needs_admin": False,
                        "reason": f"No imported configuration named "
                                  f"{name!r}.",
                        "command": None}
            argv = [wireguard, "/installtunnelservice", str(conf)]
        else:
            argv = [wireguard, "/uninstalltunnelservice", name]
        try:
            proc = self._run(argv, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "needs_admin": True,
                    "reason": f"Could not run wireguard.exe: {exc}",
                    "command": " ".join(argv)}
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            self._audit(f"vpn_{verb}", {"name": name})
            return {"ok": True, "needs_admin": False, "output": output,
                    "command": None}
        self._audit(f"vpn_{verb}_refused", {"name": name})
        return {"ok": False, "needs_admin": True,
                "reason": "The system refused (installing a tunnel "
                          "service needs an elevated prompt). "
                          + output,
                "command": " ".join(argv)}

    def _wg_quick(self, verb: str, name: str) -> dict:
        if self._is_windows:
            return self._windows_service(verb, name)
        tools = self.tools()
        if not tools["wg_quick"]:
            return {"ok": False, "needs_admin": False,
                    "reason": "wg-quick is not installed on this machine.",
                    "command": None}
        conf = self.dir / f"{name}.conf"
        if not conf.exists():
            return {"ok": False, "needs_admin": False,
                    "reason": f"No imported configuration named {name!r}.",
                    "command": None}
        argv = [tools["wg_quick"], verb, str(conf)]
        try:
            proc = self._run(argv, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "needs_admin": True,
                    "reason": f"Could not run wg-quick: {exc}",
                    "command": "sudo " + " ".join(argv)}
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            self._audit(f"vpn_{verb}", {"name": name})
            return {"ok": True, "needs_admin": False, "output": output,
                    "command": None}
        self._audit(f"vpn_{verb}_refused", {"name": name})
        return {"ok": False, "needs_admin": True,
                "reason": "The system refused (administrator rights are "
                          "required for interface changes). " + output,
                "command": "sudo " + " ".join(argv)}

    def connect(self, name: str) -> dict:
        return self._wg_quick("up", name)

    def disconnect(self, name: str) -> dict:
        return self._wg_quick("down", name)

    # -- kill switch -------------------------------------------------------------
    def kill_switch_preview(self, name: str,
                            tunnel_interface: str = "wg0") -> dict:
        """Generated kill-switch rules + a dry-run apply result via the
        existing pf driver. Nothing is loaded without the caller's
        explicit apply=True at the Mac install step (admin)."""
        meta = self._meta().get("configs", {}).get(name)
        if not meta:
            return {"ok": False,
                    "reason": f"No imported configuration named {name!r}."}
        host, port = split_endpoint(meta["endpoint"])
        rules = render_kill_switch_rules(host, port, tunnel_interface)
        anchor = Path(self.config.data_dir) / "sentinelwall-killswitch.anchor"
        anchor.write_text(rules)
        result = PfDriver().apply(str(anchor), apply=False)
        out = {"ok": True, "rules": rules, "anchor": ANCHOR_NAME,
               "dry_run": result.dry_run, "applied": result.applied,
               "commands": [" ".join(c) for c in result.commands],
               "reason": result.reason}
        if self._is_windows:
            out["note"] = ("The kill switch is currently generated "
                           "only as macOS pf rules. The Windows "
                           "equivalent is not built yet, so this "
                           "preview does not load on Windows — it is "
                           "shown for review, not enforcement.")
        return out
