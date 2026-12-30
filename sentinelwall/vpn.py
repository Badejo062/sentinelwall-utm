"""VPN — a WireGuard tunnel managed from inside the app (DEC-06).

Owner decision DEC-06 (Dec 29, 2026) scoped this module: a
WireGuard-based tunnel the owner controls from the console — import a
configuration, connect / disconnect, see the real status — with a
pf-based kill switch. It is built on the system WireGuard tools
(`wg` / `wg-quick`) when they are installed.

DEC-09 (Dec 29, 2026) completes the VPN process in this module:
a guided setup state machine driven by real checks; a
device-to-device tunnel generator (the owner's own machines as
WireGuard peers — private keys are generated on, and never leave,
the machine they belong to); an auto-connect-at-login setting the
agent acts on once at startup; full-tunnel mode as an explicit,
reversible choice; and a kill-switch apply path with read-back
verification.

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

from . import platform as sw_platform
from .pf import ANCHOR_NAME, PfDriver, build_pfctl_commands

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
# DEC-09 — guided setup, device-to-device tunnels, auto-connect
# ---------------------------------------------------------------------------

# Exact install steps shown by the guided setup when the WireGuard
# tools are missing. Installing system software is always the
# owner's step; SentinelWall never installs it itself.
INSTALL_STEPS = {
    "macos": (
        "Install WireGuard on this Mac: get the free WireGuard app "
        "from the Mac App Store, or — if you use Homebrew — run "
        "`brew install wireguard-tools` in Terminal. SentinelWall "
        "does not install system software itself."),
    "windows": (
        "Install WireGuard for Windows from "
        "https://www.wireguard.com/install/ — it provides wg.exe "
        "and wireguard.exe in C:\\Program Files\\WireGuard. "
        "SentinelWall does not install system software itself."),
    "linux": (
        "Install wireguard-tools with your distribution's package "
        "manager (for example `sudo apt install wireguard-tools`). "
        "SentinelWall does not install system software itself."),
}

# Device-to-device tunnels (DEC-09) live in a fixed private range
# that consumer LANs essentially never use, so the tunnel cannot
# collide with the home/office network it runs on. Allocation is
# checked against every existing configuration before assignment.
TUNNEL_NETWORK = "10.66.0.0/24"
TUNNEL_PREFIX = "10.66.0"
DEFAULT_LISTEN_PORT = 51820

# Placeholder written into the hand-off text for the OTHER machine
# where that machine's own private key belongs. The key itself is
# generated on that machine and substituted there by
# complete_peer_config() — a private key never travels inside the
# hand-off text, the UI, or this app's storage for another machine.
PRIVATE_KEY_PLACEHOLDER = "__PRIVATE_KEY_GENERATED_ON_THIS_MACHINE__"
# Same idea for the peer's public key when the owner generates a
# pair before knowing it (public keys are safe to share; the
# placeholder simply marks "not filled in yet" so the setup flow
# can refuse to call the peer configured).
PUBLIC_KEY_PLACEHOLDER = "__PUBLIC_KEY_FROM_THE_OTHER_MACHINE__"

_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")


# ---------------------------------------------------------------------------
# WireGuard .conf parsing
# ---------------------------------------------------------------------------

# An endpoint host goes into generated pf rules (kill switch) and
# shell-free command lines, so it is restricted to the characters a
# hostname, IPv4 address, or bracketed IPv6 address can contain —
# anything else (spaces, newlines, shell/pf metacharacters) is
# refused at parse time, before it can reach a rules file.
_ENDPOINT_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"|\[[0-9A-Fa-f:]+\])$")


def validate_endpoint(endpoint: str) -> None:
    """Raise ValueError unless `endpoint` is host:port with a sane
    host and a numeric port in range."""
    host, port = split_endpoint(endpoint)
    if not _ENDPOINT_HOST_RE.match(host or ""):
        raise ValueError(
            f"Endpoint host {host!r} contains characters a hostname "
            "or IP address cannot contain — refusing the "
            "configuration before it can reach a firewall rule.")
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError(
            f"Endpoint port {port!r} is not a number between 1 "
            "and 65535.")


def parse_config(text: str, require_endpoint: bool = True) -> dict:
    """Parse a WireGuard .conf into {interface: {...}, peers: [...]}.

    Raises ValueError with a plain-language message on anything that
    is not a usable client configuration. `require_endpoint` stays
    True for imported client configurations (DEC-06: no endpoint =
    no server to connect to). Device-to-device configurations
    (DEC-09) may legitimately omit Endpoint — a peer whose address
    is learned from its first incoming packet — so the generator
    and the peer-completion path parse with require_endpoint=False."""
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
            if require_endpoint:
                raise ValueError("A [Peer] section is missing its "
                                 "Endpoint (the server address).")
        else:
            validate_endpoint(peer["endpoint"])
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
                parsed_bytes = parse_transfer_bytes(value)
                if parsed_bytes is not None:
                    peer["transfer_received_bytes"] = parsed_bytes[0]
                    peer["transfer_sent_bytes"] = parsed_bytes[1]
        elif ":" in stripped:
            key, _, value = stripped.partition(":")
            if key.strip() == "listening port":
                current["listening_port"] = value.strip()
    return interfaces


_TRANSFER_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2,
                   "GiB": 1024 ** 3, "TiB": 1024 ** 4}


def parse_transfer_bytes(text: str) -> tuple[int, int] | None:
    """'1.24 MiB received, 356.02 KiB sent' -> (received, sent) in
    bytes, from `wg show`'s own counters. None when the text does
    not carry both figures — counters are reported, never
    estimated."""
    match = re.match(
        r"\s*([\d.]+)\s*(B|KiB|MiB|GiB|TiB) received,\s*"
        r"([\d.]+)\s*(B|KiB|MiB|GiB|TiB) sent\s*$", text or "")
    if not match:
        return None
    received = int(float(match.group(1))
                   * _TRANSFER_UNITS[match.group(2)])
    sent = int(float(match.group(3)) * _TRANSFER_UNITS[match.group(4)])
    return received, sent


def format_bytes(count: int | None) -> str:
    """Human-readable byte count for the console ('—' for None)."""
    if count is None:
        return "—"
    value = float(count)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" \
                else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TiB"


# ---------------------------------------------------------------------------
# Kill switch — pf anchor rules (generation is pure; apply goes through
# the existing PfDriver and stays dry-run unless the caller says apply)
# ---------------------------------------------------------------------------

_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def render_kill_switch_rules(endpoint_host: str, endpoint_port: str,
                             tunnel_interface: str) -> str:
    """pf rules that pass traffic ONLY to the VPN endpoint (UDP) or
    out through the tunnel interface. Everything else out is dropped,
    so a dead tunnel cannot leak traffic onto the open network.

    The interface name and endpoint are interpolated into pf syntax,
    so both are validated against the characters they can legitimately
    contain — a crafted value (a newline, a pf keyword) is refused
    here rather than smuggled into a rules file.

    Honest limits, stated in the generated file: the tunnel interface
    name must match the interface the tunnel actually created
    (wg0 on Linux, a utunN on macOS — check `wg show`), and these
    rules load into the same com.sentinelwall anchor as the firewall
    driver; loading them needs admin rights, like every pf apply."""
    if not _INTERFACE_RE.match(tunnel_interface or ""):
        raise ValueError(
            f"Tunnel interface name {tunnel_interface!r} contains "
            "characters an interface name cannot contain — refusing "
            "to generate rules from it.")
    if not _ENDPOINT_HOST_RE.match(endpoint_host or ""):
        raise ValueError(
            f"Endpoint host {endpoint_host!r} contains characters "
            "a hostname or IP address cannot contain — refusing to "
            "generate rules from it.")
    if not str(endpoint_port).isdigit() \
            or not 1 <= int(endpoint_port) <= 65535:
        raise ValueError(
            f"Endpoint port {endpoint_port!r} is not a number "
            "between 1 and 65535.")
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
                 is_windows: bool | None = None, pf_driver=None):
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
        # Injectable so tests can fake pf read-back/apply; production
        # uses the real driver (which itself refuses off-macOS).
        self._pf = pf_driver if pf_driver is not None else PfDriver()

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
        # Atomic replace: a crash mid-write must not leave a torn
        # vpn.json behind (the reader tolerates corruption by
        # forgetting every config — valid files deserve better).
        tmp = self.meta_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(meta, indent=2))
        os.replace(tmp, self.meta_path)

    def _audit(self, action: str, detail: dict) -> None:
        if self.store is not None:
            self.store.audit("vpn", action, detail)

    # -- imported configurations -------------------------------------------
    @staticmethod
    def _clean_name(name: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-",
                         (name or "").strip()).strip("-")
        return cleaned[:64]

    def _store_config_text(self, name: str, text: str,
                           require_endpoint: bool = True,
                           audit_action: str = "vpn_config_imported"
                           ) -> dict:
        """Validate and store a WireGuard .conf (0600, local only,
        written atomically). The private key inside is never
        returned, logged, or audited."""
        name = self._clean_name(name)
        if not name:
            raise ValueError("Give the configuration a name, "
                             "for example 'office' or 'home-server'.")
        parsed = parse_config(text, require_endpoint=require_endpoint)
        dest = self.dir / f"{name}.conf"
        tmp = dest.with_suffix(".conf.tmp")
        tmp.write_text(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        meta = self._meta()
        meta.setdefault("configs", {})[name] = {
            **config_summary(parsed),
            "imported_at": time.time(),
        }
        self._save_meta(meta)
        self._audit(audit_action, {"name": name})
        return {"name": name, **config_summary(parsed)}

    def import_config(self, name: str, text: str) -> dict:
        """Validate and store a WireGuard .conf (0600, local only).
        The private key inside is never returned, logged, or audited."""
        return self._store_config_text(name, text)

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
        result = self._pf.apply(str(anchor), apply=False)
        out = {"ok": True, "rules": rules, "anchor": ANCHOR_NAME,
               "dry_run": result.dry_run, "applied": result.applied,
               "commands": [" ".join(c) for c in result.commands],
               "reason": result.reason,
               "verify": self.kill_switch_state(tunnel_interface)}
        if self._is_windows:
            out["note"] = ("The kill switch is currently generated "
                           "only as macOS pf rules. The Windows "
                           "equivalent is not built yet, so this "
                           "preview does not load on Windows — it is "
                           "shown for review, not enforcement.")
        return out

    # -- kill switch: apply + read-back (DEC-09) ------------------------------
    def kill_switch_state(self, tunnel_interface: str = "wg0") -> dict:
        """Read the live pf anchor back and say whether the kill
        switch is really loaded. 'cannot tell' when pfctl cannot
        read here (not macOS, or admin needed to inspect) — the
        state is never assumed from the fact that rules were
        generated."""
        live = self._pf.current_rules()
        if live is None:
            return {"state": "cannot tell",
                    "detail": "pfctl cannot read the live anchor "
                              "here (this is not a Mac, or reading "
                              "needs admin rights), so the kill "
                              "switch state is not assumed."}
        if "block drop out all" in live \
                and f"on {tunnel_interface}" in live:
            return {"state": "applied",
                    "detail": f"The live {ANCHOR_NAME} anchor holds "
                              f"the kill-switch rules for "
                              f"{tunnel_interface}, read back with "
                              "pfctl."}
        return {"state": "not applied",
                "detail": "The live anchor does not hold the "
                          "kill-switch rules — generating them "
                          "changed nothing on the machine."}

    def kill_switch_apply(self, name: str,
                          tunnel_interface: str = "wg0") -> dict:
        """Load the kill-switch rules for real (macOS, via the pf
        driver). The driver itself only truly loads on macOS with
        pfctl; a refusal returns the exact sudo command for the
        owner — never a silent escalation. Every result carries
        the read-back verification."""
        preview = self.kill_switch_preview(name, tunnel_interface)
        if not preview["ok"]:
            return preview
        if self._is_windows:
            return {**preview, "applied": False,
                    "reason": "There is no SentinelWall-loaded kill "
                              "switch on Windows yet. The WireGuard "
                              "for Windows app has its own 'Block "
                              "untunneled traffic' option per tunnel "
                              "— use that for this configuration; "
                              "this preview does not load on "
                              "Windows."}
        anchor = Path(self.config.data_dir) / \
            "sentinelwall-killswitch.anchor"
        result = self._pf.apply(str(anchor), apply=True)
        admin_command = None
        if not result.applied:
            load = build_pfctl_commands(str(anchor))[0]
            admin_command = "sudo " + " ".join(load)
        return {"ok": True, "rules": preview["rules"],
                "anchor": ANCHOR_NAME, "applied": result.applied,
                "dry_run": result.dry_run,
                "commands": [" ".join(c) for c in result.commands],
                "reason": result.reason,
                "admin_command": admin_command,
                "verify": self.kill_switch_state(tunnel_interface)}

    def kill_switch_off_command(self) -> str:
        """The command that turns the kill switch off: reload the
        policy anchor (loading a pf anchor file replaces its
        contents, so the generated policy rules take the anchor
        back). Text only — the owner runs it with sudo; nothing
        here executes it."""
        anchor = Path(self.config.data_dir) / \
            sw_platform.firewall_artifact_name(
                "windows" if self._is_windows else None)
        load = build_pfctl_commands(str(anchor))[0]
        return "sudo " + " ".join(load)

    # -- guided setup (DEC-09) --------------------------------------------------
    def _platform_key(self) -> str:
        if self._is_windows:
            return "windows"
        return "macos" if sys.platform == "darwin" else "linux"

    def _read_config_text(self, name: str) -> str:
        dest = self.dir / f"{name}.conf"
        if not dest.exists():
            raise ValueError(f"No imported configuration named {name!r}.")
        return dest.read_text()

    def _parsed(self, name: str) -> dict | None:
        try:
            return parse_config(self._read_config_text(name),
                                require_endpoint=False)
        except (OSError, ValueError):
            return None

    def setup_state(self, config_name: str | None = None) -> dict:
        """The guided VPN Setup flow as a state machine over REAL
        checks: tools → configuration → peer → connect → verify.
        Each step is 'done', 'current' (the one to do now), or
        'todo'. Nothing is inferred: 'verify' is done only when a
        live handshake no older than HANDSHAKE_FRESH_SECONDS is
        read back from `wg show`."""
        tools = self.tools()
        configs = self.configs()
        chosen = None
        if config_name:
            chosen = next((c for c in configs
                           if c["name"] == config_name), None)
        elif configs:
            chosen = configs[0]
        status = self.status()
        steps: list[dict] = []

        if tools["installed"]:
            steps.append({
                "id": "tools", "state": "done",
                "title": "WireGuard tools installed",
                "detail": "wg was found on this machine.",
                "action": None})
        else:
            steps.append({
                "id": "tools", "state": "current",
                "title": "Install the WireGuard tools",
                "detail": "WireGuard tools (wg) are not installed "
                          "on this machine, so no tunnel can run "
                          "yet — and none is simulated.",
                "action": INSTALL_STEPS[self._platform_key()]})

        if chosen:
            steps.append({
                "id": "configuration", "state": "done",
                "title": "Configuration present",
                "detail": f"“{chosen['name']}” is imported and "
                          "stored on this machine.",
                "action": None})
        else:
            steps.append({
                "id": "configuration",
                "state": "current" if tools["installed"] else "todo",
                "title": "Add a configuration",
                "detail": "Import a WireGuard .conf, or generate a "
                          "device-to-device tunnel below to connect "
                          "two of your own machines with no "
                          "subscription and no third party.",
                "action": "Use the import form or the "
                          "device-to-device generator on this page."})

        peer_state, peer_detail = "todo", \
            "Waits for a configuration."
        if chosen:
            parsed = self._parsed(chosen["name"])
            if parsed is None:
                peer_state, peer_detail = "current", \
                    (f"“{chosen['name']}” could not be re-read — "
                     "remove it and import it again.")
            else:
                peer = parsed["peers"][0]
                pubkey = peer.get("publickey", "")
                if pubkey == PUBLIC_KEY_PLACEHOLDER:
                    peer_state, peer_detail = "current", \
                        ("The peer's public key is still the "
                         "placeholder — paste the other machine's "
                         "public key (shown on its VPN page; public "
                         "keys are safe to share) with 'Set peer "
                         "public key' below.")
                elif not pubkey:
                    peer_state, peer_detail = "current", \
                        "The configuration has a peer with no " \
                        "public key."
                elif not peer.get("endpoint"):
                    peer_state = "done"
                    peer_detail = (
                        "Peer key is set. No Endpoint is set: this "
                        "machine can only be found by the peer, so "
                        "start the tunnel on the other machine "
                        "first, or add its Endpoint.")
                else:
                    peer_state = "done"
                    peer_detail = ("Peer key and endpoint are set "
                                   f"({peer['endpoint']}).")
        steps.append({"id": "peer", "state": peer_state,
                      "title": "Peer configured",
                      "detail": peer_detail, "action": None})

        connected = status["state"] == "connected"
        if connected:
            steps.append({
                "id": "connect", "state": "done",
                "title": "Tunnel connected",
                "detail": status["detail"], "action": None})
        else:
            steps.append({
                "id": "connect",
                "state": "current" if peer_state == "done" else "todo",
                "title": "Connect",
                "detail": "Use Connect on the configuration. "
                          "Starting a tunnel needs administrator "
                          "rights: if the system refuses, this page "
                          "shows the exact command to run — "
                          "SentinelWall never runs sudo silently.",
                "action": None})

        fresh_age = None
        for iface in status["interfaces"]:
            for peer in iface.get("peers", []):
                age = peer.get("handshake_age_seconds")
                if age is not None and (fresh_age is None
                                        or age < fresh_age):
                    fresh_age = age
        if fresh_age is not None and fresh_age <= HANDSHAKE_FRESH_SECONDS:
            steps.append({
                "id": "verify", "state": "done",
                "title": "Verified by handshake",
                "detail": f"The newest handshake is {fresh_age} "
                          "seconds old, read back from the live "
                          "interface — the tunnel is proven up, "
                          "not assumed.",
                "action": None})
        elif status["interfaces"]:
            steps.append({
                "id": "verify", "state": "current",
                "title": "Verify the handshake",
                "detail": "An interface is up, but no peer has "
                          "handshaken recently, so the tunnel is "
                          "NOT counted as connected. Check the "
                          "endpoint and that the other side is "
                          "running, then connect again.",
                "action": None})
        else:
            steps.append({
                "id": "verify", "state": "todo",
                "title": "Verify the handshake",
                "detail": "After connecting, this step reads the "
                          "live handshake age back — 'connected' "
                          "is claimed only on that proof.",
                "action": None})

        next_step = next((s["id"] for s in steps
                          if s["state"] != "done"), None)
        return {"steps": steps, "config": chosen["name"] if chosen
                else None, "tunnel_state": status["state"],
                "next_step": next_step,
                "autoconnect": self.autoconnect_settings()}

    # -- auto-connect at login (DEC-09) ---------------------------------------
    def autoconnect_settings(self) -> dict:
        ac = self._meta().get("autoconnect") or {}
        return {"enabled": bool(ac.get("enabled")),
                "config": ac.get("config")}

    def set_autoconnect(self, enabled: bool,
                        config_name: str | None = None) -> dict:
        """Record the auto-connect choice in vpn.json. The agent
        reads it once at startup (agent run mode) and attempts one
        connect; a refusal (admin rights) is audited and the tunnel
        stays down — the setting records intent, never a fake
        success. Off by default."""
        meta = self._meta()
        if enabled:
            if not config_name:
                raise ValueError("Choose which configuration to "
                                 "auto-connect.")
            if config_name not in meta.get("configs", {}):
                raise ValueError("No imported configuration named "
                                 f"{config_name!r}.")
        previous = meta.get("autoconnect") or {}
        meta["autoconnect"] = {
            "enabled": bool(enabled),
            "config": config_name if enabled
            else previous.get("config"),
        }
        self._save_meta(meta)
        self._audit("vpn_autoconnect_set",
                    {"enabled": bool(enabled),
                     "config": meta["autoconnect"]["config"]})
        return self.autoconnect_settings()

    def autoconnect_attempt(self) -> dict:
        """One startup auto-connect attempt (called by the agent).
        Never raises the tunnel by stealth: the attempt and its
        real outcome are audited either way."""
        settings = self.autoconnect_settings()
        if not settings["enabled"]:
            return {"attempted": False,
                    "reason": "Auto-connect is off."}
        if not settings["config"]:
            return {"attempted": False,
                    "reason": "Auto-connect is on but no "
                              "configuration is chosen."}
        if self.interfaces():
            return {"attempted": False,
                    "config": settings["config"],
                    "reason": "A tunnel interface is already up; "
                              "nothing to do."}
        result = self.connect(settings["config"])
        self._audit("vpn_autoconnect_attempt",
                    {"config": settings["config"],
                     "ok": result["ok"],
                     "needs_admin": bool(result.get("needs_admin"))})
        return {"attempted": True, "config": settings["config"],
                **result}

    # -- device-to-device tunnel generator (DEC-09) ---------------------------
    def _device_record(self) -> dict:
        path = Path(self.config.data_dir) / "device.json"
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return {}

    def _lan_ips(self) -> list[str]:
        record = self._device_record()
        try:
            ips = json.loads(record.get("ips") or "[]")
        except (TypeError, json.JSONDecodeError):
            ips = []
        return [ip for ip in ips
                if isinstance(ip, str) and "." in ip
                and not ip.startswith("127.")]

    def _local_label(self) -> str:
        return self._device_record().get("hostname") \
            or "this machine"

    def _local_private_key(self) -> str | None:
        if self.key_path.exists():
            return self.key_path.read_text().strip() or None
        return None

    def _ensure_keypair(self) -> dict:
        """This machine's keypair, generating it if needed.
        Returns {ok, public_key} or {ok: False, reason}."""
        public = self.client_public_key()
        if public and self._local_private_key():
            return {"ok": True, "public_key": public}
        generated = self.generate_keypair()
        if not generated["ok"]:
            return {"ok": False, "reason": generated["reason"]}
        return {"ok": True, "public_key": generated["public_key"]}

    def used_tunnel_addresses(self) -> set[str]:
        """Tunnel addresses already taken by imported configs and
        previously generated pairs — the allocator never reuses
        one."""
        used: set[str] = set()
        for cfg in self.configs():
            for addr in (cfg.get("addresses") or "").split(","):
                addr = addr.strip().split("/")[0].strip()
                if addr:
                    used.add(addr)
        for pair in self._meta().get("peer_pairs", {}).values():
            used.add(pair.get("local_address", ""))
            used.add(pair.get("peer_address", ""))
        used.discard("")
        return used

    def _allocate_tunnel_pair(self) -> tuple[str, str]:
        used = self.used_tunnel_addresses()
        free = [f"{TUNNEL_PREFIX}.{n}" for n in range(1, 255)
                if f"{TUNNEL_PREFIX}.{n}" not in used]
        if len(free) < 2:
            raise ValueError(f"The {TUNNEL_NETWORK} tunnel range "
                             "has no two free addresses left.")
        return free[0], free[1]

    def generate_peer_pair(self, peer_name: str,
                           peer_public_key: str | None = None,
                           peer_endpoint: str | None = None,
                           local_endpoint: str | None = None,
                           listen_port: int = DEFAULT_LISTEN_PORT
                           ) -> dict:
        """Generate a device-to-device tunnel between THIS machine
        and one of the owner's other machines (DEC-09).

        What happens, and what never happens:
        - This machine's keypair is generated locally if needed.
          Its private key goes ONLY into this machine's own stored
          configuration (0600) — it is never returned here.
        - The returned peer_config_text is the hand-off for the
          other machine. It contains this machine's PUBLIC key and
          a placeholder where the other machine's OWN private key
          belongs; that machine fills it in locally with
          complete_peer_config(). No private key crosses.
        - Addresses come from 10.66.0.0/24, allocated against every
          existing configuration (conflict-checked, including a
          warning if this machine's LAN already uses that range).
        - LAN operation works out of the box once both sides run.
          Internet operation needs one side reachable from the
          internet (a public endpoint / router port forwarding) —
          stated in the hand-off text, never faked."""
        peer_label = (peer_name or "").strip()
        if not peer_label:
            raise ValueError("Name the other machine, for example "
                             "'Windows PC' or 'Studio Mac'.")
        name = self._clean_name(f"pair-{peer_label}")
        if (self.dir / f"{name}.conf").exists() \
                or name in self._meta().get("configs", {}):
            raise ValueError(
                f"A tunnel named {name!r} already exists — remove "
                "it first if you want to regenerate the pair.")
        if peer_public_key and not _WG_KEY_RE.match(
                peer_public_key.strip()):
            raise ValueError("That does not look like a WireGuard "
                             "public key (44 characters, ending "
                             "with =). Public keys are safe to "
                             "share — copy it from the other "
                             "machine's VPN page.")
        for endpoint in (peer_endpoint, local_endpoint):
            if endpoint:
                validate_endpoint(endpoint)
        if not 1 <= int(listen_port) <= 65535:
            raise ValueError("Listen port must be between 1 "
                             "and 65535.")
        keys = self._ensure_keypair()
        if not keys["ok"]:
            return {"ok": False, "reason": keys["reason"]}
        local_public = keys["public_key"]
        local_private = self._local_private_key()
        local_addr, peer_addr = self._allocate_tunnel_pair()
        label = self._local_label()
        warnings: list[str] = []
        lan = self._lan_ips()
        if any(ip.startswith(TUNNEL_PREFIX + ".") for ip in lan):
            warnings.append(
                f"This machine's own network address "
                f"({', '.join(lan)}) is inside {TUNNEL_NETWORK} — "
                "the tunnel range may conflict with your local "
                "network. The pair was still generated; if the "
                "tunnel misbehaves, this is the first thing to "
                "check.")
        if local_endpoint is None and lan:
            local_endpoint = f"{lan[0]}:{listen_port}"
        peer_key_line = (peer_public_key or "").strip() \
            or PUBLIC_KEY_PLACEHOLDER
        if peer_key_line == PUBLIC_KEY_PLACEHOLDER:
            warnings.append(
                "The other machine's public key is not filled in "
                "yet, so this side cannot complete a handshake. "
                "Copy it from the other machine's VPN page and use "
                "'Set peer public key' — public keys are safe to "
                "share over any channel.")
        today = time.strftime("%Y-%m-%d")

        local_lines = [
            f"# SentinelWall device-to-device tunnel — this "
            f"machine ({label}).",
            f"# Generated {today}. The private key below is THIS "
            "machine's own,",
            "# generated on this machine; it never leaves it.",
            "[Interface]",
            f"PrivateKey = {local_private}",
            f"Address = {local_addr}/24",
            f"ListenPort = {listen_port}",
            "",
            "[Peer]",
            f"# {peer_label}",
            f"PublicKey = {peer_key_line}",
        ]
        if peer_endpoint:
            local_lines.append(f"Endpoint = {peer_endpoint}")
        local_lines += [f"AllowedIPs = {peer_addr}/32",
                        "PersistentKeepalive = 25", ""]
        local_text = "\n".join(local_lines)
        summary = self._store_config_text(
            name, local_text, require_endpoint=False,
            audit_action="vpn_peer_pair_generated")

        peer_lines = [
            f"# SentinelWall device-to-device tunnel — for "
            f"{peer_label}.",
            f"# Generated by SentinelWall on {label} ({today}).",
            "#",
            "# THIS FILE CONTAINS NO PRIVATE KEY FROM "
            f"{label.upper()}.",
            f"# On {peer_label}: open SentinelWall → VPN → "
            '"Complete a peer',
            "# configuration”, paste this whole text, and "
            "SentinelWall inserts",
            f"# {peer_label}'s OWN private key (generated on "
            "that machine) in",
            "# place of the placeholder below. Never send a "
            "private key",
            "# through chat, email, or this file.",
            "#",
            "# On your home/office network this works as-is once "
            "both sides",
            "# are running. From the internet, one side must be "
            "reachable:",
            "# a public address or a router port-forward to its "
            f"UDP port {listen_port},",
            "# set as the Endpoint below. Without that, an "
            "internet tunnel",
            "# cannot start — SentinelWall does not pretend "
            "otherwise.",
            "[Interface]",
            f"PrivateKey = {PRIVATE_KEY_PLACEHOLDER}",
            f"Address = {peer_addr}/24",
            f"ListenPort = {listen_port}",
            "",
            "[Peer]",
            f"# {label}",
            f"PublicKey = {local_public}",
        ]
        if local_endpoint:
            peer_lines.append(f"Endpoint = {local_endpoint}")
        peer_lines += [f"AllowedIPs = {local_addr}/32",
                       "PersistentKeepalive = 25", ""]
        peer_text = "\n".join(peer_lines)
        peer_path = self.dir / f"{name}.for-peer.txt"
        peer_path.write_text(peer_text)
        os.chmod(peer_path, 0o600)

        meta = self._meta()
        meta.setdefault("peer_pairs", {})[name] = {
            "peer_name": peer_label,
            "local_address": local_addr,
            "peer_address": peer_addr,
            "listen_port": int(listen_port),
            "created_at": time.time(),
            "peer_config_file": peer_path.name,
        }
        self._save_meta(meta)
        return {"ok": True, "name": name, **summary,
                "peer_name": peer_label,
                "local_address": local_addr,
                "peer_address": peer_addr,
                "local_public_key": local_public,
                "peer_public_key_known":
                    peer_key_line != PUBLIC_KEY_PLACEHOLDER,
                "peer_config_text": peer_text,
                "warnings": warnings}

    def peer_config_text(self, name: str) -> str | None:
        """The stored hand-off text for a generated pair (public
        keys + placeholder only — safe to show again)."""
        pair = self._meta().get("peer_pairs", {}).get(name)
        if not pair or not pair.get("peer_config_file"):
            return None
        path = self.dir / pair["peer_config_file"]
        if not path.is_file():
            return None
        return path.read_text()

    def complete_peer_config(self, name: str, text: str) -> dict:
        """Complete a hand-off received from the owner's other
        machine: substitute THIS machine's own private key for the
        placeholder and import the result. A hand-off carrying a
        real (non-placeholder) private key is REFUSED — storing
        another machine's private key is exactly what the DEC-09
        design forbids."""
        if PRIVATE_KEY_PLACEHOLDER not in text:
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.lower().startswith("privatekey"):
                    value = stripped.partition("=")[2].strip()
                    if value:
                        raise ValueError(
                            "This file already contains a private "
                            "key that is not the SentinelWall "
                            "placeholder. SentinelWall will not "
                            "store another machine's private key. "
                            "If this is this machine's OWN "
                            "configuration, use the regular import "
                            "instead.")
            raise ValueError(
                "This text has no SentinelWall placeholder, so it "
                "is not a device-to-device hand-off. Use the "
                "regular import for ordinary configurations.")
        if text.count(PRIVATE_KEY_PLACEHOLDER) != 1:
            raise ValueError("The placeholder appears more than "
                             "once — the hand-off text looks "
                             "damaged; regenerate it on the other "
                             "machine.")
        keys = self._ensure_keypair()
        if not keys["ok"]:
            return {"ok": False, "reason": keys["reason"]}
        completed = text.replace(PRIVATE_KEY_PLACEHOLDER,
                                 self._local_private_key())
        return self._store_config_text(
            name, completed, require_endpoint=False,
            audit_action="vpn_peer_config_completed")

    def set_peer_public_key(self, name: str, public_key: str) -> dict:
        """Fill in (or replace) the peer public key in a stored
        configuration — the completion step when a pair was
        generated before the other machine's key was known."""
        public_key = (public_key or "").strip()
        if not _WG_KEY_RE.match(public_key):
            raise ValueError("That does not look like a WireGuard "
                             "public key (44 characters, ending "
                             "with =).")
        text = self._read_config_text(name)
        lines = text.splitlines()
        in_peer = False
        replaced = False
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("["):
                in_peer = stripped.lower() == "[peer]"
                continue
            if in_peer and stripped.lower().startswith("publickey"):
                lines[i] = f"PublicKey = {public_key}"
                replaced = True
                break
        if not replaced:
            raise ValueError(f"Configuration {name!r} has no peer "
                             "public key line to replace.")
        new_text = "\n".join(lines) + "\n"
        dest = self.dir / f"{name}.conf"
        tmp = dest.with_suffix(".conf.tmp")
        tmp.write_text(new_text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        self._audit("vpn_peer_public_key_set", {"name": name})
        parsed = parse_config(new_text, require_endpoint=False)
        return {"name": name, **config_summary(parsed)}

    # -- full-tunnel mode (DEC-09) ----------------------------------------------
    @staticmethod
    def _rewrite_peer_allowed_ips(text: str, value: str) -> str:
        lines = text.splitlines()
        in_peer = False
        done = False
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("["):
                if stripped.lower() == "[peer]" and not done:
                    in_peer = True
                    peer_header = i
                    continue
                if in_peer:
                    break
            if in_peer and stripped.lower().startswith("allowedips"):
                lines[i] = f"AllowedIPs = {value}"
                done = True
                break
        if not done and in_peer:
            lines.insert(peer_header + 1, f"AllowedIPs = {value}")
        return "\n".join(lines) + "\n"

    def tunnel_mode(self, name: str) -> str:
        """'full' when the configuration routes everything
        (0.0.0.0/0 present in AllowedIPs), else 'split'."""
        parsed = parse_config(self._read_config_text(name),
                              require_endpoint=False)
        allowed = parsed["peers"][0].get("allowedips", "")
        return "full" if "0.0.0.0/0" in allowed else "split"

    def set_tunnel_mode(self, name: str, mode: str) -> dict:
        """Switch a configuration between split-tunnel (its own
        AllowedIPs) and full-tunnel (0.0.0.0/0 + ::/0) — an
        explicit, reversible choice. The split value is recorded
        before the first switch so switching back restores it
        exactly; a configuration that arrived full-tunnel from
        elsewhere is never silently rewritten back."""
        if mode not in ("full", "split"):
            raise ValueError("Mode must be 'full' or 'split'.")
        text = self._read_config_text(name)
        parsed = parse_config(text, require_endpoint=False)
        current = parsed["peers"][0].get("allowedips", "")
        meta = self._meta()
        entry = meta.setdefault("configs", {}).setdefault(name, {})
        if mode == "full":
            if "0.0.0.0/0" in current:
                return {"ok": True, "mode": "full", "changed": False,
                        "allowed_ips": current}
            entry.setdefault("split_allowed_ips", current)
            new_allowed = "0.0.0.0/0, ::/0"
        else:
            if "0.0.0.0/0" not in current:
                return {"ok": True, "mode": "split",
                        "changed": False, "allowed_ips": current}
            saved = entry.get("split_allowed_ips")
            if saved is None:
                raise ValueError(
                    "This configuration is in full-tunnel mode, "
                    "but its original split-tunnel AllowedIPs was "
                    "not recorded (SentinelWall did not switch "
                    "it), so the split value cannot be restored "
                    "automatically. Re-import the configuration "
                    "to reset it.")
            new_allowed = saved
        new_text = self._rewrite_peer_allowed_ips(text, new_allowed)
        dest = self.dir / f"{name}.conf"
        tmp = dest.with_suffix(".conf.tmp")
        tmp.write_text(new_text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        entry["allowed_ips"] = new_allowed
        self._save_meta(meta)
        self._audit("vpn_tunnel_mode_set",
                    {"name": name, "mode": mode})
        return {"ok": True, "mode": mode, "changed": True,
                "allowed_ips": new_allowed}

    # -- peer management + depth (DEC-10) -----------------------------------
    #
    # Benchmark consoles (Tailscale's admin console, WARP) treat
    # peers as first-class objects: who they are, when they were
    # last seen (handshake), how much they moved. DEC-10 adds the
    # same depth here, from the same honest sources: configuration
    # files for membership, `wg show` for liveness and counters.

    STALE_HANDSHAKE_SECONDS = 24 * 3600

    def peers(self, config_name: str) -> list[dict]:
        """Every peer of one configuration: its public key,
        endpoint, allowed IPs (from the stored .conf), joined with
        the LIVE handshake age and transfer counters for that key
        from `wg show` when the interface is up. A peer with no
        live entry gets handshake_age_seconds=None — 'not seen',
        never a guessed time."""
        parsed = self._parsed(config_name)
        if parsed is None:
            return []
        live: dict[str, dict] = {}
        for iface in self.interfaces():
            for peer in iface.get("peers", []):
                live[peer.get("public_key", "")] = {
                    **peer, "interface": iface["name"]}
        out = []
        for peer in parsed["peers"]:
            row = {"public_key": peer.get("publickey", ""),
                   "endpoint": peer.get("endpoint"),
                   "allowed_ips": peer.get("allowedips", ""),
                   "handshake_age_seconds": None,
                   "transfer_received_bytes": None,
                   "transfer_sent_bytes": None,
                   "interface": None}
            seen = live.get(row["public_key"])
            if seen:
                row.update({
                    "handshake_age_seconds":
                        seen.get("handshake_age_seconds"),
                    "transfer_received_bytes":
                        seen.get("transfer_received_bytes"),
                    "transfer_sent_bytes":
                        seen.get("transfer_sent_bytes"),
                    "interface": seen.get("interface")})
            out.append(row)
        return out

    def add_peer(self, config_name: str, public_key: str,
                 allowed_ips: str, endpoint: str = "") -> dict:
        """Append a [Peer] section to a stored configuration.
        The key is validated as a WireGuard public key; the
        endpoint (when given) passes the same injection guard as
        imports. The file keeps its 0600 permissions."""
        public_key = (public_key or "").strip()
        if not _WG_KEY_RE.match(public_key):
            raise ValueError("That is not a WireGuard public key "
                             "(44 characters, base64, ending in =).")
        allowed_ips = (allowed_ips or "").strip()
        if not allowed_ips:
            raise ValueError("Give the peer's AllowedIPs (the "
                             "tunnel addresses it may use).")
        text = self._read_config_text(config_name)
        parsed = parse_config(text, require_endpoint=False)
        if any(p.get("publickey") == public_key
               for p in parsed["peers"]):
            raise ValueError("That peer is already in this "
                             "configuration.")
        if endpoint:
            validate_endpoint(endpoint)
        section = (f"\n[Peer]\nPublicKey = {public_key}\n"
                   f"AllowedIPs = {allowed_ips}\n")
        if endpoint:
            section += f"Endpoint = {endpoint}\n"
        dest = self.dir / f"{config_name}.conf"
        tmp = dest.with_suffix(".conf.tmp")
        tmp.write_text(text.rstrip("\n") + "\n" + section)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        self._audit("vpn_peer_added", {"config": config_name})
        return {"config": config_name,
                "peers": self.peers(config_name)}

    def remove_peer(self, config_name: str, public_key: str) -> dict:
        """Remove one [Peer] section by public key. Refuses to
        remove the configuration's LAST peer — a tunnel with no
        peer is a broken file, and the honest fix is removing
        the whole configuration."""
        text = self._read_config_text(config_name)
        parsed = parse_config(text, require_endpoint=False)
        keys = [p.get("publickey") for p in parsed["peers"]]
        if public_key not in keys:
            raise ValueError("That peer is not in this "
                             "configuration.")
        if len(keys) <= 1:
            raise ValueError("That is the configuration's only "
                             "peer. Remove the whole configuration "
                             "instead — a peerless tunnel file "
                             "would be broken.")
        # Split into sections and drop the matching [Peer] block.
        chunks = re.split(r"(?m)^(?=\[)", text)
        kept = []
        for chunk in chunks:
            if chunk.lstrip().lower().startswith("[peer]") \
                    and public_key in chunk:
                continue
            kept.append(chunk)
        dest = self.dir / f"{config_name}.conf"
        tmp = dest.with_suffix(".conf.tmp")
        tmp.write_text("".join(kept))
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        self._audit("vpn_peer_removed", {"config": config_name})
        return {"config": config_name,
                "peers": self.peers(config_name)}

    def stale_handshake_alerts(self) -> list[dict]:
        """Raise (once, deduplicated) an alert for every peer of
        the auto-connect configuration whose newest handshake is
        older than 24 hours — or which has never handshaken while
        its interface is up. Only runs when auto-connect is on:
        that setting is the owner's statement that this tunnel is
        supposed to be alive. Returns the alerts raised."""
        settings = self.autoconnect_settings()
        raised: list[dict] = []
        if not settings["enabled"] or not settings["config"]:
            return raised
        if self.store is None:
            return raised
        open_titles = {a["title"] for a in self.store.alerts()
                       if a["status"] == "open"}
        for peer in self.peers(settings["config"]):
            age = peer["handshake_age_seconds"]
            stale = age is None or age > self.STALE_HANDSHAKE_SECONDS
            if not stale:
                continue
            short = peer["public_key"][:8]
            title = (f"VPN peer {short}… has not handshaken in "
                     "over 24 hours")
            if title in open_titles:
                continue
            age_txt = ("never (no handshake recorded)"
                       if age is None else
                       f"{age // 3600} hour(s)")
            alert_id = self.store.alert(
                self._device_record().get("device_id", ""),
                "medium", "vpn", title,
                "Auto-connect is on, so this tunnel is expected "
                "to be alive — but this peer's newest handshake "
                f"is {age_txt} old. The other machine may be "
                "off, asleep, or unreachable; the tunnel is not "
                "counted as connected until a fresh handshake "
                "proves it.",
                [f"Configuration: {settings['config']}",
                 f"Peer public key: {short}… (truncated — public "
                 "keys are safe to share)",
                 f"Handshake age: {age_txt}"])
            raised.append({"title": title, "alert_id": alert_id})
        return raised

    def watchdog_tick(self) -> dict:
        """Auto-reconnect watchdog (DEC-10). When auto-connect is
        on and NO tunnel interface is up, attempt the existing
        connect path once and log the attempt in the audit log
        with its real outcome. A privilege refusal stays a
        refusal: it is logged, the tunnel stays down, and the
        watchdog does not retry inside this tick. When an
        interface IS up, the tick only refreshes the stale-peer
        alerts — reconnecting a live interface would be churn."""
        settings = self.autoconnect_settings()
        if not settings["enabled"]:
            return {"attempted": False,
                    "reason": "Auto-connect is off; the watchdog "
                              "only guards an auto-connect tunnel."}
        if self.interfaces():
            raised = self.stale_handshake_alerts()
            return {"attempted": False,
                    "reason": "A tunnel interface is up.",
                    "stale_alerts": len(raised)}
        result = self.connect(settings["config"])
        self._audit("vpn_watchdog_attempt",
                    {"config": settings["config"],
                     "ok": result["ok"],
                     "needs_admin": bool(result.get("needs_admin"))})
        return {"attempted": True, "config": settings["config"],
                **result}

    def handoff_card(self) -> dict:
        """This machine's public hand-off card: everything another
        of the owner's machines needs to peer with this one —
        public key, tunnel address, LAN endpoint hint — and
        NOTHING private. There is no private key in this card by
        construction (the private key is never read here)."""
        keys = self._ensure_keypair()
        if not keys["ok"]:
            return {"ok": False, "reason": keys["reason"]}
        pair_meta = self._meta().get("peer_pairs", {})
        local_address = None
        for pair in pair_meta.values():
            local_address = pair.get("local_address") or local_address
        lan = self._lan_ips()
        card = {
            "ok": True,
            "machine": self._local_label(),
            "public_key": keys["public_key"],
            "tunnel_address": local_address,
            "lan_endpoint": (f"{lan[0]}:{DEFAULT_LISTEN_PORT}"
                             if lan else None),
            "text": "",
        }
        lines = [
            "# SentinelWall UTM — peer hand-off card",
            f"# Machine: {card['machine']}",
            f"PublicKey = {card['public_key']}",
        ]
        if local_address:
            lines.append(f"AllowedIPs = {local_address}/32")
        if card["lan_endpoint"]:
            lines.append(f"Endpoint = {card['lan_endpoint']} "
                         "(same network only)")
        lines.append("# Public keys are safe to share. This card "
                     "contains no private key — private keys are "
                     "generated on, and never leave, their own "
                     "machine.")
        card["text"] = "\n".join(lines) + "\n"
        return card
