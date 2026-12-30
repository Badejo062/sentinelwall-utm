"""Per-device policies and the (scoped) natural-language policy compiler.

Honest scope (build plan §5, differentiator #6): the compiler understands a
constrained grammar —

    block <domain> [on this mac|on this device|on <device-name>]
    allow <domain> ...
    block ip <a.b.c.d> ...

— and compiles each rule into (a) DNS sinkhole entries and (b) pf table
entries. Anything it cannot parse, it REFUSES. It never guesses a rule
into existence.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)


@dataclass
class PolicyRule:
    action: str            # "block" | "allow"
    target_type: str       # "domain" | "ip"
    target: str            # domain name or IPv4 address
    device: str = "this"   # device selector ("this" = the enrolled device)
    source: str = "console"  # where the rule came from

    def validate(self) -> None:
        if self.action not in ("block", "allow"):
            raise ValueError(f"unknown action: {self.action}")
        if self.target_type == "domain":
            if not DOMAIN_RE.match(self.target.lower()):
                raise ValueError(f"not a valid domain: {self.target}")
        elif self.target_type == "ip":
            ipaddress.IPv4Address(self.target)  # raises on invalid
        else:
            raise ValueError(f"unknown target type: {self.target_type}")


@dataclass
class PolicySet:
    device_id: str
    rules: list[PolicyRule] = field(default_factory=list)

    def blocked_domains(self) -> set[str]:
        return {r.target.lower() for r in self.rules
                if r.action == "block" and r.target_type == "domain"}

    def allowed_domains(self) -> set[str]:
        return {r.target.lower() for r in self.rules
                if r.action == "allow" and r.target_type == "domain"}

    def blocked_ips(self) -> set[str]:
        return {r.target for r in self.rules
                if r.action == "block" and r.target_type == "ip"}

    def to_dns_entries(self) -> set[str]:
        """Domains the DNS sinkhole must sinkhole for this device."""
        return self.blocked_domains() - self.allowed_domains()

    def to_pf_table_entries(self) -> set[str]:
        """Entries for the pf block table (IPs directly; domains are
        resolved by pf at load time, which pf supports natively)."""
        return self.blocked_ips() | self.to_dns_entries()

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(
            {"device_id": self.device_id,
             "rules": [asdict(r) for r in self.rules]}, indent=2))

    @classmethod
    def load(cls, path: Path, device_id: str) -> "PolicySet":
        path = Path(path)
        if not path.exists():
            return cls(device_id=device_id)
        try:
            data = json.loads(path.read_text())
            rules = [PolicyRule(**r) for r in data.get("rules", [])]
            return cls(device_id=data.get("device_id", device_id),
                       rules=rules)
        except (OSError, ValueError, TypeError, KeyError,
                AttributeError):
            # A corrupt policies.json used to crash the agent at
            # startup (and the console's policy page with it).
            # Move the damaged file aside — preserved, never
            # deleted — and start from the empty set; the next
            # save rewrites a clean file (DEC-09 hardening).
            aside = path.with_name(
                f"{path.name}.corrupt-{int(time.time())}")
            try:
                path.replace(aside)
            except OSError:
                pass
            return cls(device_id=device_id)


class PolicyParseError(ValueError):
    pass


_RULE_RE = re.compile(
    r"^\s*(block|allow)\s+(?:ip\s+)?(\S+?)(?:\s+on\s+(.+?))?\s*\.?\s*$",
    re.IGNORECASE,
)


def parse_natural_rule(text: str) -> PolicyRule:
    """Compile one plain-language rule. Raises PolicyParseError on
    anything outside the constrained grammar — by design."""
    m = _RULE_RE.match(text or "")
    if not m:
        raise PolicyParseError(
            "I can only apply rules in the form: "
            "'block <domain>', 'allow <domain>', or 'block ip <address>'.")
    action, target, device = m.group(1).lower(), m.group(2).lower(), m.group(3)
    is_ip_text = bool(re.search(r"\bip\b", text, re.IGNORECASE))
    try:
        ipaddress.IPv4Address(target)
        target_type = "ip"
    except ValueError:
        target_type = "domain"
        if is_ip_text:
            raise PolicyParseError(f"'{target}' is not a valid IP address.")
    if target_type == "domain" and not DOMAIN_RE.match(target):
        raise PolicyParseError(f"'{target}' is not a valid domain name.")
    device_sel = "this"
    if device:
        d = device.strip().lower()
        if d in ("this mac", "this device", "this machine", "this computer"):
            device_sel = "this"
        else:
            device_sel = d
    rule = PolicyRule(action=action, target_type=target_type,
                      target=target, device=device_sel, source="natural")
    rule.validate()
    return rule
