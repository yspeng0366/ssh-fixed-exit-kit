"""ssh-fixed-exit-kit — pin SSH at one fixed exit IP through a
proxy, and prove the far side sees it.

The shape this solves: the far side (a host-security allowlist,
a cloud console, a jump host) wants to see one stable exit IP,
but a direct connection leaves from a rotating pool. Routing
SSH through a fixed proxy exit pins the IP — and a probe after
connect proves which IP the far side actually saw, so a drift
is caught instead of assumed away.

This file is only the shell: proxy-URL parsing, ProxyCommand
rendering, ssh-config snippets, exit-IP verdicts, probe
history and fallback decisions. It makes no network call,
opens no tunnel and reads no account. The integrator wires
these pure functions to its own SSH/probe transport and
decides whether and how to connect. No real proxy addresses,
no real IPs, no keys, no accounts, no hostnames, and no
credentials anywhere in the config — a proxy URL carrying
userinfo is refused outright, never logged.
"""

import re
from urllib.parse import urlparse

DEFAULT_SSH_PORT = 22
# How many consecutive failed probes before the client is told
# to fall back to a direct connection.
DEFAULT_FALLBACK_AFTER = 3

_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")
_PROXY_COMMAND_TEMPLATE = (
    "nc -X connect -x {proxy_host}:{proxy_port} %h %p"
)


def parse_proxy_url(url):
    """Parse an HTTP(S) proxy URL into {"scheme", "host",
    "port"}. Returns {"ok": True, ...} or {"ok": False,
    "error": ...}. A URL carrying userinfo (user:pass@) is
    refused: credentials must never live in this config, and
    they must never be rendered into a ProxyCommand."""
    if not isinstance(url, str) or not url.strip():
        return {"ok": False, "error": "proxy url must be a non-empty string"}
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return {"ok": False, "error": "proxy scheme must be http or https"}
    if parsed.username or parsed.password:
        return {"ok": False, "error": "proxy url must not carry credentials"}
    host = parsed.hostname or ""
    if not host or not _HOST_RE.match(host):
        return {"ok": False, "error": "proxy host is missing or invalid"}
    try:
        port = parsed.port
    except ValueError:
        return {"ok": False, "error": "proxy port is invalid"}
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if not 1 <= port <= 65535:
        return {"ok": False, "error": "proxy port must be 1-65535"}
    return {"ok": True, "scheme": parsed.scheme, "host": host, "port": port}


def redact_url(url):
    """Mask the userinfo of a proxy URL for logging. A URL
    without userinfo comes back unchanged; a non-string comes
    back as an empty string, never raised on."""
    if not isinstance(url, str):
        return ""
    parsed = urlparse(url.strip())
    if not parsed.username:
        return url.strip()
    netloc = parsed.hostname or ""
    if parsed.port:
        netloc += ":%d" % parsed.port
    return "%s://***@%s%s" % (
        parsed.scheme or "http", netloc, parsed.path or "")


def build_proxy_command(proxy_url, target_host=None, target_port=None):
    """Render the ProxyCommand that routes one SSH connection
    through the fixed proxy exit. Returns {"ok": True,
    "command": ...} or {"ok": False, "error": ...}. The
    rendered command never contains a credential: a proxy URL
    with userinfo is refused before anything is rendered."""
    parsed = parse_proxy_url(proxy_url)
    if not parsed["ok"]:
        return {"ok": False, "error": parsed["error"]}
    if target_host is not None:
        if not isinstance(target_host, str) or not _HOST_RE.match(target_host):
            return {"ok": False, "error": "target host is invalid"}
    if target_port is not None:
        if (not isinstance(target_port, int) or isinstance(target_port, bool)
                or not 1 <= target_port <= 65535):
            return {"ok": False, "error": "target port must be 1-65535"}
    command = _PROXY_COMMAND_TEMPLATE.format(
        proxy_host=parsed["host"], proxy_port=parsed["port"])
    return {"ok": True, "command": command,
            "proxy": {"host": parsed["host"], "port": parsed["port"]}}


def ssh_config_snippet(alias, hostname, proxy_url, port=None, user=None):
    """Render an ssh_config Host block for one pinned host.
    Returns {"ok": True, "snippet": ...} or {"ok": False,
    "error": ...}. The block carries HostName, Port and the
    ProxyCommand; nothing else is written, so the snippet can
    be pasted into ~/.ssh/config as-is."""
    if not isinstance(alias, str) or not alias.strip() or " " in alias:
        return {"ok": False, "error": "alias must be a non-empty string without spaces"}
    if not isinstance(hostname, str) or not _HOST_RE.match(hostname):
        return {"ok": False, "error": "hostname is invalid"}
    if port is None:
        port = DEFAULT_SSH_PORT
    if (not isinstance(port, int) or isinstance(port, bool)
            or not 1 <= port <= 65535):
        return {"ok": False, "error": "port must be 1-65535"}
    if user is not None and (not isinstance(user, str) or not user.strip() or " " in user):
        return {"ok": False, "error": "user must be a non-empty string without spaces"}
    command = build_proxy_command(proxy_url)
    if not command["ok"]:
        return {"ok": False, "error": command["error"]}
    lines = [
        "Host %s" % alias,
        "    HostName %s" % hostname,
        "    Port %d" % port,
    ]
    if user:
        lines.append("    User %s" % user)
    lines.append("    ProxyCommand %s" % command["command"])
    return {"ok": True, "snippet": "\n".join(lines) + "\n"}


def check_exit(seen_ip, pinned_ip):
    """Verdict for one probe: what IP did the far side see?
    Returns {"verdict": "pinned"|"drifted"|"unknown", ...}.
    pinned: the far side saw exactly the pinned IP. drifted:
    it saw a different, well-formed IP. unknown: the probe
    produced nothing usable (empty, unparseable, or a pinned
    value that is not an IP at all)."""
    if not isinstance(seen_ip, str) or not _IP_RE.match(seen_ip.strip()):
        return {"verdict": "unknown", "seen": seen_ip, "pinned": pinned_ip,
                "reason": "probe returned no usable IP"}
    if not isinstance(pinned_ip, str) or not _IP_RE.match(pinned_ip.strip()):
        return {"verdict": "unknown", "seen": seen_ip.strip(), "pinned": pinned_ip,
                "reason": "pinned value is not an IP"}
    seen = seen_ip.strip()
    pinned = pinned_ip.strip()
    if seen == pinned:
        return {"verdict": "pinned", "seen": seen, "pinned": pinned,
                "reason": "far side saw the pinned IP"}
    return {"verdict": "drifted", "seen": seen, "pinned": pinned,
            "reason": "far side saw %s, not the pinned %s" % (seen, pinned)}


def probe_history(probes, pinned_ip):
    """Summarise a list of probe results (each {"seen_ip": ...}
    or {"verdict": ...}) against the pinned IP. Returns
    {"total", "pinned", "drifted", "unknown", "longest_pinned_run",
    "stable": bool}. stable means every usable probe pinned and
    at least one probe ran — a single drift anywhere breaks it."""
    total = pinned = drifted = unknown = 0
    longest = current = 0
    for probe in probes or []:
        if isinstance(probe, dict) and "verdict" in probe:
            verdict = probe["verdict"]
        elif isinstance(probe, dict):
            verdict = check_exit(probe.get("seen_ip"), pinned_ip)["verdict"]
        else:
            verdict = "unknown"
        total += 1
        if verdict == "pinned":
            pinned += 1
            current += 1
            longest = max(longest, current)
        elif verdict == "drifted":
            drifted += 1
            current = 0
        else:
            unknown += 1
            current = 0
    return {
        "total": total,
        "pinned": pinned,
        "drifted": drifted,
        "unknown": unknown,
        "longest_pinned_run": longest,
        "stable": total > 0 and drifted == 0 and unknown == 0,
    }


def should_fallback(recent_probes, pinned_ip, after=None):
    """Decide whether to fall back to a direct connection.
    Falls back only when the last `after` probes are all
    unusable-or-drifted — one bad probe is noise, a run of
    them means the proxy exit is down. Returns {"fallback":
    bool, "reason": ...}."""
    if after is None:
        after = DEFAULT_FALLBACK_AFTER
    if not isinstance(after, int) or after < 1:
        return {"fallback": False, "reason": "after must be a positive int"}
    probes = list(recent_probes or [])
    if len(probes) < after:
        return {"fallback": False,
                "reason": "only %d probe(s), need %d to decide" % (len(probes), after)}
    tail = probes[-after:]
    bad = 0
    for probe in tail:
        if isinstance(probe, dict) and "verdict" in probe:
            verdict = probe["verdict"]
        elif isinstance(probe, dict):
            verdict = check_exit(probe.get("seen_ip"), pinned_ip)["verdict"]
        else:
            verdict = "unknown"
        if verdict != "pinned":
            bad += 1
    if bad == after:
        return {"fallback": True,
                "reason": "last %d probes all missed the pinned IP" % after}
    return {"fallback": False,
            "reason": "%d of last %d probes pinned" % (after - bad, after)}


def validate_config(config):
    """Validate a whole config dict ({"pinned_ip", "proxy_url",
    "hosts": [...]}). Returns a list of error strings, one per
    problem, so a single run reports every config mistake."""
    errors = []
    if not isinstance(config, dict):
        return ["config must be a mapping"]
    pinned = config.get("pinned_ip")
    if not isinstance(pinned, str) or not _IP_RE.match(pinned or ""):
        errors.append("pinned_ip must be an IPv4 address")
    proxy = parse_proxy_url(config.get("proxy_url"))
    if not proxy["ok"]:
        errors.append("proxy_url: %s" % proxy["error"])
    hosts = config.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        errors.append("hosts must be a non-empty list")
        return errors
    aliases = set()
    for index, host in enumerate(hosts):
        if not isinstance(host, dict):
            errors.append("hosts[%d] must be a mapping" % index)
            continue
        snippet = ssh_config_snippet(
            host.get("alias"), host.get("hostname"),
            config.get("proxy_url"), host.get("port"), host.get("user"))
        if not snippet["ok"]:
            errors.append("hosts[%d] (%s): %s" % (
                index, host.get("alias", "?"), snippet["error"]))
        alias = host.get("alias")
        if isinstance(alias, str):
            if alias in aliases:
                errors.append("duplicate host alias %r" % alias)
            aliases.add(alias)
    return errors
