# ssh-fixed-exit-kit

Some far sides want to see one stable exit IP: a host-security
allowlist, a cloud console, a jump host that only trusts one
address. A direct SSH connection leaves from a rotating pool,
so the far side sees a different IP every time — and the
allowlist can never be right.

This kit pins SSH at one fixed exit IP by routing the
connection through a fixed proxy exit, and then proves the
far side actually saw that IP: a probe after connect returns
the IP the far side saw, and the verdict is pinned, drifted
or unknown — never assumed. When the proxy exit is down, the
kit falls back to a direct connection instead of failing
closed on a dead proxy.

This repository is only the shell: proxy-URL parsing,
ProxyCommand rendering, ssh-config snippets, exit-IP verdicts,
probe history and fallback decisions. It makes no network
call, opens no tunnel and reads no account. The integrator
wires these pure functions to its own SSH/probe transport and
decides whether and how to connect. No real proxy addresses,
no real IPs, no keys, no accounts, no hostnames — and no
credentials anywhere: a proxy URL carrying userinfo is
refused outright, never rendered, never logged.

## Where the idea comes from

The sibling project `egress-rotation-probe` answers a
different question: it watches a direct connection and
reports that the exit IP rotates. Knowing it rotates is half
the job; the other half is pinning it. Setting up a whole
VPS as a fixed exit (the ownexit approach) provisions a
server to solve a client problem. When a fixed proxy exit
already exists, the client side is enough: one ProxyCommand
line, one probe that proves the far side saw the pinned IP,
and a fallback rule for when the proxy is down.

The shape that actually works, distilled from pinning a real
exit IP:

- **One ProxyCommand line, nothing else.** `nc -X connect`
  through the fixed proxy exit. The rendered command carries
  no credentials and no target — `%h %p` lets ssh fill those
  in, so the same line works for every host behind the proxy.
- **Credentials are refused, not redacted.** A proxy URL
  with `user:pass@` is rejected at parse time. A secret that
  never enters the config can never leak into a log, a
  snippet or a ProxyCommand.
- **The far side's word is the verdict.** `check_exit()`
  compares the IP the far side saw with the pinned IP:
  pinned, drifted, or unknown when the probe produced
  nothing usable. No probe result is ever treated as a pass
  by default.
- **One bad probe is noise, a run of them is a decision.**
  Fallback to direct happens only after N consecutive misses
  (example: 3) — a single flaky probe never flips the route.
- **Stable means every usable probe pinned.** The history
  summary counts pinned, drifted and unknown separately and
  reports the longest pinned run, so a drift anywhere in the
  window breaks the stable flag.
- **The snippet pastes as-is.** `ssh_config_snippet()` emits
  a complete Host block — HostName, Port, User, ProxyCommand
  — ready to append to `~/.ssh/config`, with nothing else to
  fill in.
- **Every config mistake is reported at once.**
  `validate_config()` returns all errors, and duplicate host
  aliases are caught before anything is written.

## Architecture

```
config.example.yaml     pinned IP, proxy URL, hosts (examples only)
src/exitkit.py          pure proxy parsing + rendering + verdicts
                        + history + fallback (stdlib only)
test/test_exitkit.py    unittest tests for every helper
```

Flow: `config.yaml -> validate_config() -> ssh_config_snippet()
-> connect (integrator) -> check_exit() -> probe_history() ->
should_fallback()`.

A proxy URL is `http(s)://host:port` with no userinfo. A host
is `{"alias", "hostname", "port", "user"}`. A probe result is
`{"seen_ip": ...}` or `{"verdict": ...}`. A fallback decision
is `{"fallback", "reason"}`.

## Config

Copy `config.example.yaml` to `config.yaml` and fill in your own
values. All IPs, hosts, ports and names in the example are
examples (the IPs are RFC 5737 documentation addresses).
See the example file for the shape: `pinned_ip`, `proxy_url`,
`fallback_after`, and the `hosts` list (each entry with
`alias`, `hostname`, `port` and `user`).

Run the tests with:

```
python3 -m unittest discover -s test -v
```

## Lessons baked into the interfaces

- `parse_proxy_url()` defaults the port by scheme (80 for
  http, 443 for https) and refuses userinfo, so a config
  that carries a password fails loudly at parse time.
- `redact_url()` masks userinfo to `***` for logging, so even
  a URL that arrived from outside the config never prints a
  credential.
- `build_proxy_command()` returns a verdict dict instead of
  raising, so the caller can log the exact reason a proxy
  URL was refused and keep going.
- `ssh_config_snippet()` validates the alias, hostname, port
  and user before rendering, so a snippet that is emitted is
  always a well-formed Host block.
- `check_exit()` treats an unparseable probe as `unknown`,
  not as a pass or a drift — a probe that produced nothing
  says nothing about the exit IP.
- `probe_history()` accepts both raw probes and pre-computed
  verdicts, so history can be summarised from either the
  probe log or the verdict log without re-deriving anything.
- `should_fallback()` needs the full run of `after` bad
  probes and says how many it saw, so the log shows the
  decision was a run, not a single flake.
- `validate_config()` validates every host through the same
  snippet builder that renders it, so a config that passes
  validation always renders.

## What makes this different

Existing fixed-exit tools provision a server: ownexit turns a
VPS you rent into your own fixed exit IP, set up from your
laptop over SSH. This kit provisions nothing — it is pure
client-side config for a proxy exit that already exists, plus
the probe that proves the far side saw the pinned IP and the
fallback rule for when the proxy is down. It does not replace
a VPS setup tool; it is the other half of the problem: the
client that uses a fixed exit, verifies it, and degrades
gracefully when it fails. And unlike the sibling
`egress-rotation-probe`, which only watches a direct
connection drift, this kit pins the exit and checks the pin.

## License

MIT (see LICENSE)
