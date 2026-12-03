"""Tests for ssh-fixed-exit-kit (stdlib unittest only)."""

import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from exitkit import (  # noqa: E402
    build_proxy_command,
    check_exit,
    parse_proxy_url,
    probe_history,
    redact_url,
    should_fallback,
    ssh_config_snippet,
    validate_config,
)

EXAMPLE_PROXY = "http://proxy.example.net:8080"
EXAMPLE_PINNED = "203.0.113.10"


class TestParseProxyUrl(unittest.TestCase):
    def test_http(self):
        result = parse_proxy_url("http://proxy.example.net:8080")
        self.assertEqual(result, {"ok": True, "scheme": "http",
                                  "host": "proxy.example.net", "port": 8080})

    def test_https_default_port(self):
        result = parse_proxy_url("https://proxy.example.net")
        self.assertEqual(result["port"], 443)
        self.assertEqual(result["scheme"], "https")

    def test_http_default_port(self):
        self.assertEqual(parse_proxy_url("http://proxy.example.net")["port"], 80)

    def test_rejects_credentials(self):
        result = parse_proxy_url("http://user:secret@proxy.example.net:8080")
        self.assertFalse(result["ok"])
        self.assertIn("credentials", result["error"])

    def test_rejects_bad_scheme(self):
        self.assertFalse(parse_proxy_url("socks5://proxy.example.net:1080")["ok"])
        self.assertFalse(parse_proxy_url("proxy.example.net:8080")["ok"])

    def test_rejects_bad_port(self):
        self.assertFalse(parse_proxy_url("http://proxy.example.net:99999")["ok"])
        self.assertFalse(parse_proxy_url("http://proxy.example.net:abc")["ok"])

    def test_rejects_empty(self):
        for bad in ["", "   ", None, 42]:
            self.assertFalse(parse_proxy_url(bad)["ok"], bad)


class TestRedactUrl(unittest.TestCase):
    def test_masks_userinfo(self):
        self.assertEqual(redact_url("http://user:secret@proxy.example.net:8080"),
                         "http://***@proxy.example.net:8080")

    def test_unchanged_without_userinfo(self):
        self.assertEqual(redact_url(EXAMPLE_PROXY), EXAMPLE_PROXY)

    def test_non_string(self):
        self.assertEqual(redact_url(None), "")


class TestBuildProxyCommand(unittest.TestCase):
    def test_renders_nc(self):
        result = build_proxy_command(EXAMPLE_PROXY)
        self.assertTrue(result["ok"])
        self.assertEqual(result["command"],
                         "nc -X connect -x proxy.example.net:8080 %h %p")
        self.assertNotIn("secret", result["command"])

    def test_refuses_credential_url(self):
        result = build_proxy_command("http://user:secret@proxy.example.net:8080")
        self.assertFalse(result["ok"])

    def test_bad_target(self):
        self.assertFalse(build_proxy_command(EXAMPLE_PROXY, target_host="bad host")["ok"])
        self.assertFalse(build_proxy_command(EXAMPLE_PROXY, target_port=0)["ok"])
        self.assertFalse(build_proxy_command(EXAMPLE_PROXY, target_port=70000)["ok"])
        self.assertTrue(build_proxy_command(EXAMPLE_PROXY, "host.example.net", 2222)["ok"])


class TestSshConfigSnippet(unittest.TestCase):
    def test_full_snippet(self):
        result = ssh_config_snippet("example-remote", "remote.example.net",
                                    EXAMPLE_PROXY, port=2222, user="example-user")
        self.assertTrue(result["ok"])
        self.assertEqual(result["snippet"],
                         "Host example-remote\n"
                         "    HostName remote.example.net\n"
                         "    Port 2222\n"
                         "    User example-user\n"
                         "    ProxyCommand nc -X connect -x proxy.example.net:8080 %h %p\n")

    def test_defaults(self):
        result = ssh_config_snippet("example-remote", "remote.example.net", EXAMPLE_PROXY)
        self.assertTrue(result["ok"])
        self.assertIn("    Port 22\n", result["snippet"])
        self.assertNotIn("User", result["snippet"])

    def test_bad_alias(self):
        self.assertFalse(ssh_config_snippet("has space", "h.example.net", EXAMPLE_PROXY)["ok"])
        self.assertFalse(ssh_config_snippet("", "h.example.net", EXAMPLE_PROXY)["ok"])

    def test_bad_hostname_port_user(self):
        self.assertFalse(ssh_config_snippet("a", "bad host", EXAMPLE_PROXY)["ok"])
        self.assertFalse(ssh_config_snippet("a", "h.example.net", EXAMPLE_PROXY, port=0)["ok"])
        self.assertFalse(ssh_config_snippet("a", "h.example.net", EXAMPLE_PROXY, user="has space")["ok"])


class TestCheckExit(unittest.TestCase):
    def test_pinned(self):
        result = check_exit("203.0.113.10", EXAMPLE_PINNED)
        self.assertEqual(result["verdict"], "pinned")

    def test_drifted(self):
        result = check_exit("198.51.100.7", EXAMPLE_PINNED)
        self.assertEqual(result["verdict"], "drifted")
        self.assertIn("198.51.100.7", result["reason"])

    def test_unknown(self):
        self.assertEqual(check_exit("", EXAMPLE_PINNED)["verdict"], "unknown")
        self.assertEqual(check_exit(None, EXAMPLE_PINNED)["verdict"], "unknown")
        self.assertEqual(check_exit("not-an-ip", EXAMPLE_PINNED)["verdict"], "unknown")
        self.assertEqual(check_exit("203.0.113.10", "not-an-ip")["verdict"], "unknown")

    def test_whitespace_tolerated(self):
        self.assertEqual(check_exit(" 203.0.113.10 ", EXAMPLE_PINNED)["verdict"], "pinned")


class TestProbeHistory(unittest.TestCase):
    def test_all_pinned_stable(self):
        result = probe_history([{"seen_ip": EXAMPLE_PINNED}] * 5, EXAMPLE_PINNED)
        self.assertEqual(result, {"total": 5, "pinned": 5, "drifted": 0,
                                  "unknown": 0, "longest_pinned_run": 5,
                                  "stable": True})

    def test_one_drift_breaks_stable(self):
        probes = [{"seen_ip": EXAMPLE_PINNED}, {"seen_ip": "198.51.100.7"},
                  {"seen_ip": EXAMPLE_PINNED}]
        result = probe_history(probes, EXAMPLE_PINNED)
        self.assertEqual(result["drifted"], 1)
        self.assertFalse(result["stable"])
        self.assertEqual(result["longest_pinned_run"], 1)

    def test_verdict_dicts_accepted(self):
        probes = [{"verdict": "pinned"}, {"verdict": "unknown"}]
        result = probe_history(probes, EXAMPLE_PINNED)
        self.assertEqual(result["unknown"], 1)
        self.assertFalse(result["stable"])

    def test_empty_not_stable(self):
        result = probe_history([], EXAMPLE_PINNED)
        self.assertEqual(result["total"], 0)
        self.assertFalse(result["stable"])

    def test_longest_run(self):
        probes = [{"seen_ip": EXAMPLE_PINNED}] * 2 + \
                 [{"seen_ip": "198.51.100.7"}] + \
                 [{"seen_ip": EXAMPLE_PINNED}] * 3
        self.assertEqual(probe_history(probes, EXAMPLE_PINNED)["longest_pinned_run"], 3)


class TestShouldFallback(unittest.TestCase):
    def test_falls_back_after_run(self):
        probes = [{"seen_ip": "198.51.100.7"}] * 3
        result = should_fallback(probes, EXAMPLE_PINNED)
        self.assertTrue(result["fallback"])

    def test_one_bad_probe_is_noise(self):
        probes = [{"seen_ip": EXAMPLE_PINNED}, {"seen_ip": EXAMPLE_PINNED},
                  {"seen_ip": "198.51.100.7"}]
        self.assertFalse(should_fallback(probes, EXAMPLE_PINNED)["fallback"])

    def test_too_few_probes(self):
        result = should_fallback([{"seen_ip": "198.51.100.7"}], EXAMPLE_PINNED)
        self.assertFalse(result["fallback"])
        self.assertIn("need 3", result["reason"])

    def test_custom_threshold(self):
        probes = [{"seen_ip": "198.51.100.7"}] * 2
        self.assertTrue(should_fallback(probes, EXAMPLE_PINNED, after=2)["fallback"])
        self.assertFalse(should_fallback(probes, EXAMPLE_PINNED, after=3)["fallback"])

    def test_bad_threshold(self):
        self.assertFalse(should_fallback([], EXAMPLE_PINNED, after=0)["fallback"])


class TestValidateConfig(unittest.TestCase):
    def good_config(self):
        return {"pinned_ip": EXAMPLE_PINNED,
                "proxy_url": EXAMPLE_PROXY,
                "hosts": [{"alias": "example-remote",
                           "hostname": "remote.example.net",
                           "port": 2222, "user": "example-user"}]}

    def test_good(self):
        self.assertEqual(validate_config(self.good_config()), [])

    def test_bad_pinned_ip(self):
        config = self.good_config()
        config["pinned_ip"] = "not-an-ip"
        self.assertTrue(validate_config(config))

    def test_credential_proxy_refused(self):
        config = self.good_config()
        config["proxy_url"] = "http://user:secret@proxy.example.net:8080"
        errors = validate_config(config)
        self.assertTrue(any("credentials" in e for e in errors))

    def test_duplicate_alias(self):
        config = self.good_config()
        config["hosts"].append({"alias": "example-remote",
                                "hostname": "other.example.net"})
        errors = validate_config(config)
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_empty_hosts(self):
        config = self.good_config()
        config["hosts"] = []
        self.assertTrue(validate_config(config))

    def test_not_a_mapping(self):
        self.assertEqual(validate_config("nope"), ["config must be a mapping"])


if __name__ == "__main__":
    unittest.main()
