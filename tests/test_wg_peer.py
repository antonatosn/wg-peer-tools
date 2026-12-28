"""Comprehensive unit tests for wg-peer CLI."""

import argparse
import importlib.machinery
import importlib.util
import io
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
WG_PEER_PATH = REPO_ROOT / "wg-peer"


def load_wg_peer():
    loader = importlib.machinery.SourceFileLoader("wg_peer", str(WG_PEER_PATH))
    spec = importlib.util.spec_from_loader("wg_peer", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


wg_peer = load_wg_peer()

SAMPLE_WG0 = """[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = SERVER_PRIV_KEY

# laptop
[Peer]
PublicKey = LAPTOP_PUB_KEY
PresharedKey = LAPTOP_PSK_VAL
AllowedIPs = 10.200.0.2/32

# [DISABLED] tablet
# [Peer]
# PublicKey = TABLET_PUB_KEY
# PresharedKey = TABLET_PSK_VAL
# AllowedIPs = 10.200.0.3/32
# PersistentKeepalive = 25
"""


def fake_run_factory(live_dump=None):
    counter = {"k": 0, "p": 0}
    synced = []

    def fake_run(cmd, input_text=None, check=True):
        if cmd == ["wg", "genkey"]:
            counter["k"] += 1
            return subprocess.CompletedProcess(cmd, 0, stdout=f"PRIV_KEY_{counter['k']}\n", stderr="")
        if cmd == ["wg", "pubkey"]:
            priv = (input_text or "").strip()
            return subprocess.CompletedProcess(cmd, 0, stdout=f"PUB_OF_{priv}\n", stderr="")
        if cmd == ["wg", "genpsk"]:
            counter["p"] += 1
            return subprocess.CompletedProcess(cmd, 0, stdout=f"PSK_{counter['p']}\n", stderr="")
        if cmd[:2] == ["wg-quick", "strip"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="[Interface]\nListenPort = 51820\n", stderr="")
        if cmd[:2] == ["wg", "syncconf"]:
            synced.append((cmd, input_text))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[:2] == ["wg", "show"]:
            if live_dump is None:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout=live_dump, stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    return fake_run, synced


class TestWgPeer(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.wg_dir = Path(self.tmpdir.name)
        self.wg0 = self.wg_dir / "wg0.conf"
        self.wg0.write_text(SAMPLE_WG0)
        self.cfg_file = self.wg_dir / "wg-peer.conf"
        self.cfg_file.write_text(
            "# comment\n"
            "IFACE=wg0\n"
            "ENDPOINT=vpn.example.com:51820\n"
            "CLIENT_ALLOWED_IPS=0.0.0.0/0\n"
            "CLIENT_DNS=1.1.1.1\n"
            "PERSISTENT_KEEPALIVE=25\n"
        )
        self.orig_wg_dir = wg_peer.WG_DIR
        self.orig_cfg = wg_peer.CONFIG_FILE
        wg_peer.WG_DIR = self.wg_dir
        wg_peer.CONFIG_FILE = self.cfg_file

    def tearDown(self):
        wg_peer.WG_DIR = self.orig_wg_dir
        wg_peer.CONFIG_FILE = self.orig_cfg
        self.tmpdir.cleanup()

    def test_load_settings_file_and_env_override(self):
        with mock.patch.dict(
            os.environ,
            {
                "WG_ENDPOINT": "override.example.com:51821",
                "WG_CLIENT_DNS": "9.9.9.9",
                "WG_IFACE": "wg1",
            },
            clear=False,
        ):
            cfg = wg_peer.load_settings()
        self.assertEqual(cfg["ENDPOINT"], "override.example.com:51821")
        self.assertEqual(cfg["CLIENT_DNS"], "9.9.9.9")
        self.assertEqual(cfg["IFACE"], "wg1")
        self.assertEqual(cfg["PERSISTENT_KEEPALIVE"], "25")

    def test_parse_and_render_roundtrip(self):
        iface_lines, peers = wg_peer.parse_wg_conf(self.wg0)
        self.assertEqual(len(peers), 2)
        self.assertEqual(peers[0]["name"], "laptop")
        self.assertFalse(peers[0]["disabled"])
        self.assertEqual(peers[1]["name"], "tablet")
        self.assertTrue(peers[1]["disabled"])
        self.assertEqual(peers[1]["extra"], ["PersistentKeepalive = 25"])

        rendered = wg_peer.render_wg_conf(iface_lines, peers)
        self.wg0.write_text(rendered)
        _, peers2 = wg_peer.parse_wg_conf(self.wg0)
        self.assertEqual(peers, peers2)

    def test_parse_missing_conf_exits(self):
        with self.assertRaises(SystemExit):
            wg_peer.parse_wg_conf(self.wg_dir / "missing.conf")

    def test_parse_unnamed_peer_and_extra_fields(self):
        p = self.wg_dir / "unnamed.conf"
        p.write_text(
            "[Interface]\n"
            "# custom header comment\n"
            "Address = fd00::1/64, 10.10.0.1/24\n"
            "PrivateKey = PKEY\n"
            "\n"
            "[Peer]\n"
            "PublicKey = ABCDEFGHIJ123456\n"
            "AllowedIPs = 10.10.0.2/32, invalid_cidr\n"
            "PersistentKeepalive = 15\n"
        )
        iface, peers = wg_peer.parse_wg_conf(p)
        self.assertEqual(peers[0]["name"], "ABCDEFGH")
        self.assertEqual(peers[0]["extra"], ["PersistentKeepalive = 15"])
        fake_run, _ = fake_run_factory()
        with mock.patch.object(wg_peer, "run", side_effect=fake_run):
            server_ip, subnet, port, pub = wg_peer.parse_interface_meta(iface)
        self.assertEqual(str(server_ip), "10.10.0.1")
        self.assertEqual(str(subnet), "10.10.0.0/24")
        self.assertEqual(port, "51820")
        self.assertEqual(pub, "PUB_OF_PKEY")

    def test_parse_interface_meta_errors(self):
        with self.assertRaises(SystemExit):
            wg_peer.parse_interface_meta(["[Interface]", "PrivateKey = X"])
        with self.assertRaises(SystemExit):
            wg_peer.parse_interface_meta(["[Interface]", "Address = 10.0.0.1/24"])

    def test_allocate_ip_auto_and_errors(self):
        _, peers = wg_peer.parse_wg_conf(self.wg0)
        import ipaddress

        server_ip = ipaddress.IPv4Address("10.200.0.1")
        subnet = ipaddress.IPv4Network("10.200.0.0/24")
        # .1 is server, .2 is active laptop, .3 is disabled tablet -> next free is .4
        self.assertEqual(str(wg_peer.allocate_ip(server_ip, subnet, peers)), "10.200.0.4")
        self.assertEqual(str(wg_peer.allocate_ip(server_ip, subnet, peers, "10.200.0.50")), "10.200.0.50")

        # Duplicate with disabled peer must fail
        with self.assertRaises(SystemExit):
            wg_peer.allocate_ip(server_ip, subnet, peers, "10.200.0.3")
        # Outside subnet must fail
        with self.assertRaises(SystemExit):
            wg_peer.allocate_ip(server_ip, subnet, peers, "192.168.1.5")
        # Exhausted /30 subnet must fail
        tiny = ipaddress.IPv4Network("10.200.0.0/30")
        with self.assertRaises(SystemExit):
            wg_peer.allocate_ip(server_ip, tiny, peers)

    def test_resolve_endpoint(self):
        self.assertEqual(wg_peer.resolve_endpoint("host.example.com", {}, "51820"), "host.example.com:51820")
        self.assertEqual(wg_peer.resolve_endpoint(None, {"ENDPOINT": "a.example.com:9999"}, "51820"), "a.example.com:9999")
        with self.assertRaises(SystemExit):
            wg_peer.resolve_endpoint(None, {}, "51820")

    def test_validate_name(self):
        wg_peer.validate_name("my-device_01.home", "wg0")
        for bad in ("wg0", "wg-peer", "../escape", "bad name", ""):
            with self.assertRaises(SystemExit):
                wg_peer.validate_name(bad, "wg0")

    def test_full_lifecycle_add_disconnect_enable_revoke_delete_list_qr(self):
        now = int(time.time())
        live_dump = (
            "SERVER_PRIV\tSERVER_PUB\t51820\toff\n"
            f"LAPTOP_PUB_KEY\tPSK\t198.51.100.10:50000\t10.200.0.2/32\t{now - 10}\t100\t200\t25\n"
        )
        fake_run, synced = fake_run_factory(live_dump=live_dump)
        cfg = wg_peer.load_settings()

        with mock.patch.object(wg_peer, "run", side_effect=fake_run), mock.patch.object(
            wg_peer, "show_qr"
        ) as mock_qr:
            # 1. list
            buf = io.StringIO()
            with redirect_stdout(buf):
                wg_peer.cmd_list(argparse.Namespace(iface=None), cfg)
            out = buf.getvalue()
            self.assertIn("laptop", out)
            self.assertIn("online", out)
            self.assertIn("disabled", out)

            # 2. add phone (auto IP -> 10.200.0.4)
            buf = io.StringIO()
            with redirect_stdout(buf):
                wg_peer.cmd_add(
                    argparse.Namespace(iface=None, name="phone", ip=None, endpoint=None, no_qr=False),
                    cfg,
                )
            self.assertIn("10.200.0.4/32", buf.getvalue())
            mock_qr.assert_called_once()
            phone_conf = self.wg_dir / "phone.conf"
            self.assertTrue(phone_conf.exists())
            self.assertEqual(stat.S_IMODE(phone_conf.stat().st_mode), 0o600)
            text = phone_conf.read_text()
            self.assertIn("DNS = 1.1.1.1", text)
            self.assertIn("Endpoint = vpn.example.com:51820", text)
            self.assertIn("PresharedKey = PSK_1", text)

            # Duplicate add must fail
            with self.assertRaises(SystemExit):
                wg_peer.cmd_add(
                    argparse.Namespace(iface=None, name="phone", ip=None, endpoint=None, no_qr=True),
                    cfg,
                )

            # 3. disconnect phone (and idempotent second disconnect)
            wg_peer.cmd_disconnect(argparse.Namespace(iface=None, name="phone"), cfg)
            _, peers = wg_peer.parse_wg_conf(self.wg0)
            self.assertTrue(wg_peer.find_peer(peers, "phone")["disabled"])
            wg_peer.cmd_disconnect(argparse.Namespace(iface=None, name="phone"), cfg)

            # 4. enable phone (and idempotent second enable)
            wg_peer.cmd_enable(argparse.Namespace(iface=None, name="phone"), cfg)
            _, peers = wg_peer.parse_wg_conf(self.wg0)
            self.assertFalse(wg_peer.find_peer(peers, "phone")["disabled"])
            wg_peer.cmd_enable(argparse.Namespace(iface=None, name="phone"), cfg)

            # 5. revoke phone (keeps IP 10.200.0.4, rotates key + PSK)
            wg_peer.cmd_revoke(
                argparse.Namespace(iface=None, name="phone", endpoint=None, no_qr=True),
                cfg,
            )
            _, peers = wg_peer.parse_wg_conf(self.wg0)
            phone_peer = wg_peer.find_peer(peers, "phone")
            self.assertEqual(phone_peer["allowed_ips"], "10.200.0.4/32")
            self.assertEqual(phone_peer["psk"], "PSK_2")
            self.assertIn("PresharedKey = PSK_2", phone_conf.read_text())

            # 6. qr command
            wg_peer.cmd_qr(argparse.Namespace(iface=None, name="phone"), cfg)
            self.assertEqual(mock_qr.call_count, 2)

            # 7. delete phone
            wg_peer.cmd_delete(argparse.Namespace(iface=None, name="phone"), cfg)
            self.assertFalse(phone_conf.exists())
            _, peers = wg_peer.parse_wg_conf(self.wg0)
            self.assertEqual([p["name"] for p in peers], ["laptop", "tablet"])

            # Deleting non-existent fails
            with self.assertRaises(SystemExit):
                wg_peer.cmd_delete(argparse.Namespace(iface=None, name="ghost"), cfg)
            with self.assertRaises(SystemExit):
                wg_peer.find_peer(peers, "ghost")

            self.assertGreaterEqual(len(synced), 5)

    def test_show_qr_missing_and_invocation(self):
        with self.assertRaises(SystemExit):
            wg_peer.show_qr(self.wg_dir / "nonexistent.conf")
        sample = self.wg_dir / "sample.conf"
        sample.write_text("[Interface]\n")
        with mock.patch("subprocess.run") as mrun:
            wg_peer.show_qr(sample)
            mrun.assert_called_once_with(["qrencode", "-t", "ansiutf8", "-r", str(sample)], check=True)

    def test_main_requires_root_and_dispatches(self):
        with mock.patch("os.geteuid", return_value=1000):
            with self.assertRaises(SystemExit):
                wg_peer.main()

        fake_run, _ = fake_run_factory(live_dump=None)
        with mock.patch("os.geteuid", return_value=0), mock.patch.object(
            sys, "argv", ["wg-peer", "list"]
        ), mock.patch.object(wg_peer, "run", side_effect=fake_run):
            buf = io.StringIO()
            with redirect_stdout(buf):
                wg_peer.main()
            self.assertIn("laptop", buf.getvalue())
            self.assertIn("offline", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
