"""Unit tests for wg-peer-logger.sh using mocked ip, wg, and logger shims."""

import os
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LOGGER_SCRIPT = REPO_ROOT / "wg-peer-logger.sh"


def write_exec(path: Path, body: str):
    path.write_text(body)
    path.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


class TestWgPeerLogger(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.bin_dir = self.root / "bin"
        self.wg_dir = self.root / "wireguard"
        self.bin_dir.mkdir()
        self.wg_dir.mkdir()
        self.log_file = self.root / "syslog.out"
        self.state_file = self.root / "state"
        self.dump_file = self.root / "wg_dump"

        (self.wg_dir / "wg0.conf").write_text(
            "[Interface]\n"
            "Address = 10.200.0.1/24\n"
            "PrivateKey = SERVER_PRIV\n"
            "\n"
            "# laptop\n"
            "[Peer]\n"
            "PublicKey = PUB_LAPTOP_123456\n"
            "AllowedIPs = 10.200.0.2/32\n"
        )

        write_exec(self.bin_dir / "ip", "#!/usr/bin/env bash\nexit 0\n")
        write_exec(
            self.bin_dir / "wg",
            f"#!/usr/bin/env bash\ncat '{self.dump_file}'\n",
        )
        write_exec(
            self.bin_dir / "logger",
            f"#!/usr/bin/env bash\necho \"$*\" >> '{self.log_file}'\n",
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_logger(self, iface="wg0"):
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env['PATH']}"
        env["WG_DIR"] = str(self.wg_dir)
        env["WG_STATE_FILE"] = str(self.state_file)
        return subprocess.run(
            ["bash", str(LOGGER_SCRIPT), iface],
            env=env,
            text=True,
            capture_output=True,
            check=True,
        )

    def test_connect_ip_change_and_disconnect(self):
        now = int(time.time())

        # 1. Peer connects
        self.dump_file.write_text(
            "SPRIV\tSPUB\t51820\toff\n"
            f"PUB_LAPTOP_123456\tPSK\t198.51.100.5:41000\t10.200.0.2/32\t{now - 5}\t1000\t500\t25\n"
        )
        self.run_logger()
        logs = self.log_file.read_text()
        self.assertIn("peer=laptop (10.200.0.2/32) CONNECTED from 198.51.100.5:41000", logs)

        # 2. Same IP, different NAT port -> should NOT spam logs
        self.dump_file.write_text(
            "SPRIV\tSPUB\t51820\toff\n"
            f"PUB_LAPTOP_123456\tPSK\t198.51.100.5:42000\t10.200.0.2/32\t{now - 2}\t1200\t600\t25\n"
        )
        self.run_logger()
        self.assertEqual(len(self.log_file.read_text().splitlines()), 1)

        # 3. IP changes -> logs IP_CHANGED
        self.dump_file.write_text(
            "SPRIV\tSPUB\t51820\toff\n"
            f"PUB_LAPTOP_123456\tPSK\t203.0.113.9:51000\t10.200.0.2/32\t{now - 1}\t2000\t900\t25\n"
        )
        self.run_logger()
        self.assertIn("IP_CHANGED", self.log_file.read_text())

        # 4. Stale handshake (>300s) -> logs DISCONNECTED with session byte deltas
        self.dump_file.write_text(
            "SPRIV\tSPUB\t51820\toff\n"
            f"PUB_LAPTOP_123456\tPSK\t203.0.113.9:51000\t10.200.0.2/32\t{now - 400}\t3500\t1700\t25\n"
        )
        self.run_logger()
        logs = self.log_file.read_text()
        self.assertIn("DISCONNECTED", logs)
        self.assertIn("session_rx=2500B", logs)
        self.assertIn("session_tx=1200B", logs)

    def test_missing_interface_exits_cleanly(self):
        write_exec(self.bin_dir / "ip", "#!/usr/bin/env bash\nexit 1\n")
        res = self.run_logger()
        self.assertEqual(res.returncode, 0)
        self.assertFalse(self.log_file.exists())


if __name__ == "__main__":
    unittest.main()
