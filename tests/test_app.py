import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as wol_app  # noqa: E402

MAC = "AA:BB:CC:DD:EE:01"


class WolAppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "devices.json")
        self.db_patch = mock.patch.object(wol_app, "DB_PATH", self.db_path)
        self.db_patch.start()
        wol_app.app.config.update(TESTING=True)
        self.client = wol_app.app.test_client()

    def tearDown(self):
        self.db_patch.stop()
        self.tmpdir.cleanup()

    def test_add_edit_delete_device(self):
        res = self.client.post(
            "/add", json={"name": "主力机", "mac": "aa-bb-cc-dd-ee-01", "ip": "192.168.1.50"}
        )
        self.assertEqual(res.status_code, 200)
        with open(self.db_path, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data[MAC], {"name": "主力机", "ip": "192.168.1.50"})

        res = self.client.put(f"/device/{MAC}", json={"name": "书房主机", "ip": ""})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["device"], {"name": "书房主机", "ip": ""})

        page = self.client.get("/")
        self.assertIn("书房主机", page.get_data(as_text=True))

        res = self.client.delete(f"/device/{MAC}")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.client.delete(f"/device/{MAC}").status_code, 404)
        self.assertEqual(wol_app.load_devices(), {})

    def test_validation(self):
        self.assertEqual(self.client.post("/add", json={"name": "x", "mac": "bad"}).status_code, 400)
        self.assertEqual(self.client.post("/add", json={"name": "", "mac": MAC}).status_code, 400)
        self.assertEqual(
            self.client.post("/add", json={"name": "x", "mac": MAC, "ip": "999.1.1.1"}).status_code, 400
        )
        self.assertEqual(self.client.put(f"/device/{MAC}", json={"name": "x"}).status_code, 404)
        self.assertEqual(
            self.client.post(f"/wake/{MAC}", json={"port": "abc"}).status_code, 400
        )
        self.assertEqual(
            self.client.post(f"/wake/{MAC}", json={"broadcast": "bad"}).status_code, 400
        )

    def test_legacy_devices_file(self):
        with open(self.db_path, "w", encoding="utf-8") as f:
            json.dump({"aa-bb-cc-dd-ee-ff": "旧设备"}, f, ensure_ascii=False)
        devices = wol_app.load_devices()
        self.assertEqual(devices["AA:BB:CC:DD:EE:FF"], {"name": "旧设备", "ip": ""})

    def test_build_magic_packet(self):
        packet = wol_app.build_magic_packet(MAC)
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:], bytes.fromhex(MAC.replace(":", "")) * 16)

    def test_parse_proc_arp(self):
        text = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        eth0\n"
            "192.168.1.2      0x1         0x0         aa:bb:cc:dd:ee:02     *        eth0\n"
            "192.168.1.3      0x1         0x2         00:00:00:00:00:00     *        eth0\n"
        )
        table = wol_app.parse_proc_arp(text)
        self.assertEqual(table, {"192.168.1.1": "00:11:22:33:44:55"})

    def test_parse_arp_output(self):
        linux = "? (192.168.1.1) at 00:11:22:33:44:55 [ether] on eth0\n"
        windows = (
            "接口: 192.168.1.5 --- 0x5\n"
            "  Internet 地址         物理地址              类型\n"
            "  192.168.1.1          00-11-22-33-44-55     动态\n"
            "  192.168.1.255        ff-ff-ff-ff-ff-ff     静态\n"
        )
        self.assertEqual(wol_app.parse_arp_output(linux), {"192.168.1.1": "00:11:22:33:44:55"})
        self.assertEqual(wol_app.parse_arp_output(windows), {"192.168.1.1": "00:11:22:33:44:55"})

    def test_scan_validation_and_filtering(self):
        self.assertEqual(self.client.get("/scan?cidr=bad").status_code, 400)
        self.assertEqual(self.client.get("/scan?cidr=10.0.0.0/8").status_code, 400)

        with mock.patch.object(wol_app, "ping_sweep") as ping_sweep, mock.patch.object(
            wol_app,
            "read_arp_table",
            return_value={"192.168.1.1": "00:11:22:33:44:55", "192.168.1.99": "00:11:22:33:44:99"},
        ), mock.patch.object(wol_app.time, "sleep"):
            res = self.client.get("/scan?cidr=192.168.1.0/30")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json(), [{"ip": "192.168.1.1", "mac": "00:11:22:33:44:55"}])
        scanned_hosts = ping_sweep.call_args[0][0]
        self.assertEqual(scanned_hosts, ["192.168.1.1", "192.168.1.2"])

    def test_wake_targets_broadcast_and_unicast(self):
        self.client.post("/add", json={"name": "主力机", "mac": MAC, "ip": "192.168.1.50"})
        captured = {}

        def fake_send(packet, targets, port, interface=""):
            captured.update(packet=packet, targets=targets, port=port, interface=interface)
            return [{"target": t, "port": port, "ok": True} for t in targets]

        with mock.patch.object(wol_app, "send_magic_packet", side_effect=fake_send):
            res = self.client.post(
                f"/wake/{MAC}", json={"broadcast": "192.168.1.255", "port": 7}
            )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(captured["targets"], ["192.168.1.255", "192.168.1.50"])
        self.assertEqual(captured["port"], 7)
        self.assertEqual(len(captured["packet"]), 102)

        with mock.patch.object(wol_app, "send_magic_packet", side_effect=fake_send):
            res = self.client.post(
                f"/wake/{MAC}", json={"unicast_fallback": False, "port": 9}
            )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(captured["targets"], ["255.255.255.255"])


if __name__ == "__main__":
    unittest.main()
