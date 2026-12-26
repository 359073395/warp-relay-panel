import base64
import unittest

from app import warp_client


class TestWarpClient(unittest.TestCase):
    def test_x25519_rfc7748_vector(self) -> None:
        # RFC 7748 Section 6.1 test vector
        alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob_pub = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        expected_shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        self.assertEqual(warp_client._x25519(alice_priv, bob_pub), expected_shared)

    def test_generate_wg_keypair(self) -> None:
        priv, pub = warp_client.generate_wg_keypair()
        self.assertEqual(len(base64.b64decode(priv)), 32)
        self.assertEqual(len(base64.b64decode(pub)), 32)
        self.assertNotEqual(priv, pub)

    def test_sample_and_normalize_endpoints(self) -> None:
        eps = warp_client.sample_warp_endpoints(12)
        self.assertEqual(len(eps), 12)
        self.assertEqual(len(set(eps)), 12)

        norm = warp_client.normalize_warp_endpoints([
            ["162.159.192.1", 2408],
            {"ip": "188.114.96.2", "port": 500, "delay_ms": 42, "speed_mbps": 18.5},
        ])
        self.assertEqual(norm[0], {"ip": "162.159.192.1", "port": 2408, "delay_ms": None, "speed_mbps": None})
        self.assertEqual(norm[1], {"ip": "188.114.96.2", "port": 500, "delay_ms": 42, "speed_mbps": 18.5})

    def test_build_warp_proxies(self) -> None:
        masque_priv, masque_pub = warp_client.generate_masque_keypair()
        self.assertEqual(len(base64.b64decode(masque_priv)), 121)
        self.assertEqual(len(base64.b64decode(masque_pub)), 91)
        self.assertEqual(warp_client.parse_wg_reserved("0SFe"), [209, 33, 94])
        self.assertEqual(warp_client.parse_wg_reserved("bad"), [0, 0, 0])

        obfs1 = warp_client.derive_awg_obfs("PRIV_A", "162.159.193.2", 2408)
        obfs2 = warp_client.derive_awg_obfs("PRIV_A", "162.159.193.2", 2408)
        obfs3 = warp_client.derive_awg_obfs("PRIV_B", "162.159.193.2", 2408)
        self.assertEqual(obfs1, obfs2)
        self.assertNotEqual(obfs1["i1"], obfs3["i1"])

        acct = {
            "private_key": "PRIV_A",
            "peer_public_key": "PUB",
            "reserved": [209, 33, 94],
            "ipv4": "172.16.0.2",
            "masque": {
                "private_key": masque_priv,
                "public_key": warp_client.MASQUE_EDGE_PUBKEY_FALLBACK,
                "ipv4": "172.16.0.2",
            },
        }
        awg = warp_client.build_warp_proxies(acct, [("162.159.192.1", 2408)], use_awg=True)
        self.assertEqual(awg[0]["name"], "WARP-AWG-01")
        self.assertEqual(awg[0]["peers"][0]["reserved"], [209, 33, 94])
        self.assertIn("amnezia-wg-option", awg[0])

        wg = warp_client.build_warp_proxies(acct, [("162.159.192.1", 2408)], use_awg=False)
        self.assertEqual(wg[0]["name"], "WARP-WG-01")
        self.assertNotIn("amnezia-wg-option", wg[0])

        pool = warp_client.sample_warp_pool(wg_count=4, h2_count=2, h3_count=1)
        modes = {p["mode"] for p in pool}
        self.assertEqual(modes, {"wg", "masque_h2", "masque_h3"})

        mixed = warp_client.build_warp_proxies(
            acct,
            [
                {"ip": "162.159.193.2", "port": 2408, "mode": "wg"},
                {"ip": "162.159.198.20", "port": 443, "mode": "masque_h2"},
                {"ip": "162.159.199.1", "port": 443, "mode": "masque_h3"},
            ],
            use_awg=True,
        )
        self.assertEqual([x["name"] for x in mixed], ["WARP-AWG-01", "WARP-H2-01", "WARP-H3-01"])
        self.assertEqual(mixed[1]["type"], "masque")
        self.assertEqual(mixed[1]["network"], "h2")
        self.assertEqual(mixed[1]["congestion-controller"], "bbr")
        self.assertEqual(mixed[2]["type"], "masque")
        self.assertNotIn("network", mixed[2])


if __name__ == "__main__":
    unittest.main()
