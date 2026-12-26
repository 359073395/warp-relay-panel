import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "android"))
import fetch_deps  # type: ignore  # noqa: E402


class TestAndroidProjectAndWorkflow(unittest.TestCase):
    def test_fetch_deps_asset_selectors(self) -> None:
        mihomo_assets = [
            {"name": "mihomo-android-arm64-v8-alpha-g123.gz", "browser_download_url": "https://x/alpha"},
            {"name": "mihomo-android-arm64-v8-v1.19.10.gz", "browser_download_url": "https://x/std"},
            {"name": "mihomo-android-arm64-v8-compatible-v1.19.10.gz", "browser_download_url": "https://x/compat"},
        ]
        chosen = fetch_deps.select_mihomo_android_asset(mihomo_assets)
        self.assertEqual(chosen["browser_download_url"], "https://x/compat")

        xray_assets = [{"name": "Xray-android-arm64-v8a.zip", "browser_download_url": "https://x/xray"}]
        self.assertEqual(fetch_deps.select_xray_android_asset(xray_assets)["name"], "Xray-android-arm64-v8a.zip")

        tproxy_assets = [{"name": "hev-socks5-tunnel.aar", "browser_download_url": "https://x/aar"}]
        self.assertEqual(fetch_deps.select_tproxy_aar_asset(tproxy_assets)["name"], "hev-socks5-tunnel.aar")

    def test_android_manifest_gradle_and_ci_yaml_valid(self) -> None:
        android_dir = ROOT / "android"
        manifest = (android_dir / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn('android:extractNativeLibs="true"', manifest)
        self.assertIn("android.permission.BIND_VPN_SERVICE", manifest)
        self.assertIn("android.permission.REQUEST_INSTALL_PACKAGES", manifest)
        self.assertIn("androidx.core.content.FileProvider", manifest)
        self.assertIn("StarBridgeVpnService", manifest)
        self.assertTrue((android_dir / "app" / "src" / "main" / "res" / "xml" / "file_paths.xml").exists())

        gradle_app = (android_dir / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("useLegacyPackaging = true", gradle_app)
        self.assertIn("hev-socks5-tunnel.aar", gradle_app)

        ci_yaml = yaml.safe_load((ROOT / ".github" / "workflows" / "ci-build.yml").read_text(encoding="utf-8"))
        jobs = ci_yaml["jobs"]
        self.assertIn("build-windows", jobs)
        self.assertIn("build-android", jobs)
        self.assertIn("release", jobs)

    def test_android_and_desktop_ui_no_missing_power_glyph_and_perf_configs(self) -> None:
        android_html = (ROOT / "android" / "app" / "src" / "main" / "assets" / "web" / "index.html").read_text(encoding="utf-8")
        desktop_html = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("\u23fb", android_html)
        self.assertNotIn("\u23fb", desktop_html)
        self.assertIn("<svg", android_html)
        self.assertIn("<svg", desktop_html)

        core_mgr = (ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "starbridge" / "panel" / "CoreManager.kt").read_text(encoding="utf-8")
        self.assertIn('"find-process-mode" to "off"', core_mgr)
        self.assertIn('"sniffer"', core_mgr)
        self.assertIn("hotReloadConfig", core_mgr)
        self.assertIn("xray.log", core_mgr)
        self.assertIn("up_bps", core_mgr)
        self.assertIn("cdn-cgi/trace", core_mgr)
        self.assertIn("shuffled()", core_mgr)
        self.assertIn("visibilitychange", android_html)
        self.assertIn("visibilitychange", desktop_html)
        self.assertIn("backdrop-filter", android_html)
        self.assertIn("backdrop-filter", desktop_html)
        self.assertIn("prefers-color-scheme: light", android_html)
        self.assertIn("html.theme-light", desktop_html)

        node_parser_kt = (ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "starbridge" / "panel" / "NodeParser.kt").read_text(encoding="utf-8")
        self.assertIn("parseWireguard", node_parser_kt)

        vpn_svc = (ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "starbridge" / "panel" / "StarBridgeVpnService.kt").read_text(encoding="utf-8")
        self.assertIn("mapdns:", vpn_svc)
        self.assertIn("setMetered(false)", vpn_svc)

        main_act = (ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "starbridge" / "panel" / "MainActivity.kt").read_text(encoding="utf-8")
        self.assertIn("StarBridge-update.apk", main_act)
        self.assertIn("copyTo(dest, overwrite = true)", core_mgr)
        self.assertIn("vpngate_refresh", main_act)
        self.assertIn("vpngate_test", main_act)

        vpngate_kt = ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "starbridge" / "panel" / "VpnGate.kt"
        self.assertTrue(vpngate_kt.exists())
        vpngate_src = vpngate_kt.read_text(encoding="utf-8")
        self.assertIn("fetchVpnGateNodes", vpngate_src)
        self.assertIn("PRIORITY_WESTERN_COUNTRIES", vpngate_src)
        self.assertIn("refreshVpnGate", core_mgr)
        self.assertIn("testVpnGateNodes", core_mgr)
        self.assertIn("tempMihomoDns", core_mgr)
        self.assertIn("vg_state", core_mgr)
        self.assertIn("vgCountryFilter", android_html)
        self.assertIn("refreshVpnGate", android_html)
        self.assertIn("MASQUE H2 (TCP)", android_html)
        self.assertIn("MASQUE H2 (TCP)", desktop_html)
        self.assertIn("ping-restart", vpngate_src)
        self.assertIn("bufferedReader", vpngate_src)
        self.assertIn("tcpNodes", vpngate_src)

        warp_kt = (ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "starbridge" / "panel" / "WarpClient.kt").read_text(encoding="utf-8")
        self.assertIn("generateMasqueKeypair", warp_kt)
        self.assertIn("registerMasqueAccount", warp_kt)
        self.assertIn("deriveAwgObfs", warp_kt)
        self.assertIn("parseWgReserved", warp_kt)
        self.assertIn("masque_h2", warp_kt)

        self.assertTrue((ROOT / "android" / "app" / "src" / "main" / "res" / "mipmap-anydpi-v26" / "ic_launcher.xml").exists())
        self.assertTrue((ROOT / "android" / "app" / "src" / "main" / "res" / "drawable" / "ic_launcher_fg.xml").exists())


if __name__ == "__main__":
    unittest.main()
