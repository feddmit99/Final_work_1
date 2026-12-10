import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    import final_work as m
except ImportError:
    import monitor as m


class MonitorTests(unittest.TestCase):
    def test_parse_logs_skips_corrupt_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            missing_df = m.parse_suricata_logs(str(Path(d) / "no_such_file.json"))
            self.assertTrue(missing_df.empty)

            p = Path(d) / "eve.json"
            p.write_text(
                "\n".join([
                    '{"event_type":"alert","src_ip":"1.2.3.4","alert":{"signature":"Test"}}',
                    "not-json",
                    '{"event_type":"alert","alert":{"signature":"No IP"}}',
                    '{"event_type":"http","src_ip":"8.8.8.8","app_proto":"http","http":{"http_user_agent":"curl/7.88.1"}}',
                ])
                + "\n",
                encoding="utf-8",
            )
            df = m.parse_suricata_logs(str(p))
            self.assertEqual(len(df), 1)
            self.assertEqual(df.iloc[0]["src_ip"], "1.2.3.4")
            self.assertEqual(df.iloc[0]["alert"], "Test")

    def test_is_private_ip_and_detect_software(self):
        self.assertTrue(m.is_private_ip("127.0.0.1"))
        self.assertTrue(m.is_private_ip("192.168.1.10"))
        self.assertTrue(m.is_private_ip("not-an-ip"))
        self.assertFalse(m.is_private_ip("185.220.101.4"))

        sw = m.detect_software(
            {"app_proto": "http", "http": {"http_user_agent": "Apache/2.4.49"}},
            "Web Attack",
        )
        self.assertEqual(sw, "Apache HTTP Server")
        self.assertEqual(m.detect_software({"software": "Redis"}, "Alert"), "Redis")
        self.assertEqual(m.detect_software({}, "Generic Alert"), "Unknown")

    def test_load_config_merges_defaults_and_handles_missing(self):
        with tempfile.TemporaryDirectory() as d:
            cfg_default = m.load_config(str(Path(d) / "missing_config.json"))
            self.assertEqual(cfg_default["report_format"], "json")
            self.assertFalse(cfg_default["use_mock_apis"])

            custom_path = Path(d) / "config.json"
            custom_path.write_text(
                json.dumps({
                    "report_format": "csv",
                    "risk_weights": {"cvss_weight": 6.0},
                }),
                encoding="utf-8",
            )
            cfg_custom = m.load_config(str(custom_path))
            self.assertEqual(cfg_custom["report_format"], "csv")
            self.assertEqual(cfg_custom["risk_weights"]["cvss_weight"], 6.0)
            self.assertEqual(
                cfg_custom["risk_weights"]["vt_weight"],
                m.DEFAULT_RISK_WEIGHTS["vt_weight"],
            )

    def test_risk_score_and_level(self):
        sc_max = m.calculate_risk_score(10.0, 10, 10, 10)
        self.assertEqual(sc_max, 10.0)
        self.assertEqual(m.classify_risk_level(sc_max), "критический")
        self.assertEqual(m.classify_risk_level(6.5), "высокий")
        self.assertEqual(m.classify_risk_level(4.0), "средний")
        self.assertEqual(m.classify_risk_level(1.0), "низкий")

    def test_query_virustotal_and_vulners_mock_and_cache(self):
        cache: dict[str, dict] = {}
        vt_priv = m.query_virustotal("10.0.0.5", None, use_mock=True, cache=cache)
        self.assertEqual(vt_priv["malicious"], 0)

        vt_pub = m.query_virustotal("185.220.101.4", None, use_mock=True, cache=cache)
        self.assertEqual(vt_pub["malicious"], 12)
        self.assertIn("185.220.101.4", cache)

        vuln_ok = m.query_vulners("Apache HTTP Server", None, use_mock=True, min_cvss=7.0)
        self.assertEqual(vuln_ok["cve"], "CVE-2021-41773")
        self.assertEqual(vuln_ok["cvss"], 9.8)

        vuln_filtered = m.query_vulners("Apache HTTP Server", None, use_mock=True, min_cvss=9.9)
        self.assertEqual(vuln_filtered["cve"], "NONE")
        self.assertEqual(vuln_filtered["cvss"], 0.0)

    def test_correlate_save_report_charts_and_email(self):
        with tempfile.TemporaryDirectory() as d:
            out_dir = Path(d) / "reports"
            eve_path = Path(d) / "eve.json"
            eve_path.write_text(
                '{"event_type":"alert","src_ip":"185.220.101.4","app_proto":"http","http":{"http_user_agent":"Apache/2.4.49"},"alert":{"signature":"Apache Exploit"}}\n',
                encoding="utf-8",
            )

            cfg = m.load_config(str(Path(d) / "missing_config.json"))
            cfg["use_mock_apis"] = True
            cfg["vt_cache_path"] = str(out_dir / "vt_cache.json")

            df = m.correlate_and_analyze(
                m.parse_suricata_logs(str(eve_path)),
                cfg,
                None,
                None,
            )
            self.assertEqual(len(df), 1)
            self.assertIn("risk_score", df.columns)
            self.assertIn("risk_level", df.columns)
            self.assertEqual(df.iloc[0]["src_ip"], "185.220.101.4")

            json_report = m.save_report(df, str(out_dir), "json")
            csv_report = m.save_report(df, str(out_dir), "csv")
            self.assertTrue(json_report.exists())
            self.assertTrue(csv_report.exists())

            charts = m.generate_charts(df, str(out_dir))
            self.assertEqual(len(charts), 2)
            for ch in charts:
                self.assertTrue(ch.exists())
                self.assertGreater(ch.stat().st_size, 0)

            with patch.dict(
                "os.environ",
                {
                    "SMTP_HOST": "smtp.example.com",
                    "SMTP_PORT": "465",
                    "SMTP_USER": "bot@example.com",
                    "SMTP_PASSWORD": "secret",
                    "SMTP_FROM": "bot@example.com",
                },
            ), patch("smtplib.SMTP_SSL") as mock_smtp_ssl:
                instance = MagicMock()
                mock_smtp_ssl.return_value.__enter__.return_value = instance
                sent = m.send_report_email(
                    "soc@example.com",
                    json_report,
                    charts,
                    df,
                )
                self.assertTrue(sent)
                instance.send_message.assert_called_once()


if __name__ == "__main__":
    unittest.main()