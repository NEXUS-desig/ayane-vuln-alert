import json
import os
import tempfile
import unittest
from unittest.mock import patch

from vulnalert.config import Config

MANAGED_ENV = (
    "HOST",
    "PORT",
    "DB_PATH",
    "SYNC_ENABLED",
    "NVD_API_KEY",
    "GITHUB_TOKEN",
    "OSV_ECOSYSTEMS",
    "HTTP_TIMEOUT",
    "RATE_LIMIT_ENABLED",
    "DISABLED_SOURCES",
    "USER_AGENT",
)


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self._saved_env = {key: os.environ.get(key) for key in MANAGED_ENV}
        for key in MANAGED_ENV:
            os.environ.pop(key, None)

    def tearDown(self):
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._tmp.cleanup()

    def _write_config(self, data):
        data_dir = os.path.join(self.root, "data")
        os.makedirs(data_dir, exist_ok=True)
        with open(os.path.join(data_dir, "config.json"), "w", encoding="utf-8") as fh:
            json.dump(data, fh)

    def test_defaults_without_config_file(self):
        cfg = Config.load(root=self.root)
        self.assertEqual(cfg.host, "0.0.0.0")
        self.assertEqual(cfg.port, 8100)
        self.assertEqual(cfg.db_path, os.path.join(self.root, "data", "vulns.db"))
        self.assertTrue(cfg.sync_enabled)
        self.assertIsNone(cfg.nvd_api_key)
        self.assertIsNone(cfg.github_token)
        self.assertEqual(cfg.osv_ecosystems, [])
        self.assertEqual(cfg.http_timeout, 20)
        self.assertTrue(cfg.user_agent)
        self.assertTrue(cfg.rate_limit_enabled)
        self.assertEqual(cfg.disabled_sources, ["cnnvd"])

    def test_reads_json_config_file(self):
        self._write_config(
            {
                "host": "127.0.0.1",
                "port": 8200,
                "db_path": "custom/vulns.db",
                "sync_enabled": False,
                "nvd_api_key": "nvd-key",
                "github_token": "gh-token",
                "osv_ecosystems": ["PyPI", "npm"],
                "http_timeout": 35,
                "user_agent": "CustomUA/1.0",
            }
        )
        cfg = Config.load(root=self.root)
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertEqual(cfg.port, 8200)
        self.assertEqual(cfg.db_path, os.path.join(self.root, "custom", "vulns.db"))
        self.assertFalse(cfg.sync_enabled)
        self.assertEqual(cfg.nvd_api_key, "nvd-key")
        self.assertEqual(cfg.github_token, "gh-token")
        self.assertEqual(cfg.osv_ecosystems, ["PyPI", "npm"])
        self.assertEqual(cfg.http_timeout, 35)
        self.assertEqual(cfg.user_agent, "CustomUA/1.0")

    def test_env_overrides_json(self):
        self._write_config(
            {
                "host": "127.0.0.1",
                "port": 8200,
                "db_path": "custom/vulns.db",
                "sync_enabled": False,
                "nvd_api_key": "json-key",
                "github_token": "json-token",
                "osv_ecosystems": ["PyPI"],
                "http_timeout": 35,
            }
        )
        with patch.dict(
            os.environ,
            {
                "HOST": "0.0.0.0",
                "PORT": "8300",
                "DB_PATH": os.path.join(self.root, "env.db"),
                "SYNC_ENABLED": "1",
                "NVD_API_KEY": "env-key",
                "GITHUB_TOKEN": "env-token",
                "OSV_ECOSYSTEMS": "npm, Maven, ,Go",
                "HTTP_TIMEOUT": "50",
            },
            clear=False,
        ):
            cfg = Config.load(root=self.root)
        self.assertEqual(cfg.host, "0.0.0.0")
        self.assertEqual(cfg.port, 8300)
        self.assertEqual(cfg.db_path, os.path.join(self.root, "env.db"))
        self.assertTrue(cfg.sync_enabled)
        self.assertEqual(cfg.nvd_api_key, "env-key")
        self.assertEqual(cfg.github_token, "env-token")
        self.assertEqual(cfg.osv_ecosystems, ["npm", "Maven", "Go"])
        self.assertEqual(cfg.http_timeout, 50)

    def test_sync_enabled_false_values(self):
        for raw in ("0", "false", "FALSE", "no", "off"):
            with self.subTest(raw=raw):
                with patch.dict(os.environ, {"SYNC_ENABLED": raw}, clear=False):
                    cfg = Config.load(root=self.root)
                self.assertFalse(cfg.sync_enabled)

    def test_empty_osv_env_overrides_json_to_empty(self):
        self._write_config({"osv_ecosystems": ["PyPI"]})
        with patch.dict(os.environ, {"OSV_ECOSYSTEMS": ""}, clear=False):
            cfg = Config.load(root=self.root)
        self.assertEqual(cfg.osv_ecosystems, [])

    def test_absolute_db_path_is_kept(self):
        target = os.path.join(self.root, "abs", "x.db")
        with patch.dict(os.environ, {"DB_PATH": target}, clear=False):
            cfg = Config.load(root=self.root)
        self.assertEqual(cfg.db_path, target)

    def test_default_root_is_project_root(self):
        import vulnalert
        from vulnalert.config import project_root

        expected_root = os.path.dirname(os.path.dirname(os.path.abspath(vulnalert.__file__)))
        self.assertEqual(project_root(), expected_root)
        with patch("vulnalert.config._read_json_config", return_value={}):
            cfg = Config.load()
        self.assertEqual(cfg.db_path, os.path.join(expected_root, "data", "vulns.db"))

    def test_malformed_json_does_not_crash(self):
        data_dir = os.path.join(self.root, "data")
        os.makedirs(data_dir, exist_ok=True)
        with open(os.path.join(data_dir, "config.json"), "w", encoding="utf-8") as fh:
            fh.write("{not valid json")
        with self.assertLogs("vulnalert.config", level="WARNING"):
            cfg = Config.load(root=self.root)
        self.assertEqual(cfg.port, 8100)

    def test_invalid_port_env_falls_back(self):
        with patch.dict(os.environ, {"PORT": "abc"}, clear=False):
            cfg = Config.load(root=self.root)
        self.assertEqual(cfg.port, 8100)

    def test_osv_ecosystems_accepts_comma_string_in_json(self):
        self._write_config({"osv_ecosystems": "PyPI, npm"})
        cfg = Config.load(root=self.root)
        self.assertEqual(cfg.osv_ecosystems, ["PyPI", "npm"])

    def test_disabled_sources_default_is_cnnvd(self):
        self.assertEqual(Config().disabled_sources, ["cnnvd"])
        # 默认值不能是共享的可变对象
        first, second = Config(), Config()
        first.disabled_sources.append("kev")
        self.assertEqual(second.disabled_sources, ["cnnvd"])

    def test_disabled_sources_from_json(self):
        self._write_config({"disabled_sources": ["cnnvd", "OSV", "cnnvd"]})
        cfg = Config.load(root=self.root)
        self.assertEqual(cfg.disabled_sources, ["cnnvd", "osv"])

    def test_disabled_sources_json_none_or_empty_enables_all(self):
        for value in ([], "none", "None", None, ""):
            with self.subTest(value=value):
                self._write_config({"disabled_sources": value})
                cfg = Config.load(root=self.root)
                self.assertEqual(cfg.disabled_sources, [])

    def test_disabled_sources_json_accepts_comma_string(self):
        self._write_config({"disabled_sources": "cnnvd, osv"})
        cfg = Config.load(root=self.root)
        self.assertEqual(cfg.disabled_sources, ["cnnvd", "osv"])

    def test_disabled_sources_env_overrides_json(self):
        self._write_config({"disabled_sources": ["cnnvd"]})
        with patch.dict(
            os.environ, {"DISABLED_SOURCES": " osv , CNNVD , "}, clear=False
        ):
            cfg = Config.load(root=self.root)
        self.assertEqual(cfg.disabled_sources, ["osv", "cnnvd"])

    def test_disabled_sources_env_none_or_empty_enables_all(self):
        self._write_config({"disabled_sources": ["cnnvd", "osv"]})
        for raw in ("none", "", "  "):
            with self.subTest(raw=raw):
                with patch.dict(os.environ, {"DISABLED_SOURCES": raw}, clear=False):
                    cfg = Config.load(root=self.root)
                self.assertEqual(cfg.disabled_sources, [])

    def test_no_disabled_sources_key_keeps_default_even_with_other_keys(self):
        self._write_config({"port": 8100})
        cfg = Config.load(root=self.root)
        self.assertEqual(cfg.disabled_sources, ["cnnvd"])


if __name__ == "__main__":
    unittest.main()
