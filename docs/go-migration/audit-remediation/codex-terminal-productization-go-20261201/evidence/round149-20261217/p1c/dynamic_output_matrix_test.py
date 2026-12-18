import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("dynamic_output_matrix.py")
BINARY = os.environ.get("IDLELEO_BIN", "/tmp/idleleo-r149-dynamic")


def load_module():
    spec = importlib.util.spec_from_file_location("dynamic_output_matrix", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DynamicOutputMatrixTest(unittest.TestCase):
    def test_semantic_failures_require_each_translated_sentence(self):
        self.assertTrue(MODULE_PATH.exists(), "dynamic-output harness is not implemented")
        module = load_module()
        output = "stable_field=value\n无法读取服务状态；这不能证明服务健康。\n"
        markers = {
            "service-status": "无法读取服务状态；这不能证明服务健康。",
            "missing-backup": "备份校验通过。",
        }
        failures = module.semantic_failures(output, markers)
        self.assertEqual(list(failures), ["missing-backup"])
        self.assertEqual(module.semantic_failures(output, {"service-status": markers["service-status"]}), {})

    def test_changed_paths_detects_new_file(self):
        module = load_module()
        self.assertTrue(hasattr(module, "snapshot"), "snapshot support is not implemented")
        with tempfile.TemporaryDirectory() as root:
            before = module.snapshot(root)
            Path(root, "new-file").write_text("content", encoding="utf-8")
            after = module.snapshot(root)
            self.assertEqual(module.changed_paths(before, after), ["new-file"])

    def test_archive_fixture_passes_real_backup_verify(self):
        module = load_module()
        self.assertTrue(hasattr(module, "make_archive"), "archive fixture builder is not implemented")
        with tempfile.TemporaryDirectory() as root:
            config = Path(root, "etc/idleleo/conf/xray/config.json")
            config.parent.mkdir(parents=True)
            config.write_bytes(b'{"inbounds":[]}\n')
            archive_path = Path(root, "etc/idleleo/backup/fixture.tar.gz")
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            archive = str(archive_path)
            module.make_archive(root, archive)
            proc = subprocess.run(
                [BINARY, "--root", root, "backup", "verify", "--archive", archive, "--json"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            record = module.run_command(BINARY, root, "en", ["backup", "verify", "--archive", archive])
            self.assertNotIn(root, " ".join(record["argv"]))
            self.assertIn("<sandbox-root>", record["argv"][-1])

    def test_run_command_records_rc_output_and_zero_writes(self):
        module = load_module()
        self.assertTrue(hasattr(module, "run_command"), "command runner is not implemented")
        with tempfile.TemporaryDirectory() as root:
            record = module.run_command(BINARY, root, "zh", ["stats"])
            self.assertEqual(record["rc"], 3)
            self.assertIn("流量统计不可用", record["stderr"])
            self.assertEqual(record["changedPaths"], [])
            self.assertEqual(record["beforeSha256"], record["afterSha256"])

    def test_real_pty_stats_page_has_localized_semantics_and_zero_writes(self):
        module = load_module()
        self.assertTrue(hasattr(module, "run_pty"), "PTY runner is not implemented")
        self.assertTrue(hasattr(module, "make_root"), "managed sandbox fixture is not implemented")
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
            module.make_root(root)
            case = {
                "name": "stats",
                "inputs": ["5", "4"],
                "marker": "无法读取流量统计；这不代表流量为零。",
                "finish": ["0", "0", "0"],
            }
            record = module.run_pty(BINARY, root, "zh", case, out)
            self.assertEqual(record["rc"], 0)
            self.assertEqual(record["changedPaths"], [])
            self.assertIn("这不代表流量为零", record["targetScreen"])
            self.assertTrue(Path(out, "pty", "zh-stats.pty.log").is_file())
            self.assertTrue(Path(out, "pty", "zh-stats.screen.log").is_file())

    def test_real_pty_preserves_persian_zwnj_words_for_semantics(self):
        module = load_module()
        marker = "هیچ کانال به\u200cروزرسانی پیکربندی نشده است. از زیر «پیکربندی منبع به\u200cروزرسانی» را انتخاب کنید یا به منوی به\u200cروزرسانی بازگردید."
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
            module.make_root(root)
            case = {
                "name": "update-status",
                "inputs": ["6", "1", "1"],
                "marker": marker,
                "finish": ["0", "0", "0", "0"],
            }
            record = module.run_pty(BINARY, root, "fa", case, out)
            self.assertEqual(module.semantic_failures(record["targetScreen"], {"update": marker}), {})
            self.assertIn("به\u200cروزرسانی".encode(), Path(out, "pty", "fa-update-status.pty.log").read_bytes())


if __name__ == "__main__":
    unittest.main()
