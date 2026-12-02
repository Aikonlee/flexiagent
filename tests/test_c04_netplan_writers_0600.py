"""C04: every runtime netplan YAML writer in the agent must produce 0600 files
(new AND pre-existing), replace atomically, never write through a symlink,
clean up on error and not leak secrets into logs.

Writer inventory covered (fwnetplan.py unless noted):
  _write_to_netplan_file (+ _add_netplan_file, _revert_netplan_file, and the
  add_remove_netplan_interface/_vlan callers), _copyfile (used by
  backup_linux_netplan_files, restore_linux_netplan_files_created_by_vpp,
  restore_linux_netplan_files_created_by_edge_ui, start_recovery_netplan),
  netplan_unload_assigned_ports, remove_interface, add_interface,
  create_baseline_if_not_exist, generate_recovery_netplan,
  start_/stop_recovery_netplan and the recovery silence/unsilence moves,
  _dump_netplan_file (log disclosure), and
  tools/system_checker/fwsystem_checker_common.py Checker._add_netplan_interface.

Real fwnetplan.py functions are AST-extracted and run against a temporary
directory tree; glob patterns for /etc|/lib|/run/netplan are remapped into it.
Needs PyYAML (run with /usr/bin/python3). No network, no real /etc access.
"""
import copy
import errno
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, os.path.dirname(__file__))
import fw_ast_loader  # noqa: E402

UMASKS = (0o000, 0o022, 0o077, 0o777)


def mode_of(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


class NetplanFixture(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fwc04_")
        self.addCleanup(shutil.rmtree, self.root, True)
        for d in ("etc", "lib", "run"):
            os.makedirs(os.path.join(self.root, d))
        self.etc = os.path.join(self.root, "etc")
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)
        self.old_cwd = os.getcwd()
        os.chdir(self.root)                 # contain any accidental shell side effects
        self.addCleanup(os.chdir, self.old_cwd)

        remap = {"/etc/netplan": self.etc,
                 "/lib/netplan": os.path.join(self.root, "lib"),
                 "/run/netplan": os.path.join(self.root, "run")}
        import glob as real_glob

        def glob_stub(pattern):
            for k, v in remap.items():
                if pattern.startswith(k + "/"):
                    pattern = v + pattern[len(k):]
            return sorted(real_glob.glob(pattern))

        self.log = Mock()
        self.netplan_apply = Mock()
        g = SimpleNamespace(
            NETPLAN_FILES={}, db={}, DEFAULT_DNS_SERVERS=["1.1.1.1"],
            NETPLAN_FILE=os.path.join(self.etc, "99-flexiwan.run.yaml"),
            NETPLAN_RECOVERY_FILE_STANDBY=os.path.join(self.etc, "flexiwan.yaml.recovery"),
            NETPLAN_RECOVERY_FILE_ACTIVE=os.path.join(self.etc, "flexiwan.recovery.yaml"),
            NETPLAN_RECOVERY_FILE_SILENCED=os.path.join(self.etc, "flexiwan.recovery.silenced"),
            NETPLAN_RECOVERY_BAD_FILE_EXT=".disabled_by_recovery",
            router_api=SimpleNamespace(state_is_stopped=lambda: False))
        self.g = g

        def file_write_and_flush(f, data):
            f.write(data); f.flush(); os.fsync(f.fileno())

        route = SimpleNamespace(dev_id="pci:0000:03:00.00", dev="eth0", via="10.0.0.1", metric=100)
        fwutils = SimpleNamespace(
            file_write_and_flush=file_write_and_flush,
            netplan_apply=self.netplan_apply,
            get_linux_interfaces=lambda: {"pci:0000:03:00.00": {
                "IPv4": "10.0.0.5", "IPv4Mask": "24", "dns_servers": ["8.8.8.8"]}},
            is_non_dpdk_interface=lambda dev_id: False,
            vpp_get_tap_inject_mapping_to_kernel_names=lambda: {},
        )
        self.ns = {
            "os": os, "re": re, "copy": copy, "time": time, "shutil": shutil,
            "glob": SimpleNamespace(glob=glob_stub), "yaml": yaml,
            "tempfile": tempfile, "errno": errno, "stat": stat,
            "fwglobals": SimpleNamespace(log=self.log, g=g),
            "fwutils": fwutils,
            "fwpppoe": SimpleNamespace(is_pppoe_interface=lambda dev_id=None: False),
            "fwroutes": SimpleNamespace(FwLinuxRoutes=lambda prefix=None: SimpleNamespace(values=lambda: [route])),
            "active_router_fn_extension": "run",
            "edge_ui_backup_extension": "orig",
        }
        fw_ast_loader.load_module_functions("fwnetplan.py", self.ns)
        self.f = SimpleNamespace(**{k: v for k, v in self.ns.items() if callable(v)})

    # helpers -----------------------------------------------------------
    def p(self, name):
        return os.path.join(self.etc, name)

    def put(self, path, text, mode=0o644):
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def read(self, path):
        with open(path) as f:
            return f.read()

    def assert_private_regular(self, path):
        self.assertTrue(stat.S_ISREG(os.lstat(path).st_mode), "%s is not a regular file" % path)
        self.assertEqual(oct(mode_of(path)), oct(0o600), path)

    def listing(self, d=None):
        return sorted(os.listdir(d or self.etc))


CFG = {"network": {"version": 2, "ethernets": {"eth0": {"dhcp4": True}}}}


class TestWriteToNetplanFile(NetplanFixture):
    def test_new_file_is_0600_under_any_umask(self):
        for um in UMASKS:
            with self.subTest(umask=oct(um)):
                os.umask(um)
                path = self.p("new-%o.yaml" % um)
                self.f._write_to_netplan_file(path, CFG)
                self.assert_private_regular(path)
                self.assertEqual(yaml.safe_load(self.read(path)), CFG)

    def test_existing_world_readable_file_is_tightened_and_replaced(self):
        for um in UMASKS:
            with self.subTest(umask=oct(um)):
                os.umask(0o022)
                path = self.put(self.p("old-%o.yaml" % um), "network: {version: 1}\n", 0o644)
                os.umask(um)
                self.f._write_to_netplan_file(path, CFG)
                self.assert_private_regular(path)
                self.assertEqual(yaml.safe_load(self.read(path)), CFG)

    def test_no_group_or_other_bits_at_any_moment_during_write(self):
        seen = []
        real_dump = yaml.safe_dump

        def spying_dump(config, stream, **kw):
            for name in os.listdir(self.etc):
                seen.append((name, mode_of(os.path.join(self.etc, name))))
            return real_dump(config, stream, **kw)

        self.ns["yaml"] = SimpleNamespace(safe_dump=spying_dump, dump=yaml.dump, safe_load=yaml.safe_load)
        self.f._write_to_netplan_file(self.p("race.yaml"), CFG)
        self.assertTrue(seen, "target/temp file not observable during write")
        for name, mode in seen:
            self.assertEqual(mode & 0o077, 0, "%s exposed with mode %s during write" % (name, oct(mode)))

    def test_symlink_is_not_followed_and_target_untouched(self):
        target = self.put(os.path.join(self.root, "target.yaml"), "KEEP\n", 0o644)
        link = self.p("link.yaml")
        os.symlink(target, link)
        self.f._write_to_netplan_file(link, CFG)
        self.assertEqual(self.read(target), "KEEP\n")
        self.assertEqual(oct(mode_of(target)), oct(0o644))
        self.assert_private_regular(link)           # link replaced by private regular file
        self.assertEqual(yaml.safe_load(self.read(link)), CFG)

    def test_dangling_symlink_does_not_create_target(self):
        missing = os.path.join(self.root, "missing.yaml")
        link = self.p("dangling.yaml")
        os.symlink(missing, link)
        self.f._write_to_netplan_file(link, CFG)
        self.assertFalse(os.path.exists(missing))
        self.assert_private_regular(link)

    def test_dump_failure_keeps_original_and_leaves_no_temp_files(self):
        path = self.put(self.p("keep.yaml"), "ORIGINAL\n", 0o600)
        before = self.listing()
        with self.assertRaises(Exception):
            self.f._write_to_netplan_file(path, {"network": {"bad": object()}})
        self.assertEqual(self.read(path), "ORIGINAL\n")
        self.assertEqual(self.listing(), before)

    def test_dump_failure_for_new_file_leaves_nothing(self):
        before = self.listing()
        with self.assertRaises(Exception):
            self.f._write_to_netplan_file(self.p("never.yaml"), {"x": object()})
        self.assertEqual(self.listing(), before)

    def test_replace_failure_cleans_temp_and_keeps_original(self):
        path = self.p("dir.yaml")
        os.mkdir(path)                              # cannot be replaced by a file
        before = self.listing()
        with self.assertRaises(OSError):
            self.f._write_to_netplan_file(path, CFG)
        self.assertEqual(self.listing(), before)
        self.assertTrue(os.path.isdir(path))

    def test_add_netplan_file_creates_private_file_and_keeps_existing(self):
        path = self.p("added.yaml")
        self.f._add_netplan_file(path)
        self.assert_private_regular(path)
        self.assertEqual(yaml.safe_load(self.read(path))["network"]["version"], 2)
        keep = self.put(self.p("exists.yaml"), "KEEP\n")
        self.f._add_netplan_file(keep)
        self.assertEqual(self.read(keep), "KEEP\n")

    def test_revert_netplan_file_writes_private_and_applies(self):
        path = self.put(self.p("rev.yaml"), "BROKEN\n", 0o644)
        self.f._revert_netplan_file(path, CFG, "boom")
        self.assert_private_regular(path)
        self.assertEqual(yaml.safe_load(self.read(path)), CFG)
        self.netplan_apply.assert_called_once()
        self.log.error.assert_called_with("boom")


class TestCopyBackupRestore(NetplanFixture):
    def test_backup_creates_private_backup_and_run_files(self):
        src = self.put(self.p("01-netcfg.yaml"), yaml.safe_dump(CFG), 0o644)
        self.g.NETPLAN_FILES["pci:0000:03:00.00"] = {"fname": src}
        self.put(self.g.NETPLAN_RECOVERY_FILE_ACTIVE, "recovery: 1\n", 0o644)
        self.f.backup_linux_netplan_files()
        self.assertFalse(os.path.exists(src))
        for name in ("01-netcfg.yaml.fw_run_orig", "01-netcfg.run.yaml"):
            self.assert_private_regular(self.p(name))
            self.assertEqual(yaml.safe_load(self.read(self.p(name))), CFG)
        self.assertFalse(os.path.exists(self.g.NETPLAN_RECOVERY_FILE_ACTIVE))
        self.assert_private_regular(self.g.NETPLAN_RECOVERY_FILE_SILENCED)

    def test_backup_does_not_overwrite_existing_backup(self):
        src = self.put(self.p("01-netcfg.yaml"), "NEW\n")
        self.put(self.p("01-netcfg.yaml.fw_run_orig"), "OLDBACKUP\n", 0o600)
        self.g.NETPLAN_FILES["d"] = {"fname": src}
        self.f.backup_linux_netplan_files()
        self.assertEqual(self.read(self.p("01-netcfg.yaml.fw_run_orig")), "OLDBACKUP\n")

    def test_restore_vpp_files_private_replaces_existing_and_unsilences(self):
        self.put(self.p("01-netcfg.run.yaml"), "RUN\n")
        self.put(self.p("01-netcfg.yaml.fw_run_orig"), "ORIG\n", 0o644)
        self.put(self.p("01-netcfg.yaml"), "STALE\n", 0o644)           # pre-existing output
        self.put(self.g.NETPLAN_RECOVERY_FILE_SILENCED, "recovery: 1\n", 0o644)
        files = self.f.restore_linux_netplan_files_created_by_vpp()
        self.assertEqual(len(files), 1)
        self.assert_private_regular(self.p("01-netcfg.yaml"))
        self.assertEqual(self.read(self.p("01-netcfg.yaml")), "ORIG\n")
        self.assertFalse(os.path.exists(self.p("01-netcfg.run.yaml")))
        self.assertFalse(os.path.exists(self.p("01-netcfg.yaml.fw_run_orig")))
        self.assert_private_regular(self.g.NETPLAN_RECOVERY_FILE_ACTIVE)
        self.netplan_apply.assert_called_once()

    def test_restore_vpp_does_not_write_through_symlinked_yaml(self):
        target = self.put(os.path.join(self.root, "shared.yaml"), "SHARED\n", 0o644)
        os.symlink(target, self.p("01-netcfg.yaml"))
        self.put(self.p("01-netcfg.run.yaml"), "RUN\n")
        self.put(self.p("01-netcfg.yaml.fw_run_orig"), "ORIG\n")
        self.f.restore_linux_netplan_files_created_by_vpp()
        self.assertEqual(self.read(target), "SHARED\n")
        self.assertEqual(oct(mode_of(target)), oct(0o644))
        self.assert_private_regular(self.p("01-netcfg.yaml"))
        self.assertEqual(self.read(self.p("01-netcfg.yaml")), "ORIG\n")

    def test_restore_edge_ui_files_private(self):
        self.put(self.p("01-netcfg.baseline.yaml"), "BASE\n")
        self.put(self.p("01-netcfg.yaml.orig"), "ORIG\n", 0o644)
        self.put(self.p("01-netcfg.yaml"), "STALE\n", 0o664)
        self.f.restore_linux_netplan_files_created_by_edge_ui()
        self.assert_private_regular(self.p("01-netcfg.yaml"))
        self.assertEqual(self.read(self.p("01-netcfg.yaml")), "ORIG\n")
        self.assertFalse(os.path.exists(self.p("01-netcfg.baseline.yaml")))

    def test_copy_failure_midway_keeps_existing_destination(self):
        dest = self.put(self.p("dest.yaml"), "DEST\n", 0o600)
        with self.assertRaises(OSError):
            self.f._copyfile(self.p("does-not-exist.yaml"), dest)
        self.assertEqual(self.read(dest), "DEST\n")
        self.assertEqual(self.listing(), ["dest.yaml"])


class TestSourceSafety(NetplanFixture):
    def setUp(self):
        super().setUp()
        self.src = self.put(self.p("source.yaml"), "SOURCE")
        self.dst = self.put(self.p("destination.yaml"), "DEST")
        self.other = self.put(self.p("other.yaml"), "OTHER")

    def swap_source(self):
        os.unlink(self.src)
        os.symlink(self.other, self.src)

    def assert_other_untouched(self):
        self.assertEqual(self.read(self.other), "OTHER")
        self.assertEqual(mode_of(self.other), 0o644)

    def test_copy_rejects_symlink_source(self):
        self.swap_source()
        with self.assertRaises(OSError):
            self.f._copyfile(self.src, self.dst)
        self.assertEqual(self.read(self.dst), "DEST")

    def test_move_rejects_symlink_source(self):
        self.swap_source()
        with self.assertRaises(OSError):
            self.f._move_netplan_file(self.src, self.dst)
        self.assertEqual(self.read(self.dst), "DEST")

    def test_copy_rejects_source_swapped_at_open(self):
        real_open = os.open
        builtin_open = open

        def swap_then_open(path, *args, **kwargs):
            if path == self.src:
                self.swap_source()
            return (real_open if isinstance(args[0], int) else builtin_open)(path, *args, **kwargs)

        with patch.object(os, "open", side_effect=swap_then_open), \
                patch.dict(self.ns, {"open": swap_then_open}):
            with self.assertRaises(OSError):
                self.f._copyfile(self.src, self.dst)
        self.assertEqual(self.read(self.dst), "DEST")

    def test_move_never_chmods_target_of_swapped_source(self):
        def swap_then_chmod(path, mode):
            self.swap_source()
            real_chmod(path, mode)

        real_chmod = os.chmod
        with patch.object(os, "chmod", side_effect=swap_then_chmod):
            self.f._move_netplan_file(self.src, self.dst)
        self.assert_other_untouched()
        self.assert_private_regular(self.dst)

    def test_move_publishes_opened_inode_even_when_source_and_destination_are_swapped(self):
        real_replace = os.replace

        def swap_then_replace(path, destination):
            self.assertEqual(destination, self.dst)
            self.swap_source()
            os.unlink(self.dst)
            os.symlink(self.other, self.dst)
            real_replace(path, destination)

        with patch.object(os, "replace", side_effect=swap_then_replace):
            self.f._move_netplan_file(self.src, self.dst)
        self.assert_private_regular(self.dst)
        self.assertEqual(self.read(self.dst), "SOURCE")
        self.assertTrue(os.path.islink(self.src))
        self.assert_other_untouched()

    def test_copy_rejects_directory_source_without_replacing_destination(self):
        directory = self.p("directory.yaml")
        os.mkdir(directory)
        with self.assertRaises(OSError):
            self.f._copyfile(directory, self.dst)
        self.assertEqual(self.read(self.dst), "DEST")


class TestInPlaceEditors(NetplanFixture):
    def test_unload_assigned_ports_rewrites_private(self):
        cfg = {"network": {"version": 2, "ethernets": {"eth0": {"dhcp4": True}, "eth1": {"dhcp4": True}}}}
        changed = self.put(self.p("01.yaml"), yaml.dump(cfg), 0o644)
        untouched = self.put(self.p("02.yaml"), yaml.dump({"network": {"ethernets": {"eth9": {}}}}), 0o644)
        self.f.netplan_unload_assigned_ports(["eth0"])
        self.assert_private_regular(changed)
        self.assertEqual(list(yaml.safe_load(self.read(changed))["network"]["ethernets"]), ["eth1"])
        self.assertEqual(oct(mode_of(untouched)), oct(0o644))       # not written -> not touched
        self.netplan_apply.assert_called_once()

    def test_unload_assigned_ports_symlink_target_untouched(self):
        target = self.put(os.path.join(self.root, "t.yaml"),
                          yaml.dump({"network": {"ethernets": {"eth0": {}}}}), 0o644)
        orig = self.read(target)
        os.symlink(target, self.p("01.yaml"))
        self.f.netplan_unload_assigned_ports(["eth0"])
        self.assertEqual(self.read(target), orig)
        self.assert_private_regular(self.p("01.yaml"))

    def test_remove_interface_private(self):
        path = self.put(self.p("01.yaml"), yaml.dump(
            {"network": {"ethernets": {"ppp0": {"a": 1}, "eth1": {}}}}), 0o644)
        fname, section = self.f.remove_interface("ppp0")
        self.assertEqual((fname, section), (path, {"a": 1}))
        self.assert_private_regular(path)
        self.assertEqual(list(yaml.safe_load(self.read(path))["network"]["ethernets"]), ["eth1"])

    def test_add_interface_private(self):
        path = self.put(self.p("01.yaml"), yaml.dump({"network": {"ethernets": {}}}), 0o664)
        self.f.add_interface("ppp0", path, {"a": 1})
        self.assert_private_regular(path)
        self.assertEqual(yaml.safe_load(self.read(path))["network"]["ethernets"], {"ppp0": {"a": 1}})

    def test_add_interface_dump_failure_keeps_file(self):
        path = self.put(self.p("01.yaml"), yaml.dump({"network": {"ethernets": {}}}), 0o600)
        before = self.read(path)
        with self.assertRaises(Exception):
            self.f.add_interface("ppp0", path, {"bad": (x for x in ())})   # generators cannot be dumped
        self.assertEqual(self.read(path), before)
        self.assertEqual(self.listing(), ["01.yaml"])


class TestBaselineAndRecovery(NetplanFixture):
    def test_create_baseline_private_copy_and_move(self):
        src = self.put(self.p("01-netcfg.yaml"), "SRC\n", 0o644)
        out = self.f.create_baseline_if_not_exist(src)
        self.assertEqual(out, self.p("01-netcfg.baseline.yaml"))
        self.assertFalse(os.path.exists(src))
        self.assert_private_regular(out)
        self.assert_private_regular(self.p("01-netcfg.yaml.orig"))
        self.assertEqual(self.read(out), "SRC\n")
        self.assertEqual(self.read(self.p("01-netcfg.yaml.orig")), "SRC\n")

    def test_create_baseline_is_noop_for_baseline_name(self):
        path = self.put(self.p("01.baseline.yaml"), "B\n", 0o644)
        self.assertEqual(self.f.create_baseline_if_not_exist(path), path)
        self.assertEqual(self.listing(), ["01.baseline.yaml"])

    def test_create_baseline_filename_is_not_shell_interpreted(self):
        src = self.put(self.p("a b;touch PWNED;.yaml"), "SRC\n", 0o644)
        out = self.f.create_baseline_if_not_exist(src)
        self.assertFalse(os.path.exists(os.path.join(self.root, "PWNED")), "shell injection")
        self.assertTrue(os.path.exists(out), out)
        self.assert_private_regular(out)

    def test_generate_recovery_netplan_private_new_and_stale(self):
        self.put(self.p("01.yaml"), yaml.dump({"network": {"ethernets": {"eth1": {"dhcp4": True}}}}))
        for um in (0o022, 0o000):
            with self.subTest(umask=oct(um)):
                os.umask(um)
                self.g.db["dev_id_to_kernel_name"] = {"pci:0000:03:00.00": "eth0"}
                self.put(self.g.NETPLAN_RECOVERY_FILE_STANDBY, "STALE\n", 0o644)
                self.f.generate_recovery_netplan()
                self.assert_private_regular(self.g.NETPLAN_RECOVERY_FILE_STANDBY)
                data = yaml.safe_load(self.read(self.g.NETPLAN_RECOVERY_FILE_STANDBY))
                self.assertIn("eth0", data["network"]["ethernets"])
                self.assertIn("eth1", data["network"]["ethernets"])
                os.remove(self.g.NETPLAN_RECOVERY_FILE_STANDBY)
                self.f.generate_recovery_netplan()          # also when file is absent
                self.assert_private_regular(self.g.NETPLAN_RECOVERY_FILE_STANDBY)
                os.remove(self.g.NETPLAN_RECOVERY_FILE_STANDBY)

    def test_start_and_stop_recovery_netplan_keep_files_private(self):
        orig = self.put(self.p("01-netcfg.yaml"), "ORIG\n", 0o644)
        self.put(self.g.NETPLAN_RECOVERY_FILE_STANDBY, "RECOVERY\n", 0o644)
        self.f.start_recovery_netplan()
        disabled = orig + ".disabled_by_recovery"
        self.assertFalse(os.path.exists(orig))
        self.assert_private_regular(disabled)
        self.assert_private_regular(self.g.NETPLAN_RECOVERY_FILE_ACTIVE)
        self.assertEqual(self.read(self.g.NETPLAN_RECOVERY_FILE_ACTIVE), "RECOVERY\n")
        self.f.stop_recovery_netplan()
        self.assert_private_regular(orig)
        self.assertEqual(self.read(orig), "ORIG\n")
        self.assertFalse(os.path.exists(self.g.NETPLAN_RECOVERY_FILE_ACTIVE))
        self.assertFalse(os.path.exists(disabled))


class TestNoSecretDisclosure(NetplanFixture):
    SECRET = "hunter2-TOP-SECRET"

    def logged(self):
        return " ".join(str(c) for c in self.log.method_calls)

    def test_dump_netplan_file_does_not_log_secrets(self):
        path = self.put(self.p("wifi.yaml"), yaml.dump({"network": {"wifis": {"wlan0": {
            "dhcp4": True,
            "access-points": {"corp": {"password": self.SECRET}}}}}}), 0o600)
        self.f._dump_netplan_file(path)
        text = self.logged()
        self.assertNotIn(self.SECRET, text)
        self.assertIn("wlan0", text)                 # still useful for debugging

    def test_dump_netplan_file_withholds_unparseable_content(self):
        path = self.put(self.p("bad.yaml"), "password: %s\n  : [unbalanced\n" % self.SECRET, 0o600)
        self.f._dump_netplan_file(path)
        self.assertNotIn(self.SECRET, self.logged())
        self.assertTrue(self.log.error.called)

    def test_dump_netplan_file_missing_file_does_not_raise(self):
        self.f._dump_netplan_file(self.p("nope.yaml"))
        self.assertTrue(self.log.error.called)

    def test_write_error_message_does_not_embed_content(self):
        path = self.p("x.yaml")
        with self.assertRaises(Exception) as cm:
            self.f._write_to_netplan_file(path, {"password": self.SECRET, "bad": object()})
        self.assertNotIn(self.SECRET, str(cm.exception))


class TestSystemCheckerWriter(NetplanFixture):
    def test_checker_add_netplan_interface_writes_private(self):
        ns = {"yaml": yaml, "fwnetplan": self.f, "os": os}
        method = fw_ast_loader.load_method(
            "tools/system_checker/fwsystem_checker_common.py", "Checker", "_add_netplan_interface", ns)
        cfg = {"network": {"ethernets": {"eth0": {"dhcp4": True}}}}
        path = self.put(self.p("01.yaml"), yaml.safe_dump(cfg), 0o644)
        method(SimpleNamespace(log=Mock()), path, "eth0", 77)
        self.assert_private_regular(path)
        section = yaml.safe_load(self.read(path))["network"]["ethernets"]["eth0"]
        self.assertEqual(section["dhcp4-overrides"], {"route-metric": 77})

    def test_checker_writer_does_not_follow_symlink(self):
        ns = {"yaml": yaml, "fwnetplan": self.f, "os": os}
        method = fw_ast_loader.load_method(
            "tools/system_checker/fwsystem_checker_common.py", "Checker", "_add_netplan_interface", ns)
        target = self.put(os.path.join(self.root, "t.yaml"),
                          yaml.safe_dump({"network": {"ethernets": {"eth0": {"dhcp4": True}}}}), 0o644)
        before = self.read(target)
        os.symlink(target, self.p("01.yaml"))
        method(SimpleNamespace(log=Mock()), self.p("01.yaml"), "eth0", 5)
        self.assertEqual(self.read(target), before)
        self.assert_private_regular(self.p("01.yaml"))


if __name__ == "__main__":
    unittest.main()
