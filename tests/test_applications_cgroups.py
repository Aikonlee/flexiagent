import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from tests.fw_ast_loader import load_functions, load_method


API = 'fwapplications_api.py'
AGENT = 'system.slice/flexiwan-router.service'
NTOP = 'system.slice/ntopng.service'


class ApplicationCgroups(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.proc = Path(root.name)
        self.ns = load_functions(API, [
            '_normalize_cgroup_v2_path', '_read_process_cgroup_v2',
            '_resolve_installed_app_cgroups',
        ], dict(os=os, re=re))
        self.read = self.ns['_read_process_cgroup_v2']
        self.resolve = self.ns['_resolve_installed_app_cgroups']

    def write(self, pid, contents):
        directory = self.proc / str(pid)
        directory.mkdir(exist_ok=True)
        (directory / 'cgroup').write_text(contents)

    def test_normalize(self):
        normalize = self.ns['_normalize_cgroup_v2_path']
        for prefix in ('', '/'):
            self.assertEqual(normalize(prefix + NTOP), NTOP)
        for path in ('', '/', '.', '..', 'a/./b', 'a/..', 'a b', 'a"', "a'",
                     'a//b', '//a', 'a/', 'a\n', 'a\t'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                normalize(path)

    def test_read_unified(self):
        self.write(1, f'4:cpu:/old\n0::/{NTOP}\n')
        self.assertEqual(self.read(self.proc, 1), NTOP)

    def test_missing_or_invalid(self):
        self.write(1, '4:cpu:/old\n')
        self.write(2, '0::/bad/../path\n')
        for pid in (1, 2):
            with self.assertRaises(ValueError):
                self.read(self.proc, pid)
        with self.assertRaises(FileNotFoundError):
            self.read(self.proc, 3)

    def test_priority(self):
        self.write(2, f'0::/{NTOP}\n')
        self.write(3, '0::/other\n')
        pairs = [('missing', 1), ('idle', None), ('app', 1), ('app', 2),
                 ('app', 3), ('second', 3)]
        self.assertEqual(self.resolve(iter(pairs), AGENT, self.proc),
                         {'app': NTOP, 'second': 'other'})

    def test_agent_and_ancestors(self):
        for pid, path in enumerate((AGENT, 'system.slice', NTOP, 'system'), 1):
            self.write(pid, f'0::/{path}\n')
        pids = {'same': 1, 'parent': 2, 'safe': 3, 'prefix': 4}
        self.assertEqual(self.resolve(pids, AGENT, self.proc),
                         {'safe': NTOP, 'prefix': 'system'})
        self.assertEqual(self.resolve([('app', 1), ('app', 3)], AGENT, self.proc),
                         {'app': NTOP})

    def test_live_inventory(self):
        self.ns['_read_process_cgroup_v2'] = lambda root, pid: self.read(self.proc, pid)

        class APIStub:
            installed_app_cgroups = load_method(
                API, 'FWAPPLICATIONS_API', 'installed_app_cgroups', self.ns)

        api = APIStub()
        api.log = Mock()
        api.cfg_db = Mock()
        api.cfg_db.get_applications.return_value = [
            {'identifier': key} for key in ('unknown', 'broken', 'gone', 'app')]
        api.app_instances = {
            'broken': SimpleNamespace(get_workload_pids=Mock(side_effect=RuntimeError)),
            'gone': SimpleNamespace(get_workload_pids=lambda: [99]),
            'app': SimpleNamespace(get_workload_pids=lambda: [1]),
            'uninstalled': SimpleNamespace(get_workload_pids=lambda: [1]),
        }
        self.write(1, f'0::/{NTOP}\n')
        self.assertEqual(api.installed_app_cgroups, {})
        self.write('self', f'0::/{AGENT}\n')
        first = api.installed_app_cgroups
        self.assertEqual(first, {'app': NTOP})
        first.clear()
        self.assertEqual(api.installed_app_cgroups, {'app': NTOP})
        self.write(1, f'0::/{AGENT}\n')
        self.assertEqual(api.installed_app_cgroups, {})


class WorkloadPids(unittest.TestCase):
    def test_hooks(self):
        default = load_method('applications/fwapplication_interface.py',
                              'FwApplicationInterface', 'get_workload_pids', {})
        self.assertEqual(default(object()), [])
        utils = Mock()
        ntop = load_method('applications/com_flexiwan_monitorntop/application.py',
                           'Application', 'get_workload_pids', dict(fw_os_utils=utils))
        vpn = load_method('applications/com_flexiwan_remotevpn/application.py',
                          'Application', 'get_workload_pids', {})
        for pid, expected in ((42, [42]), (0, []), (None, []), (-1, [])):
            utils.pid_of.return_value = pid
            self.assertEqual(ntop(object()), expected)
            utils.pid_of.assert_called_with('ntopng-main')
            self.assertEqual(vpn(SimpleNamespace(_openvpn_pid=lambda: pid)), expected)
