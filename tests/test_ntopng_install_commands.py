import io
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from tests.fw_ast_loader import load_functions, load_method


APP = 'applications/com_flexiwan_monitorntop/application.py'
UNIT = '/etc/systemd/system/ntop-service.service'
RELOAD = 'sudo systemctl daemon-reload'
PURGE = 'sudo dpkg --purge ntop-license'
RETRY = 'sudo dpkg --purge --force-remove-reinstreq ntop-license'


class NtopngInstall(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.release = Path(root.name) / 'os-release'
        self.release.write_text('ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n')
        self.os = Mock()
        self.os.popen.return_value.read.return_value = ''
        self.run = Mock()
        self.app = Mock()
        self.ns = load_functions(APP, ['_read_os_release', '_ntop_repo_distro', '_is_ubuntu'],
                                 dict(os=self.os, re=re, exists=Mock(return_value=False),
                                      fw_os_utils=Mock(run_linux_commands=self.run)))
        self.unit = Path(root.name) / 'ntop-service.service'

        self.install = load_method(APP, 'Application', 'install', self.ns)

    def test_codename(self):
        self.assertEqual(self.ns['_ntop_repo_distro'](self.release), 'trixie')
        self.os.popen.assert_not_called()

    def test_fallbacks(self):
        self.release.write_text('ID=debian\nVERSION_ID="13"\n')
        for outputs, expected in [(['bookworm\n'], 'bookworm'), (['', '12\n'], '12'),
                                  (['', ''], '13')]:
            with self.subTest(outputs=outputs):
                self.os.popen.reset_mock()
                self.os.popen.side_effect = [io.StringIO(value) for value in outputs]
                self.assertEqual(self.ns['_ntop_repo_distro'](self.release), expected)
                self.assertEqual([args[0] for args, _ in self.os.popen.call_args_list],
                                 ['lsb_release -cs', 'lsb_release -rs'][:len(outputs)])

    def test_ubuntu_id(self):
        self.assertFalse(self.ns['_is_ubuntu'](self.release))
        self.release.write_text('ID="ubuntu"\n')
        self.assertTrue(self.ns['_is_ubuntu'](self.release))

    def install_commands(self):
        self.ns['open'] = lambda path: self.release.open()
        self.install(self.app, {})
        return [cmd for (batch,), _ in self.run.call_args_list for cmd in batch]

    def test_debian(self):
        commands = self.install_commands()
        key = '/etc/apt/keyrings/ntop.asc'
        base = 'https://packages.ntop.org/apt-stable'
        self.assertIn(f'curl -fsSL {base}/ntop.key -o {key}', commands)
        self.assertIn(f'chmod 644 {key}', commands)
        for arch, redirect in [('x64', '>'), ('all', '>>')]:
            self.assertIn(f"echo 'deb [signed-by={key}] {base}/trixie/ {arch}/' "
                          f"{redirect} /etc/apt/sources.list.d/ntop.list", commands)
        for forbidden in ('apt-key', 'software-properties-common', 'add-apt-repository',
                          '/apt-stable/13/'):
            self.assertNotIn(forbidden, '\n'.join(commands))
        self.assertEqual(commands[-2:], [
            'DEBIAN_FRONTEND=noninteractive apt-get update',
            'DEBIAN_FRONTEND=noninteractive apt-get install -y pfring-dkms nprobe ntopng n2disk cento',
        ])

    def test_ubuntu_universe(self):
        self.release.write_text('ID=ubuntu\nVERSION_CODENAME=jammy\n')
        commands = self.install_commands()
        self.assertIn('apt-get install -y software-properties-common', '\n'.join(commands))
        self.assertIn('add-apt-repository universe', commands)

    def test_already_installed(self):
        self.os.popen.return_value.read.return_value = 'ii  ntopng '
        self.ns['exists'].return_value = True
        self.os.listdir.return_value = ['ntopng.conf']
        self.assertEqual(self.install_commands(), [])

    def test_uninstall_key(self):
        self.assertIn('sudo rm -f /etc/apt/keyrings/ntop.asc', self.uninstall_commands())

    def uninstall_commands(self, files_only=False):
        def open_unit(path, mode):
            self.assertEqual(path, UNIT)
            return self.unit.open(mode)

        def remove_unit(path):
            self.assertEqual(path, UNIT)
            self.unit.unlink()

        self.ns['open'] = Mock(side_effect=open_unit)
        self.os.remove.side_effect = remove_unit
        uninstall = load_method(APP, 'Application', 'uninstall', self.ns)
        uninstall(self.app, files_only=files_only)
        self.app.stop.assert_called_once_with()
        return [cmd for (batch,), _ in self.run.call_args_list for cmd in batch]

    def test_uninstall_order_and_cleanup(self):
        self.os.popen.return_value.read.return_value = 'ii  ntop-license  1.0  all'
        states = []

        def record(batch, **kwargs):
            states.append((batch[0], self.unit.read_text() if self.unit.exists() else None))

        self.run.side_effect = record
        self.assertEqual(self.uninstall_commands(), [
            RELOAD, PURGE, RELOAD,
            'sudo apt remove -y pfring-dkms nprobe ntopng-data n2disk cento ntopng',
            'sudo apt remove -y apt-ntop-stable',
            'sudo rm -f /etc/apt/sources.list.d/ntop.list',
            'sudo rm -f /etc/apt/keyrings/ntop.asc',
            'sudo dpkg -P ntopng',
            'sudo rm -rf /etc/ntopng/',
        ])
        contents = states[0][1]
        self.assertIn('ExecStart=/bin/true', contents)
        self.assertEqual(states[1:3], [(PURGE, contents), (RELOAD, None)])
        for index in (0, 2):
            self.assertFalse(self.run.call_args_list[index].kwargs['exception_on_error'])

    def test_existing_unit(self):
        for existing in (UNIT, '/lib/systemd/system/ntop-service.service'):
            with self.subTest(existing=existing):
                self.run.reset_mock()
                self.app.stop.reset_mock()
                self.ns['exists'].side_effect = lambda path: path == existing
                self.os.popen.return_value.read.return_value = 'ii  ntop-license  1.0  all'
                commands = self.uninstall_commands()
                self.assertEqual(commands[0], PURGE)
                self.assertNotIn(RELOAD, commands)
                self.ns['open'].assert_not_called()
                self.os.remove.assert_not_called()

    def test_uninstall_files_only(self):
        self.assertEqual(self.uninstall_commands(files_only=True), ['sudo rm -rf /etc/ntopng/'])
        self.os.popen.assert_not_called()
        self.ns['open'].assert_not_called()
        self.os.remove.assert_not_called()

    def test_missing_unit_license_remains(self):
        self.os.popen.return_value.read.return_value = 'pi  ntop-license  1.0  all\n'

        def fail_purges(batch, exception_on_error=True):
            if batch[0] in (PURGE, RETRY) and exception_on_error:
                raise RuntimeError('purge failed')

        self.run.side_effect = fail_purges
        commands = self.uninstall_commands()
        self.assertEqual(commands[:4], [RELOAD, PURGE, RETRY, RELOAD])
        self.assertEqual(commands[-1], 'sudo rm -rf /etc/ntopng/')
        self.assertFalse(self.unit.exists())
        self.app.log.error.assert_called()

    def test_missing_unit_license_absent(self):
        self.os.popen.return_value.read.return_value = 'un  ntop-license  <none>  <none>\n'
        commands = self.uninstall_commands()
        self.os.popen.assert_called_once_with('dpkg -l ntop-license 2>/dev/null')
        self.assertEqual([cmd for cmd in commands if 'ntop-license' in cmd], [])
        self.assertFalse(self.unit.exists())
