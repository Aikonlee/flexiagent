import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from tests.fw_ast_loader import load_functions, load_method


APP = 'applications/com_flexiwan_monitorntop/application.py'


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
                                 dict(os=self.os, exists=Mock(return_value=False),
                                      fw_os_utils=Mock(run_linux_commands=self.run)))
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
        uninstall = load_method(APP, 'Application', 'uninstall', self.ns)
        uninstall(self.app)
        self.assertIn('sudo rm -f /etc/apt/keyrings/ntop.asc', self.run.call_args[0][0])
