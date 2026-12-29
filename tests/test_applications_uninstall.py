import unittest
from unittest.mock import Mock

from tests.fw_ast_loader import load_method


API = 'fwapplications_api.py'
IDENTIFIER = 'com.flexiwan.monitorntop'


class ApplicationsAPI:
    uninstall = load_method(API, 'FWAPPLICATIONS_API', 'uninstall', {})
    _call_application_api = load_method(API, 'FWAPPLICATIONS_API', '_call_application_api', {})


class ApplicationsUninstall(unittest.TestCase):
    def setUp(self):
        self.api = ApplicationsAPI()
        self.api.api_tracker = Mock()
        self.app = Mock()
        self.app.uninstall.side_effect = lambda files_only=False: None
        self.api.app_instances = {IDENTIFIER: self.app}
        self.api.stats = {IDENTIFIER: {'running': True}}

    def test_ignore_install_params(self):
        self.api.uninstall({'identifier': IDENTIFIER, 'applicationParams': {
            'interfaces': ['eth0'], 'serverPort': '9000', 'affinity': 0,
            'adminPassword': 'dummy',
        }})
        self.app.uninstall.assert_called_once_with()

    def test_files_only(self):
        self.api.uninstall({'identifier': IDENTIFIER, 'applicationParams': {'files_only': True}})
        self.app.uninstall.assert_called_once_with(files_only=True)

    def test_default_uninstall(self):
        for extra in ({}, {'applicationParams': {}}, {'applicationParams': None},
                      {'applicationParams': ['invalid']}, {'applicationParams': {'files_only': False}}):
            with self.subTest(extra=extra):
                self.app.uninstall.reset_mock()
                self.api.uninstall({'identifier': IDENTIFIER, **extra})
                self.app.uninstall.assert_called_once_with()

    def test_remove_stats(self):
        self.api.uninstall({'identifier': IDENTIFIER})
        self.assertNotIn(IDENTIFIER, self.api.stats)

    def test_invalid_request_requires_identifier(self):
        with self.assertRaisesRegex(Exception, 'identifier is required'):
            self.api.uninstall(None)
