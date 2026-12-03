import json
import requests
import logging
import tempfile

from collections import namedtuple
from lxml import etree
from textwrap import dedent
from urllib.parse import ParseResult

from pytest import raises, fixture
from types import SimpleNamespace
from unittest.mock import patch, Mock, call, mock_open

from tempfile import NamedTemporaryFile
from cloudregister.smt import SMT  # noqa
import cloudregister.registerutils as utils  # noqa

import cloudregister.registercloudguest as register_cloud_guest

temp_log = NamedTemporaryFile()
register_cloud_guest.LOG_FILE = temp_log.name


# Helper functions
class Response:
    """Fake a request response object"""

    def json(self):
        pass


class TestRegisterCloudGuest:
    @fixture(autouse=True)
    def inject_fixtures(self, caplog):
        self._caplog = caplog

    @patch('cloudregister.registerutils.create_state_dir')
    def test_register_cloud_guest_missing_param(self, mock_create_state_dir):
        fake_args = SimpleNamespace(
            user_smt_ip='fc00::1',
            user_smt_fqdn='foo.susecloud.net',
            user_smt_fp=None,
        )
        with raises(SystemExit):
            assert register_cloud_guest.main(fake_args, Mock()) is None

    @patch('cloudregister.registerutils.create_state_dir')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    def test_register_cloud_guest_no_connection_ip(
        self, mock_has_network, mock_create_state_dir
    ):
        mock_has_network.return_value = False
        fake_args = SimpleNamespace(
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
        )
        with raises(SystemExit):
            assert register_cloud_guest.main(fake_args, Mock()) is None

    @patch('cloudregister.registerutils.create_state_dir')
    def test_register_cloud_guest_non_ip_value(self, mock_create_state_dir):
        fake_args = SimpleNamespace(
            user_smt_ip='Not.an.IP.Address',
            user_smt_fqdn='foo.susecloud.net',
            user_smt_fp='AA:BB:CC',
        )
        with raises(SystemExit):
            assert register_cloud_guest.main(fake_args, Mock()) is None

    @patch('cloudregister.registerutils.create_state_dir')
    def test_register_cloud_guest_mixed_param(self, mock_create_state_dir):
        fake_args = SimpleNamespace(
            email='foo',
            reg_code=None,
            clean_up=True,
            force_new_registration=True,
            user_smt_ip=None,
            user_smt_fqdn=None,
            user_smt_fp=None,
            debug=True,
        )
        with raises(SystemExit):
            assert register_cloud_guest.main(fake_args, Mock()) is None

    @patch('cloudregister.registerutils.create_state_dir')
    def test_register_cloud_guest_no_regcode_email(self, mock_create_dir):
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=False,
            user_smt_ip=None,
            user_smt_fqdn=None,
            user_smt_fp=None,
            email='foo',
            reg_code=None,
            debug=True,
        )
        with raises(SystemExit):
            assert register_cloud_guest.main(fake_args, Mock()) is None

    @patch('os.makedirs')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registerutils.create_state_dir')
    @patch('cloudregister.registerutils.clear_new_registration_flag')
    @patch('cloudregister.registerutils.clean_smt_cache')
    def test_register_cloud_guest_cleanup(
        self,
        mock_clean_smt_cache,
        mock_clear_reg_flag,
        mock_create_state_dir,
        mock_clean_cache,
        mock_get_config,
        mock_time_sleep,
        mock_deregister_non_free_extensions,
        mock_clean_hosts_file,
        mock_makedirs,
    ):
        fake_args = SimpleNamespace(
            clean_up=True,
            force_new_registration=False,
            user_smt_ip=None,
            user_smt_fqdn=None,
            user_smt_fp=None,
            email=None,
            reg_code=None,
            delay_time=1,
            config_file='config_file',
            debug=False,
        )
        with raises(SystemExit):
            register_cloud_guest.main(fake_args, Mock())

    @patch('cloudregister.registerutils.set_registration_completed_flag')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.clear_new_registration_flag')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    def test_register_cloud_guest_force_reg_zypper_running(
        self,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_clear_reg_flag,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_set_registration_completed_flag,
    ):
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code=None,
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = True
        mock_get_available_smt_servers.return_value = ['some', 'smt', 'servers']
        mock_has_network_access.return_value = True
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
        assert sys_exit.value.code == 1

    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    def test_register_cloud_guest_force_reg_zypper_runnning_write_config(
        self,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
    ):
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code=None,
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = True
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
        assert sys_exit.value.code == 1

    @patch.object(SMT, 'is_equivalent')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.get_update_servers')
    @patch('cloudregister.registerutils.fetch_smt_data')
    def test_register_cloud_guest_force_reg_zypper_not_running_region_changed(
        self,
        mock_utils_fetch_smt_data,
        mock_get_update_servers,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_smt_is_responsive,
        mock_smt_is_equivalent,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        child = etree.fromstring(smt_data_ipv46)

        smt_server = SMT(child)

        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code=None,
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = True
        mock_smt_is_responsive.side_effect = [False, True]
        mock_smt_is_equivalent.return_value = False
        mock_get_update_servers.return_value = [smt_server]
        mock_utils_fetch_smt_data.return_value = [child]
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    with self._caplog.at_level(logging.DEBUG):
                        register_cloud_guest.main(fake_args, Mock())
        assert sys_exit.value.code == 1
        assert 'Configured update server is unresponsive' in self._caplog.text

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_reg_zypper_not_running_region_not_changed(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_set_proxy,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = True
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.return_value = True
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
            assert sys_exit.value.code == 0
        mock_reset.assert_called()

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registerutils.clean_registry_setup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_registry_setup_failed(
        self,
        mock_reset,
        mock_clean_registry_setup,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_set_proxy,
    ):
        mock_set_proxy.return_value = True
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = True
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.return_value = True
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_setup_registry.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args)
            assert sys_exit.value.code == 1

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_region_not_changed_proxy_ok(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_set_proxy,
    ):
        mock_set_proxy.return_value = True
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = True
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.return_value = True
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
            assert sys_exit.value.code == 0

    @patch('cloudregister.registerutils.replace_hosts_entry')
    @patch('cloudregister.registerutils.has_rmt_ipv6_access')
    @patch.object(SMT, 'is_equivalent')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_region_not_responsive_proxy_ok(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_set_proxy,
        mock_smt_is_equivalent,
        mock_has_ipv6_access,
        mock_replace_hosts_entry,
    ):
        mock_set_proxy.return_value = True
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = True
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.side_effect = [False, True]
        mock_smt_is_equivalent.return_value = True
        mock_os_path_exists.return_value = True
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_has_ipv6_access.return_value = True
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
            assert sys_exit.value.code == 0

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_reg_rmt_scc_as_proxy(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_set_proxy,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.side_effect = [False, True]
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.return_value = True
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
            assert sys_exit.value.code == 0
        # reset for the forced registration and for the region change
        assert mock_reset.call_count == 2

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_reg_no_executable_found(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_set_proxy,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, False, False]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
            assert 'No registration executable found' in self._caplog.text
            assert sys_exit.value.code == 1
        # reset for the forced registration and for the region change
        assert mock_reset.call_count == 2

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.is_registration_supported')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_registration_not_supported(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_is_registration_supported,
        mock_set_proxy,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_set_proxy.return_value = False
        mock_os_path_exists.side_effect = [True, False]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = False
        mock_is_registration_supported.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
        assert sys_exit.value.code == 0
        # reset for the forced registration and for the region change
        assert mock_reset.call_count == 2

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_reg_no_products_installed(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_set_proxy,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_set_proxy.return_value = False
        mock_os_path_exists.side_effect = [True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = None
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
        assert 'No products installed on system' in self._caplog.text
        assert sys_exit.value.code == 1
        mock_reset.assert_called()

    @patch('os.unlink')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_reg_cert_import_failed(
        self,
        mock_reset,
        mock_clean_cache,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_register_product,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_set_proxy,
        mock_os_unlink,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_set_proxy.return_value = False
        mock_os_path_exists.side_effect = [True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'foo'
        mock_import_smt_cert.return_value = False
        with raises(SystemExit) as sys_exit:
            with tempfile.TemporaryDirectory(suffix='foo') as tdir:
                with patch(
                    'cloudregister.registerutils.REGISTRATION_DATA_DIR',
                    new=tdir,
                ):
                    register_cloud_guest.main(fake_args, Mock())
        assert sys_exit.value.code == 1
        # the update server without certificate is skipped, no
        # registration is attempted
        assert not mock_register_product.called
        assert (
            'Importing the certificate of 1.2.3.5|None failed, skipping it'
            in self._caplog.text
        )
        assert 'Registration failed(baseproduct)' in self._caplog.text
        # reset for the forced registration and for the region change
        assert mock_reset.call_count == 2

    @patch('os.unlink')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_baseprod_registration_failed(
        self,
        mock_reset,
        mock_clean_cache,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_proxy,
        mock_os_unlink,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_set_proxy.return_value = False
        mock_os_path_exists.side_effect = [True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'foo'
        mock_import_smt_cert.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.return_value = prod_reg_type(
            returncode=67, output='registration code', error='stderr'
        )
        with raises(SystemExit) as sys_exit:
            with tempfile.TemporaryDirectory(suffix='foo') as tdir:
                with patch(
                    'cloudregister.registerutils.REGISTRATION_DATA_DIR',
                    new=tdir,
                ):
                    register_cloud_guest.main(fake_args, Mock())
        assert 'Baseproduct registration failed' in self._caplog.text
        assert 'Registration failed(baseproduct)' in self._caplog.text
        # the process exits with the return code of the registration
        assert sys_exit.value.code == 67
        # the caller of register_base_product cleans up
        mock_deregister_non_free_extensions.assert_called_once_with()
        mock_deregister_from_update_infrastructure.assert_called_once_with()
        mock_deregister_from_SCC.assert_called_once_with()
        mock_clean_cache.assert_called_once_with()
        # reset for the forced registration and for the region change
        assert mock_reset.call_count == 2

    @patch('cloudregister.registerutils._remove_state_file')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_baseprod_registration_ok_failed_extensions(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_set_proxy,
        mock_remove_state_file,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'foo'
        mock_import_smt_cert.return_value = True
        mock_remove_state_file.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.return_value = prod_reg_type(
            returncode=0, output='registration code', error='stderr'
        )
        response = Response()
        response.status_code = requests.codes.forbidden
        response.reason = 'Because nope'
        response.content = str(json.dumps('no accessio')).encode()
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_set_proxy.return_value = False
        with raises(SystemExit) as sys_exit:
            with tempfile.TemporaryDirectory(suffix='foo') as tdir:
                with patch(
                    'cloudregister.registerutils.REGISTRATION_DATA_DIR',
                    new=tdir,
                ):
                    register_cloud_guest.main(fake_args, Mock())
        assert (
            'Unable to obtain product information from server "1.2.3.5,None"'
            in self._caplog.text
        )
        assert 'Unable to register modules, exiting.' in self._caplog.text
        assert sys_exit.value.code == 1
        mock_reset.assert_called()

    @patch('cloudregister.registerutils.set_registration_completed_flag')
    @patch('cloudregister.registerutils.has_nvidia_support')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('os.unlink')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_guest_force_module_registration_failed(
        self,
        mock_reset,
        mock_clean_cache,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_os_unlink,
        mock_set_proxy,
        mock_has_nvidia_support,
        mock_set_registration_completed_flag,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        mock_has_nvidia_support.return_value = False
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, True, True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'SLES-LTSS/15.4/x86_64'
        mock_import_smt_cert.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.side_effect = [
            prod_reg_type(returncode=0, output='all OK', error='stderr'),
            prod_reg_type(
                returncode=6, output='registration code', error='stderr'
            ),
        ]
        response = Response()
        response.status_code = requests.codes.ok
        json_mock = Mock()
        json_mock.return_value = {
            'id': 2001,
            'name': 'SUSE Linux Enterprise Server',
            'identifier': 'SLES',
            'former_identifier': 'SLES',
            'version': '15.4',
            'release_type': None,
            'release_stage': 'released',
            'arch': 'x86_64',
            'friendly_name': 'SUSE Linux Enterprise Server 15 SP4 x86_64',
            'product_class': '30',
            'extensions': [
                {
                    'id': 23,
                    'name': 'SUSE Linux Enterprise Server LTSS',
                    'identifier': 'SLES-LTSS',
                    'former_identifier': 'SLES-LTSS',
                    'version': '15.4',
                    'release_type': None,
                    'release_stage': 'released',
                    'arch': 'x86_64',
                    'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                    'product_class': 'SLES15-SP4-LTSS-X86',
                    'free': False,
                    'repositories': [],
                    'product_type': 'extension',
                    'extensions': [],
                    'recommended': False,
                    'available': True,
                }
            ],
        }
        response.json = json_mock
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_set_proxy.return_value = False
        mock_get_register_cmd.return_value = '/usr/sbin/SUSEConnect'
        # A failed module registration does not fail the registration
        # of the system, the process continues and does not exit
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR',
                new=tdir,
            ):
                register_cloud_guest.main(fake_args, Mock())
        assert 'Following module registration(s) failed' in self._caplog.text
        assert 'Registration succeeded' in self._caplog.text
        mock_set_registration_completed_flag.assert_called_once_with()
        mock_deregister_from_SCC.assert_not_called()
        # reset for the forced registration and for the region change
        assert mock_reset.call_count == 2

    @patch('cloudregister.registerutils.set_registration_completed_flag')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registercloudguest.urllib.parse.urlparse')
    @patch('cloudregister.registerutils.enable_repository')
    @patch('cloudregister.registerutils.exec_subprocess')
    @patch('cloudregister.registerutils.get_repo_url')
    @patch('cloudregister.registerutils.find_repos')
    @patch('cloudregister.registerutils.has_nvidia_support')
    @patch('os.unlink')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_baseprod_registration_ok_extensions_ok_complete(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_os_unlink,
        mock_has_nvidia_support,
        mock_find_repos,
        mock_get_repo_url,
        mock_exec_subprocess,
        mock_enable_repo,
        mock_urlparse,
        mock_set_proxy,
        mock_set_registration_completed_flag,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )

        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='1.2.3.5',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, True, True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'SLES-LTSS/15.4/x86_64'
        mock_import_smt_cert.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.side_effect = [
            prod_reg_type(returncode=0, output='all OK', error='stderr'),
            prod_reg_type(
                returncode=0, output='registration code', error='stderr'
            ),
        ]
        response = Response()
        response.status_code = requests.codes.ok
        json_mock = Mock()
        json_mock.return_value = {
            'id': 2001,
            'name': 'SUSE Linux Enterprise Server',
            'identifier': 'SLES',
            'former_identifier': 'SLES',
            'version': '15.4',
            'release_type': None,
            'release_stage': 'released',
            'arch': 'x86_64',
            'friendly_name': 'SUSE Linux Enterprise Server 15 SP4 x86_64',
            'product_class': '30',
            'extensions': [
                {
                    'id': 23,
                    'name': 'SUSE Linux Enterprise Server LTSS',
                    'identifier': 'SLES-LTSS',
                    'former_identifier': 'SLES-LTSS',
                    'version': '15.4',
                    'release_type': None,
                    'release_stage': 'released',
                    'arch': 'x86_64',
                    'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                    'product_class': 'SLES15-SP4-LTSS-X86',
                    'free': False,
                    'repositories': [],
                    'product_type': 'extension',
                    'extensions': [],
                    'recommended': False,
                    'available': True,
                }
            ],
        }
        response.json = json_mock
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_get_register_cmd.return_value = '/usr/sbin/SUSEConnect'
        mock_has_nvidia_support.return_value = True
        mock_find_repos.return_value = ['repo_a', 'repo_b']
        mock_get_repo_url.return_value = (
            'plugin:/susecloud?credentials=Basesystem_Module_x86_64&'
            'path=/repo/SUSE/Updates/SLE-Module-Basesystem/15-SP4/x86_64/update/'
        )
        mock_exec_subprocess.return_value = ('', '', 0)
        mock_urlparse.return_value = ParseResult(
            scheme='https',
            netloc='susecloud.net:443',
            path='/some/repo',
            params='',
            query='highlight=params',
            fragment='url-parsing',
        )
        mock_set_proxy.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                assert register_cloud_guest.main(fake_args, Mock()) is None
        assert 'Forced new registration' in self._caplog.text
        assert (
            'Using user specified SMT server:\n\n\t"IP:1.2.3.5"\n\t"'
            in self._caplog.text
        )
        assert (
            'Region change detected, registering to new servers'
            in self._caplog.text
        )

    @patch('cloudregister.registerutils.set_registration_completed_flag')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registercloudguest.urllib.parse.urlparse')
    @patch('cloudregister.registerutils.enable_repository')
    @patch('cloudregister.registerutils.exec_subprocess')
    @patch('cloudregister.registerutils.get_repo_url')
    @patch('cloudregister.registerutils.find_repos')
    @patch('cloudregister.registerutils.has_nvidia_support')
    @patch('os.unlink')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_baseprod_ok_recommended_extensions_ok_complete(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_os_unlink,
        mock_has_nvidia_support,
        mock_find_repos,
        mock_get_repo_url,
        mock_exec_subprocess,
        mock_enable_repo,
        mock_urlparse,
        mock_set_proxy,
        mock_set_registration_completed_flag,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='fc00::1',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, True, True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'SLES-LTSS/15.4/x86_64'
        mock_import_smt_cert.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.side_effect = [
            prod_reg_type(returncode=0, output='all OK', error='stderr'),
            prod_reg_type(
                returncode=0, output='registration code', error='stderr'
            ),
        ]
        response = Response()
        response.status_code = requests.codes.ok
        json_mock = Mock()
        json_mock.return_value = {
            'id': 2001,
            'name': 'SUSE Linux Enterprise Server',
            'identifier': 'SLES',
            'former_identifier': 'SLES',
            'version': '15.4',
            'release_type': None,
            'release_stage': 'released',
            'arch': 'x86_64',
            'friendly_name': 'SUSE Linux Enterprise Server 15 SP4 x86_64',
            'product_class': '30',
            'extensions': [
                {
                    'id': 23,
                    'name': 'SUSE Linux Enterprise Server LTSS',
                    'identifier': 'SLES-LTSS',
                    'former_identifier': 'SLES-LTSS',
                    'version': '15.4',
                    'release_type': None,
                    'release_stage': 'released',
                    'arch': 'x86_64',
                    'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                    'product_class': 'SLES15-SP4-LTSS-X86',
                    'free': False,
                    'repositories': [],
                    'product_type': 'extension',
                    'extensions': [],
                    'recommended': True,
                    'available': True,
                }
            ],
        }
        response.json = json_mock
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_get_register_cmd.return_value = '/usr/sbin/SUSEConnect'
        mock_has_nvidia_support.return_value = True
        mock_find_repos.return_value = ['repo_a', 'repo_b']
        mock_get_repo_url.return_value = (
            'plugin:/susecloud?credentials=Basesystem_Module_x86_64&'
            'path=/repo/SUSE/Updates/SLE-Module-Basesystem/15-SP4/x86_64/update/'
        )
        mock_exec_subprocess.return_value = ['', '1', 1]
        mock_urlparse.return_value = ParseResult(
            scheme='https',
            netloc='susecloud.net:443',
            path='/some/repo',
            params='',
            query='highlight=params',
            fragment='url-parsing',
        )
        mock_set_proxy.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                assert register_cloud_guest.main(fake_args, Mock()) is None
        assert 'Forced new registration' in self._caplog.text
        assert (
            'Using user specified SMT server:\n\n\t"IP:fc00::1"\n\t"'
            in self._caplog.text
        )
        assert (
            'Region change detected, registering to new servers'
            in self._caplog.text
        )
        assert (
            'Cannot reach host: "susecloud.net", will not enable repo "repo_a"'
            in self._caplog.text
        )

    @patch('cloudregister.registerutils.create_state_dir')
    @patch('cloudregister.registerutils._remove_state_file')
    @patch('cloudregister.registerutils.set_registration_completed_flag')
    @patch('os.system')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registercloudguest.urllib.parse.urlparse')
    @patch('cloudregister.registerutils.enable_repository')
    @patch('cloudregister.registerutils.exec_subprocess')
    @patch('cloudregister.registerutils.get_repo_url')
    @patch('cloudregister.registerutils.find_repos')
    @patch('cloudregister.registerutils.has_nvidia_support')
    @patch('os.unlink')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_reg_cloud_baseprod_ok_recommended_extensions_failed_is_transactional(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_os_unlink,
        mock_has_nvidia_support,
        mock_find_repos,
        mock_get_repo_url,
        mock_exec_subprocess,
        mock_enable_repo,
        mock_urlparse,
        mock_set_proxy,
        mock_os_system,
        mock_set_registration_completed_flag,
        mock_remove_state_file,
        mock_create_state_dir,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='fc00::1',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, False, True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'SLES-LTSS-FOO/15.4/x86_64'
        mock_import_smt_cert.return_value = True
        mock_remove_state_file.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.side_effect = [
            prod_reg_type(returncode=0, output='all OK', error='stderr'),
            prod_reg_type(
                returncode=67, output='registration code', error='stderr'
            ),
        ]
        response = Response()
        response.status_code = requests.codes.ok
        json_mock = Mock()
        json_mock.return_value = {
            'id': 2001,
            'name': 'SUSE Linux Enterprise Server',
            'identifier': 'SLES',
            'former_identifier': 'SLES',
            'version': '15.4',
            'release_type': None,
            'release_stage': 'released',
            'arch': 'x86_64',
            'friendly_name': 'SUSE Linux Enterprise Server 15 SP4 x86_64',
            'product_class': '30',
            'extensions': [
                {
                    'id': 23,
                    'name': 'SUSE Linux Enterprise Server LTSS Foo',
                    'identifier': 'SLES-LTSS-FOO',
                    'former_identifier': 'SLES-LTSS-FOO',
                    'version': '15.4',
                    'release_type': None,
                    'release_stage': 'released',
                    'arch': 'x86_64',
                    'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                    'product_class': 'SLES15-SP4-LTSS-FOO-X86',
                    'free': False,
                    'repositories': [],
                    'product_type': 'extension',
                    'extensions': [],
                    'recommended': False,
                    'available': True,
                }
            ],
        }
        response.json = json_mock
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_get_register_cmd.return_value = '/usr/sbin/SUSEConnect'
        mock_has_nvidia_support.return_value = False
        mock_find_repos.return_value = ['repo_a', 'repo_b']
        mock_get_repo_url.return_value = (
            'plugin:/susecloud?credentials=Basesystem_Module_x86_64&'
            'path=/repo/SUSE/Updates/SLE-Module-Basesystem/15-SP4/x86_64/update/'
        )
        findmnt_return = (
            b'{"filesystems": [{"target": "/","source": '
            + b'"/dev/sda3","fstype": "xfs","options": "ro"}]}'
        )
        mock_exec_subprocess.return_value = (findmnt_return, b'', 0)
        mock_os_path_exists.reset_mock()
        mock_os_path_exists.return_value = True
        mock_urlparse.return_value = ParseResult(
            scheme='https',
            netloc='susecloud.net:443',
            path='/some/repo',
            params='',
            query='highlight=params',
            fragment='url-parsing',
        )
        mock_set_proxy.return_value = False

        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registercloudguest.REGISTRATION_DATA_DIR',
                new=tdir,
            ):
                assert register_cloud_guest.main(fake_args, Mock()) is None

        assert 'Registration succeeded' in self._caplog.text
        assert (
            'There are products that were not registered' in self._caplog.text
        )
        assert 'transactional-update register -p' in self._caplog.text
        assert 'SLES-LTSS-FOO/15.4/x86_64' in self._caplog.text
        assert '-r ADDITIONAL REGCODE' in self._caplog.text

    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registercloudguest.get_responding_update_servers')
    @patch('cloudregister.registerutils.is_registration_supported')
    @patch('cloudregister.registerutils.fetch_smt_data')
    @patch('cloudregister.registercloudguest.urllib.parse.urlparse')
    @patch('cloudregister.registerutils.enable_repository')
    @patch('cloudregister.registerutils.exec_subprocess')
    @patch('cloudregister.registerutils.get_repo_url')
    @patch('cloudregister.registerutils.find_repos')
    @patch('cloudregister.registerutils.has_nvidia_support')
    @patch('os.unlink')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_register_cloud_baseprod_ok_recommended_extensions_ok_complete_no_ip(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_os_unlink,
        mock_has_nvidia_support,
        mock_find_repos,
        mock_get_repo_url,
        mock_exec_subprocess,
        mock_enable_repo,
        mock_urlparse,
        mock_fetch_smt_data,
        mock_is_reg_supported,
        mock_get_responding_update_servers,
        mock_set_proxy,
    ):
        mock_set_proxy.return_value = False
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_fetch_smt_data.return_value = etree.fromstring(smt_data_ipv46)
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            email=None,
            user_smt_ip=None,
            user_smt_fqdn=None,
            user_smt_fp=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_is_reg_supported.return_value = False
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = True
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, False, True, True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'SLES-LTSS/15.4/x86_64'
        mock_import_smt_cert.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.side_effect = [
            prod_reg_type(returncode=0, output='all OK', error='stderr'),
            prod_reg_type(
                returncode=0, output='registration code', error='stderr'
            ),
        ]
        response = Response()
        response.status_code = requests.codes.ok
        json_mock = Mock()
        json_mock.return_value = {
            'id': 2001,
            'name': 'SUSE Linux Enterprise Server',
            'identifier': 'SLES',
            'former_identifier': 'SLES',
            'version': '15.4',
            'release_type': None,
            'release_stage': 'released',
            'arch': 'x86_64',
            'friendly_name': 'SUSE Linux Enterprise Server 15 SP4 x86_64',
            'product_class': '30',
            'extensions': [
                {
                    'id': 23,
                    'name': 'SUSE Linux Enterprise Server LTSS',
                    'identifier': 'SLES-LTSS',
                    'former_identifier': 'SLES-LTSS',
                    'version': '15.4',
                    'release_type': None,
                    'release_stage': 'released',
                    'arch': 'x86_64',
                    'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                    'product_class': 'SLES15-SP4-LTSS-X86',
                    'free': False,
                    'repositories': [],
                    'product_type': 'extension',
                    'extensions': [],
                    'recommended': True,
                    'available': True,
                }
            ],
        }
        response.json = json_mock
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_get_register_cmd.return_value = '/usr/sbin/SUSEConnect'
        mock_has_nvidia_support.return_value = True
        mock_find_repos.return_value = ['repo_a', 'repo_b']
        mock_get_repo_url.return_value = (
            'plugin:/susecloud?credentials=Basesystem_Module_x86_64&'
            'path=/repo/SUSE/Updates/SLE-Module-Basesystem/15-SP4/x86_64/update/'
        )
        mock_exec_subprocess.side_effect = ['', '', 0]
        mock_urlparse.return_value = ParseResult(
            scheme='https',
            netloc='susecloud.net:443',
            path='/some/repo',
            params='',
            query='highlight=params',
            fragment='url-parsing',
        )
        registration_target = Mock()
        mock_get_responding_update_servers.return_value = [registration_target]
        with raises(SystemExit) as sys_exit:
            with patch('builtins.open', mock_open()):
                with tempfile.TemporaryDirectory(suffix='foo') as tdir:
                    with patch(
                        'cloudregister.registerutils.REGISTRATION_DATA_DIR',
                        new=tdir,
                    ):
                        register_cloud_guest.main(fake_args, Mock())
        assert sys_exit.value.code == 0
        assert (
            'Region change detected, registering to new servers'
            in self._caplog.text
        )
        mock_get_responding_update_servers.assert_called_once()

    @patch('cloudregister.registerutils.register_product')
    def test_register_modules(self, mock_register_product):
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )

        mock_register_product.return_value = prod_reg_type(
            returncode=67, output='registration code', error='stderr'
        )
        extensions = [
            {
                'id': 23,
                'name': 'SUSE Linux Enterprise Server LTSS',
                'identifier': 'SLES-LTSS',
                'former_identifier': 'SLES-LTSS',
                'version': '15.4',
                'release_type': None,
                'release_stage': 'released',
                'arch': 'x86_64',
                'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                'product_class': 'SLES15-SP4-LTSS-X86',
                'free': False,
                'repositories': [],
                'product_type': 'extension',
                'extensions': [],
                'recommended': False,
                'available': True,
            }
        ]
        assert (
            register_cloud_guest.register_modules(
                extensions,
                ['SLES-LTSS/15.4/x86_64'],
                'reg_target',
                'path',
                [],
                [],
            )
            == 67
        )

    @patch('cloudregister.registerutils.register_product')
    def test_register_modules_failed_credentials(self, mock_register_product):
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )

        mock_register_product.return_value = prod_reg_type(
            returncode=67,
            output='',
            error='missing system credentials try again',
        )
        extensions = [
            {
                'id': 23,
                'name': 'SUSE Linux Enterprise Server LTSS',
                'identifier': 'SLES-LTSS',
                'former_identifier': 'SLES-LTSS',
                'version': '15.4',
                'release_type': None,
                'release_stage': 'released',
                'arch': 'x86_64',
                'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                'product_class': 'SLES15-SP4-LTSS-X86',
                'free': False,
                'repositories': [],
                'product_type': 'extension',
                'extensions': [],
                'recommended': False,
                'available': True,
            }
        ]
        assert (
            register_cloud_guest.register_modules(
                extensions,
                ['SLES-LTSS/15.4/x86_64'],
                'reg_target',
                'path',
                [],
                [],
            )
            == 67
        )

    @patch('cloudregister.registerutils.register_product')
    def test_register_modules_undetermined(self, mock_register_product):
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )

        mock_register_product.return_value = prod_reg_type(
            returncode=67, output='', error='some other problem'
        )
        extensions = [
            {
                'id': 23,
                'name': 'SUSE Linux Enterprise Server LTSS',
                'identifier': 'SLES-LTSS',
                'former_identifier': 'SLES-LTSS',
                'version': '15.4',
                'release_type': None,
                'release_stage': 'released',
                'arch': 'x86_64',
                'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                'product_class': 'SLES15-SP4-LTSS-X86',
                'free': False,
                'repositories': [],
                'product_type': 'extension',
                'extensions': [],
                'recommended': False,
                'available': True,
            }
        ]
        # the registration status of a failure that is not related to
        # the registration code is handed back to the caller
        assert (
            register_cloud_guest.register_modules(
                extensions,
                ['SLES-LTSS/15.4/x86_64'],
                'reg_target',
                'path',
                [],
                [],
            )
            == 67
        )
        assert 'undetermined' in self._caplog.text

    @patch('cloudregister.registerutils.is_registry_registered')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.set_registries_conf_docker')
    @patch('os.path.exists')
    def test_setup_registry_registered(
        self,
        mock_os_path_exists,
        mock_set_registries_conf_docker,
        mock_get_credentials,
        mock_get_credentials_file,
        mock_is_registry_registered,
    ):
        mock_os_path_exists.return_value = True
        mock_set_registries_conf_docker.return_value = False
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_credentials.return_value = 'foo', 'bar'
        mock_is_registry_registered.return_value = True
        with patch('sys.exit'):
            register_cloud_guest.setup_registry(smt_server)
        mock_set_registries_conf_docker.assert_called_once_with(
            'registry-ec2.susecloud.net'
        )
        mock_set_registries_conf_docker.return_value = True
        mock_set_registries_conf_docker.reset_mock()
        register_cloud_guest.setup_registry(smt_server)
        mock_set_registries_conf_docker.assert_called_once_with(
            'registry-ec2.susecloud.net'
        )

    @patch('cloudregister.registerutils.clean_registry_setup')
    @patch('cloudregister.registerutils.prepare_registry_setup')
    @patch('cloudregister.registerutils.is_registry_registered')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    def test_setup_clean_registry(
        self,
        mock_get_credentials,
        mock_get_credentials_file,
        mock_is_registry_registered,
        mock_prepare_registry_setup,
        mock_clean_registry_setup,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_credentials.return_value = 'foo', 'bar'
        mock_is_registry_registered.return_value = False
        mock_prepare_registry_setup.return_value = False
        assert register_cloud_guest.setup_registry(smt_server) is False

    @patch('cloudregister.registerutils.prepare_registry_setup')
    @patch('cloudregister.registerutils.set_registries_conf_podman')
    @patch('cloudregister.registerutils.set_registries_conf_docker')
    @patch('cloudregister.registerutils.set_registry_fqdn_suma')
    @patch('cloudregister.registerutils.is_suma_instance')
    @patch('cloudregister.registerutils.is_registry_registered')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.is_docker_present')
    def test_setup_registry_ok(
        self,
        mock_is_docker_present,
        mock_get_credentials,
        mock_get_credentials_file,
        mock_is_registry_registered,
        mock_is_suma_instance,
        mock_set_registry_fqdn_suma,
        mock_set_registries_conf_docker,
        mock_set_registries_conf_podman,
        mock_prepare_registry_setup,
    ):
        mock_is_docker_present.return_value = True
        mock_is_suma_instance.return_value = True
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_credentials.return_value = 'foo', 'bar'
        mock_is_registry_registered.return_value = False
        mock_prepare_registry_setup.return_value = True
        mock_set_registries_conf_podman.return_value = True
        mock_set_registries_conf_docker.return_value = True
        mock_set_registry_fqdn_suma.return_value = True
        assert register_cloud_guest.setup_registry(smt_server) is True
        mock_set_registries_conf_podman.assert_called_once_with(
            'registry-ec2.susecloud.net'
        )
        mock_set_registries_conf_docker.assert_called_once_with(
            'registry-ec2.susecloud.net'
        )
        mock_set_registry_fqdn_suma.assert_called_once_with(
            'registry-ec2.susecloud.net'
        )

    @patch('cloudregister.registerutils.prepare_registry_setup')
    @patch('cloudregister.registerutils.set_registries_conf_podman')
    @patch('cloudregister.registerutils.set_registries_conf_docker')
    @patch('cloudregister.registerutils.set_registry_fqdn_suma')
    @patch('cloudregister.registerutils.is_suma_instance')
    @patch('cloudregister.registerutils.is_registry_registered')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.is_docker_present')
    def test_setup_registry_ok_without_docker(
        self,
        mock_is_docker_present,
        mock_get_credentials,
        mock_get_credentials_file,
        mock_is_registry_registered,
        mock_is_suma_instance,
        mock_set_registry_fqdn_suma,
        mock_set_registries_conf_docker,
        mock_set_registries_conf_podman,
        mock_prepare_registry_setup,
    ):
        mock_is_docker_present.return_value = False
        mock_is_suma_instance.return_value = True
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_credentials.return_value = 'foo', 'bar'
        mock_is_registry_registered.return_value = False
        mock_prepare_registry_setup.return_value = True
        mock_set_registries_conf_podman.return_value = True
        mock_set_registry_fqdn_suma.return_value = True
        assert register_cloud_guest.setup_registry(smt_server) is True
        assert not mock_set_registries_conf_docker.called

    def test_get_responding_update_servers_error(self):
        with raises(SystemExit) as sys_exit:
            assert register_cloud_guest.get_responding_update_servers([])
        assert sys_exit.value.code == 1
        assert 'No response from: []' in self._caplog.text

    @staticmethod
    def _mock_update_server(ipv4, ipv6, responsive):
        smt_server = Mock()
        smt_server.get_ipv4.return_value = ipv4
        smt_server.get_ipv6.return_value = ipv6
        smt_server.is_responsive.return_value = responsive
        return smt_server

    def test_get_responding_update_servers(self):
        failed = self._mock_update_server('1.1.1.1', 'fc00::1', False)
        first_responding = self._mock_update_server('2.2.2.2', 'fc00::2', True)
        next_responding = self._mock_update_server('3.3.3.3', 'fc00::3', True)
        # all servers are tested, the responding ones are returned
        # in the given order
        assert register_cloud_guest.get_responding_update_servers(
            [failed, first_responding, next_responding]
        ) == [first_responding, next_responding]

    def test_get_responding_update_servers_none_responding(self):
        with raises(SystemExit) as sys_exit:
            register_cloud_guest.get_responding_update_servers(
                [
                    self._mock_update_server('1.1.1.1', 'fc00::1', False),
                    self._mock_update_server('2.2.2.2', None, False),
                ]
            )
        assert sys_exit.value.code == 1
        assert (
            "No response from: [('1.1.1.1', 'fc00::1'), ('2.2.2.2', None)]"
            in self._caplog.text
        )

    @patch('cloudregister.registerutils.get_product_tree')
    def test_setup_ltss_registration_no_product(self, mock_get_product_tree):
        mock_get_product_tree.return_value = None
        with raises(SystemExit) as sys_exit:
            register_cloud_guest.setup_ltss_registration(
                'target', 'regcode', 'instance_filepath'
            )
        assert sys_exit.value.code == 1
        assert (
            'Cannot find baseproduct registration for LTSS' in self._caplog.text
        )

    @patch('os.listdir')
    @patch('os.path.isdir')
    @patch('cloudregister.registerutils.get_product_tree')
    def test_setup_ltss_registration_registered(
        self, mock_get_product_tree, mock_os_path_isdir, mock_os_listdir
    ):
        mock_get_product_tree.return_value = True
        mock_os_path_isdir.return_value = True
        mock_os_listdir.return_value = ['LTSS']
        assert (
            register_cloud_guest.setup_ltss_registration(
                'target', 'regcode', 'instance_filepath'
            )
            is None
        )
        assert 'Running LTSS registration...' in self._caplog.text
        assert 'LTSS registration succeeded' in self._caplog.text

    @patch('cloudregister.registerutils.register_product')
    @patch('os.listdir')
    @patch('os.path.isdir')
    @patch('cloudregister.registerutils.get_product_tree')
    def test_setup_ltss_registration_registration_ok(
        self,
        mock_get_product_tree,
        mock_os_path_isdir,
        mock_os_listdir,
        mock_register_product,
    ):
        mock_os_path_isdir.return_value = True
        mock_os_listdir.return_value = ['foo']
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.return_value = prod_reg_type(
            returncode=0, output='all OK', error='stderr'
        )
        assert (
            register_cloud_guest.setup_ltss_registration(
                'target', 'regcode', 'instance_filepath'
            )
            is None
        )
        assert 'Running LTSS registration...' in self._caplog.text
        assert 'LTSS registration succeeded' in self._caplog.text

    @patch('cloudregister.registerutils.register_product')
    @patch('os.listdir')
    @patch('os.path.isdir')
    @patch('cloudregister.registerutils.get_product_tree')
    def test_setup_ltss_registration_registration_failed(
        self,
        mock_get_product_tree,
        mock_os_path_isdir,
        mock_os_listdir,
        mock_register_product,
    ):
        mock_os_path_isdir.return_value = True
        mock_os_listdir.return_value = ['foo']
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.return_value = prod_reg_type(
            returncode=7, output='not OK', error='stderr'
        )
        with raises(SystemExit) as sys_exit:
            register_cloud_guest.setup_ltss_registration(
                'target', 'regcode', 'instance_filepath'
            )
        assert sys_exit.value.code == 1
        assert 'LTSS registration failed' in self._caplog.text
        assert 'not OK' in self._caplog.text

    @patch('cloudregister.registerutils.register_product')
    @patch('os.listdir')
    @patch('os.path.isdir')
    @patch('cloudregister.registerutils.get_product_tree')
    def test_setup_ltss_registration_registration_failed_error_message(
        self,
        mock_get_product_tree,
        mock_os_path_isdir,
        mock_os_listdir,
        mock_register_product,
    ):
        mock_os_path_isdir.return_value = True
        mock_os_listdir.return_value = ['foo']
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        error_message = (
            "\nError: Registration server returned "
            "'The subscription with registration code 'FOO-CODE'"
            "is wrong'' (422)"
        )

        mock_register_product.return_value = prod_reg_type(
            returncode=7, output=error_message, error='stderr'
        )
        with raises(SystemExit) as sys_exit:
            register_cloud_guest.setup_ltss_registration(
                'target', 'regcode', 'instance_filepath'
            )
        assert sys_exit.value.code == 1
        assert 'LTSS registration failed' in self._caplog.text
        assert 'is wrong' in self._caplog.text

    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('cloudregister.registerutils.write_instance_data')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.clear_new_registration_flag')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    def test_register_base_product(
        self,
        mock_set_rmt_as_scc_proxy_flag,
        mock_clear_new_registration_flag,
        mock_clean_hosts_file,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_clean_cache,
        mock_add_hosts_entry,
        mock_register_product,
        mock_write_instance_data,
        mock_set_as_current_smt,
        mock_import_smt_cert,
    ):
        mock_import_smt_cert.return_value = True
        prod_reg = Mock()
        prod_reg.returncode = 0
        prod_reg.output = 'zypper output'
        mock_register_product.return_value = prod_reg
        instance_data_filepath = 'some'
        commandline_args = Mock()
        responding_smt_servers = [Mock(), Mock()]
        # Test success case, the first update server is setup and
        # registered with
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                instance_data_filepath,
                commandline_args,
                responding_smt_servers,
            )
        )
        assert registered_target == responding_smt_servers[0]
        assert returncode == 0
        assert 'Baseproduct registration complete' in self._caplog.text
        mock_clear_new_registration_flag.assert_called_once_with()
        mock_set_rmt_as_scc_proxy_flag.assert_called_once_with()
        mock_import_smt_cert.assert_called_once_with(responding_smt_servers[0])
        mock_set_as_current_smt.assert_called_once_with(
            responding_smt_servers[0]
        )

        # Test error case
        mock_import_smt_cert.reset_mock()
        mock_set_as_current_smt.reset_mock()
        prod_reg.returncode = 1
        # The failure is handed to the caller, the method does not exit
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                instance_data_filepath,
                commandline_args,
                responding_smt_servers,
            )
        )
        assert returncode == 1
        assert 'Baseproduct registration failed' in self._caplog.text
        # the update server the registration was attempted with last
        assert registered_target == responding_smt_servers[1]
        # cleanup happened once, when the registration switched over to
        # the sibling update server. The cleanup for the final failure
        # is up to the caller
        mock_deregister_non_free_extensions.assert_called_once_with()
        mock_deregister_from_update_infrastructure.assert_called_once_with()
        mock_deregister_from_SCC.assert_called_once_with()
        # every update server is setup before its attempt
        assert mock_import_smt_cert.call_args_list == [
            call(responding_smt_servers[0]),
            call(responding_smt_servers[1]),
        ]
        assert mock_set_as_current_smt.call_args_list == [
            call(responding_smt_servers[0]),
            call(responding_smt_servers[1]),
        ]
        # the registration state, including the instance data, is kept
        # for the attempt with the sibling
        assert not mock_clean_cache.called
        assert not mock_write_instance_data.called
        assert [
            registration_call.kwargs['instance_data_filepath']
            for registration_call in mock_register_product.call_args_list[1:]
        ] == ['some', 'some']
        # the output of every failed attempt is logged
        assert self._caplog.text.count('zypper output') == 2

    @staticmethod
    def _update_server(ipv4):
        update_server = Mock()
        update_server.get_ipv4.return_value = ipv4
        update_server.get_ipv6.return_value = None
        update_server.get_domain_name.return_value = 'susecloud.net'
        return update_server

    @staticmethod
    def _attempted_update_servers(mock_register_product):
        return [
            registration_call.kwargs['registration_target']
            for registration_call in mock_register_product.call_args_list
        ]

    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('cloudregister.registerutils.write_instance_data')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.clear_new_registration_flag')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    def test_register_base_product_attempts_every_server_once(
        self,
        mock_set_rmt_as_scc_proxy_flag,
        mock_clear_new_registration_flag,
        mock_clean_hosts_file,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_clean_cache,
        mock_add_hosts_entry,
        mock_register_product,
        mock_write_instance_data,
        mock_set_as_current_smt,
        mock_import_smt_cert,
    ):
        mock_import_smt_cert.return_value = True
        mock_register_product.return_value = Mock(
            returncode=1, output='zypper output'
        )
        commandline_args = Mock()
        a, b, c = [
            self._update_server(ipv4)
            for ipv4 in ('1.1.1.1', '2.2.2.2', '3.3.3.3')
        ]
        for responding_smt_servers, attempted in [
            # the update servers are attempted from start to end
            ([a, b, c], [a, b, c]),
            ([b, a, c], [b, a, c]),
            # a single update server is attempted once, it is not
            # attempted forever
            ([a], [a]),
        ]:
            mock_register_product.reset_mock()
            registered_target, returncode = (
                register_cloud_guest.register_base_product(
                    'some',
                    commandline_args,
                    responding_smt_servers,
                )
            )
            assert returncode == 1
            assert (
                self._attempted_update_servers(mock_register_product)
                == attempted
            )
            assert registered_target == attempted[-1]

        # the attempts end with the first successful registration
        mock_register_product.reset_mock()
        mock_register_product.side_effect = [
            Mock(returncode=1, output='zypper output'),
            Mock(returncode=0, output='zypper output'),
        ]
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                'some', commandline_args, [a, b, c]
            )
        )
        assert returncode == 0
        assert registered_target == b
        assert self._attempted_update_servers(mock_register_product) == [a, b]

    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.clear_new_registration_flag')
    def test_register_base_product_sibling_cert_import_failed(
        self,
        mock_clear_new_registration_flag,
        mock_clean_hosts_file,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_add_hosts_entry,
        mock_register_product,
        mock_set_as_current_smt,
        mock_import_smt_cert,
    ):
        a, b, c = [
            self._update_server(ipv4)
            for ipv4 in ('1.1.1.1', '2.2.2.2', '3.3.3.3')
        ]
        mock_import_smt_cert.side_effect = lambda server: server is not b
        mock_register_product.side_effect = [
            Mock(returncode=1, output='zypper output'),
            Mock(returncode=0, output='zypper output'),
        ]
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                'some', Mock(email=None, reg_code=None), [a, b, c]
            )
        )
        # the update server without certificate is skipped, it does
        # not become the current update server
        assert returncode == 0
        assert registered_target == c
        assert self._attempted_update_servers(mock_register_product) == [a, c]
        assert mock_set_as_current_smt.call_args_list == [call(a), call(c)]
        assert (
            'Importing the certificate of 2.2.2.2|None failed, skipping it'
            in self._caplog.text
        )
        # the failed attempt with a was cleaned up once
        mock_deregister_from_SCC.assert_called_once_with()
        mock_clean_hosts_file.assert_called_once_with('susecloud.net')

        # the first update server is skipped as well, the attempts
        # continue with the next update server
        mock_register_product.reset_mock()
        mock_set_as_current_smt.reset_mock()
        mock_register_product.side_effect = [
            Mock(returncode=0, output='zypper output'),
        ]
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                'some', Mock(email=None, reg_code=None), [b, c]
            )
        )
        assert returncode == 0
        assert registered_target == c
        assert self._attempted_update_servers(mock_register_product) == [c]
        mock_set_as_current_smt.assert_called_once_with(c)

        # no update server can be setup, the registration fails without
        # an attempt and the first update server is returned
        mock_register_product.reset_mock()
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                'some', Mock(email=None, reg_code=None), [b]
            )
        )
        assert returncode == 1
        assert registered_target == b
        assert not mock_register_product.called

    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('cloudregister.registerutils.write_instance_data')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.clear_new_registration_flag')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    def test_register_base_product_invalid_regcode(
        self,
        mock_set_rmt_as_scc_proxy_flag,
        mock_clear_new_registration_flag,
        mock_clean_hosts_file,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_clean_cache,
        mock_add_hosts_entry,
        mock_register_product,
        mock_write_instance_data,
        mock_set_as_current_smt,
        mock_import_smt_cert,
    ):
        mock_import_smt_cert.return_value = True
        # An invalid registration code fails with every update server,
        # the siblings are not attempted
        mock_register_product.return_value = Mock(
            returncode=register_cloud_guest.SERVER_GENERAL_ERROR,
            output='Unknown Registration Code.',
        )
        commandline_args = Mock(reg_code='bogus')
        a, b = [self._update_server(ipv4) for ipv4 in ('1.1.1.1', '2.2.2.2')]
        registered_target, returncode = (
            register_cloud_guest.register_base_product(
                'some', commandline_args, [a, b]
            )
        )
        assert returncode == register_cloud_guest.SERVER_GENERAL_ERROR
        assert registered_target == a
        assert self._attempted_update_servers(mock_register_product) == [a]
        assert 'Unknown Registration Code.' in self._caplog.text
        mock_deregister_from_SCC.assert_not_called()

    @patch('cloudregister.registerutils.update_ca_chain')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_cache')
    @patch('cloudregister.registerutils.clean_all_standard')
    def test_cleanup(
        self,
        mock_clean_all_standard,
        mock_clean_cache,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_update_ca_chain,
    ):
        etc_content = Mock()
        var_cache_cloudregister_content = Mock()
        # cleanup with content manager(git)...
        register_cloud_guest.cleanup(
            etc_content, var_cache_cloudregister_content
        )
        mock_deregister_non_free_extensions.assert_called_once_with()
        mock_deregister_from_update_infrastructure.assert_called_once_with()
        mock_deregister_from_SCC.assert_called_once_with()
        etc_content.preserve_local_changes.assert_called_once_with()
        etc_content.cleanup.assert_called_once_with(with_patch=False)
        var_cache_cloudregister_content.cleanup.assert_called_once_with()
        # the trust store is updated for the removed certificates
        mock_update_ca_chain.assert_called_once_with(['update-ca-certificates'])

        # cleanup standard style
        mock_update_ca_chain.reset_mock()
        register_cloud_guest.cleanup()
        mock_clean_all_standard.assert_called_once_with()
        mock_update_ca_chain.assert_not_called()

    @patch('cloudregister.registerutils.update_ca_chain')
    @patch('cloudregister.registerutils.deregister_non_free_extensions')
    @patch('cloudregister.registerutils.deregister_from_update_infrastructure')
    @patch('cloudregister.registerutils.deregister_from_SCC')
    @patch('cloudregister.registerutils.clean_all_standard')
    def test_reset(
        self,
        mock_clean_all_standard,
        mock_deregister_from_SCC,
        mock_deregister_from_update_infrastructure,
        mock_deregister_non_free_extensions,
        mock_update_ca_chain,
    ):
        # without content manager the standard cleanup is used
        register_cloud_guest.reset()
        mock_clean_all_standard.assert_called_once_with()
        mock_deregister_from_SCC.assert_not_called()
        mock_update_ca_chain.assert_not_called()
        # with content manager(git) the system is deregistered and
        # the files are restored by the content manager
        mock_clean_all_standard.reset_mock()
        etc_content = Mock()
        var_cache_cloudregister_content = Mock()
        register_cloud_guest.reset(etc_content, var_cache_cloudregister_content)
        mock_clean_all_standard.assert_not_called()
        mock_deregister_non_free_extensions.assert_called_once_with()
        mock_deregister_from_update_infrastructure.assert_called_once_with()
        mock_deregister_from_SCC.assert_called_once_with()
        etc_content.preserve_local_changes.assert_called_once_with()
        etc_content.reset.assert_called_once_with(with_patch=False)
        var_cache_cloudregister_content.reset.assert_called_once_with()
        # the trust store is updated for the removed certificates
        mock_update_ca_chain.assert_called_once_with(['update-ca-certificates'])
        mock_deregister_from_SCC.reset_mock()
        register_cloud_guest.reset(etc_content)
        mock_deregister_from_SCC.assert_called_once_with()

    @patch('cloudregister.registerutils.clean_all_standard')
    @patch('cloudregister.registercloudguest.os.path.isfile')
    @patch('cloudregister.registercloudguest.Git.git_installed')
    @patch('cloudregister.registercloudguest.Git.git_managed')
    def test_use_content_management_git_not_installed(
        self,
        mock_git_managed,
        mock_git_installed,
        mock_os_path_isfile,
        mock_clean_all_standard,
    ):
        mock_git_installed.return_value = False
        # a registered system is not cleaned up for --force-new
        mock_git_managed.return_value = False
        mock_os_path_isfile.return_value = True
        args = SimpleNamespace(
            git=True, clean_up=False, force_new_registration=True
        )
        with raises(SystemExit) as issue:
            register_cloud_guest.use_content_management(args)
        assert issue.value.code == 1
        assert 'please install git' in self._caplog.text
        mock_clean_all_standard.assert_not_called()
        # a system which is not registered
        mock_os_path_isfile.return_value = False
        with raises(SystemExit):
            register_cloud_guest.use_content_management(args)
        # a git managed system can't be restored without git
        mock_git_managed.return_value = True
        args = SimpleNamespace(
            git=False, clean_up=True, force_new_registration=False
        )
        with raises(SystemExit):
            register_cloud_guest.use_content_management(args)
        # the standard cleanup of a system which is not git
        # managed does not require git
        mock_git_managed.return_value = False
        mock_os_path_isfile.return_value = True
        args.git = True
        assert register_cloud_guest.use_content_management(args) is False
        mock_clean_all_standard.assert_not_called()

    @patch('cloudregister.registerutils.clean_all_standard')
    @patch('cloudregister.registercloudguest.os.path.isfile')
    @patch('cloudregister.registercloudguest.Git.git_installed')
    @patch('cloudregister.registercloudguest.Git.git_managed')
    def test_use_content_management(
        self,
        mock_git_managed,
        mock_git_installed,
        mock_os_path_isfile,
        mock_clean_all_standard,
    ):
        mock_git_installed.return_value = True
        args = SimpleNamespace(
            git=False, clean_up=False, force_new_registration=False
        )
        # not requested and not managed
        mock_git_managed.return_value = False
        assert register_cloud_guest.use_content_management(args) is False
        # already managed
        mock_git_managed.return_value = True
        assert register_cloud_guest.use_content_management(args) is True
        # requested on a system which is not registered
        args.git = True
        mock_git_managed.return_value = False
        mock_os_path_isfile.return_value = False
        assert register_cloud_guest.use_content_management(args) is True
        # requested on a system registered without content management
        mock_os_path_isfile.return_value = True
        with raises(SystemExit) as issue:
            register_cloud_guest.use_content_management(args)
        assert issue.value.code == 1
        assert 'registered without git content management' in (
            self._caplog.text
        )
        mock_clean_all_standard.assert_not_called()
        # cleanup is done with the standard cleanup
        args.clean_up = True
        assert register_cloud_guest.use_content_management(args) is False
        mock_clean_all_standard.assert_not_called()
        # a new registration cleans up first
        args.clean_up = False
        args.force_new_registration = True
        assert register_cloud_guest.use_content_management(args) is True
        mock_clean_all_standard.assert_called_once_with()

    def test_done(self):
        etc_content = Mock()
        var_cache_cloudregister_content = Mock()
        register_cloud_guest.done(etc_content, var_cache_cloudregister_content)
        etc_content.done.assert_called_once_with()
        var_cache_cloudregister_content.done.assert_called_once_with()

    @patch('cloudregister.registerutils._remove_state_file')
    @patch('cloudregister.registerutils.set_registration_completed_flag')
    @patch('os.system')
    @patch('cloudregister.registerutils.set_proxy')
    @patch('cloudregister.registercloudguest.urllib.parse.urlparse')
    @patch('cloudregister.registerutils.enable_repository')
    @patch('cloudregister.registerutils.exec_subprocess')
    @patch('cloudregister.registerutils.get_repo_url')
    @patch('cloudregister.registerutils.find_repos')
    @patch('cloudregister.registerutils.has_nvidia_support')
    @patch('os.unlink')
    @patch('cloudregister.registerutils.get_credentials_file')
    @patch('cloudregister.registerutils.get_credentials')
    @patch('cloudregister.registerutils.get_product_tree')
    @patch('cloudregister.registerutils.requests.get')
    @patch('cloudregister.registerutils.set_rmt_as_scc_proxy_flag')
    @patch('cloudregister.registerutils.register_product')
    @patch('cloudregister.registerutils.import_smt_cert')
    @patch('cloudregister.registerutils.get_installed_products')
    @patch('cloudregister.registerutils.set_as_current_smt')
    @patch('os.access')
    @patch('cloudregister.registerutils.get_register_cmd')
    @patch('cloudregister.registerutils.update_rmt_cert')
    @patch('cloudregister.registerutils.has_registry_in_hosts')
    @patch('cloudregister.registerutils.add_hosts_entry')
    @patch('cloudregister.registerutils.clean_hosts_file')
    @patch('cloudregister.registerutils.has_rmt_in_hosts')
    @patch('cloudregister.registerutils.os.path.exists')
    @patch.object(SMT, 'is_responsive')
    @patch('cloudregister.registercloudguest.setup_ltss_registration')
    @patch('cloudregister.registercloudguest.setup_registry')
    @patch('cloudregister.registerutils.get_instance_data')
    @patch('cloudregister.registerutils.uses_rmt_as_scc_proxy')
    @patch('cloudregister.registerutils.has_region_changed')
    @patch('cloudregister.registerutils.store_smt_data')
    @patch('cloudregister.registerutils.get_current_smt')
    @patch('cloudregister.registerutils.set_new_registration_flag')
    @patch('cloudregister.registerutils.has_network_access_by_ip_address')
    @patch('cloudregister.registerutils.is_zypper_running')
    @patch('cloudregister.registerutils.write_framework_identifier')
    @patch('cloudregister.registerutils.get_available_smt_servers')
    @patch('os.makedirs')
    @patch('os.path.isdir')
    @patch('time.sleep')
    @patch('cloudregister.registerutils.get_config')
    @patch('cloudregister.registercloudguest.cleanup')
    @patch('cloudregister.registercloudguest.reset')
    def test_reg_cloud_baseprod_ok_setup_registry_failed(
        self,
        mock_reset,
        mock_cleanup,
        mock_get_config,
        mock_time_sleep,
        mock_os_path_isdir,
        mock_os_makedirs,
        mock_get_available_smt_servers,
        mock_write_framework_id,
        mock_is_zypper_running,
        mock_has_network_access,
        mock_set_new_registration_flag,
        mock_get_current_smt,
        mock_store_smt_data,
        mock_has_region_changed,
        mock_uses_rmt_as_scc_proxy,
        mock_get_instance_data,
        mock_setup_registry,
        mock_setup_ltss_registration,
        mock_smt_is_responsive,
        mock_os_path_exists,
        mock_has_rmt_in_hosts,
        mock_clean_hosts_file,
        mock_add_hosts_entry,
        mock_has_registry_in_hosts,
        mock_update_rmt_cert,
        mock_get_register_cmd,
        mock_os_access,
        mock_set_as_current_smt,
        mock_get_installed_products,
        mock_import_smt_cert,
        mock_register_product,
        mock_set_rmt_as_scc_proxy_flag,
        mock_requests_get,
        mock_get_product_tree,
        mock_get_creds,
        mock_get_creds_file,
        mock_os_unlink,
        mock_has_nvidia_support,
        mock_find_repos,
        mock_get_repo_url,
        mock_exec_subprocess,
        mock_enable_repo,
        mock_urlparse,
        mock_set_proxy,
        mock_os_system,
        mock_set_registration_completed_flag,
        mock_remove_state_file,
    ):
        smt_data_ipv46 = dedent(
            '''\
            <smtInfo fingerprint="AA:BB:CC:DD"
             SMTserverIP="1.2.3.5"
             SMTserverIPv6="fc00::1"
             SMTserverName="foo-ec2.susecloud.net"
             SMTregistryName="registry-ec2.susecloud.net"
             region="antarctica-1"/>'''
        )
        smt_server = SMT(etree.fromstring(smt_data_ipv46))
        mock_get_current_smt.return_value = smt_server
        fake_args = SimpleNamespace(
            clean_up=False,
            force_new_registration=True,
            user_smt_ip='fc00::1',
            user_smt_fqdn='foo-ec2.susecloud.net',
            user_smt_fp='AA:BB:CC:DD',
            email=None,
            reg_code='super_reg_code',
            delay_time=1,
            config_file='config_file',
            debug=True,
        )
        mock_os_path_isdir.return_value = False
        mock_is_zypper_running.return_value = False
        mock_get_available_smt_servers.return_value = []
        mock_has_network_access.return_value = True
        mock_has_region_changed.return_value = True
        mock_uses_rmt_as_scc_proxy.return_value = False
        mock_get_instance_data.return_value = None
        mock_smt_is_responsive.return_value = True
        mock_os_path_exists.side_effect = [True, False, True, True, True]
        mock_update_rmt_cert.return_value = True
        mock_has_rmt_in_hosts.return_value = False
        mock_has_registry_in_hosts.return_value = False
        mock_os_access.return_value = True
        mock_get_installed_products.return_value = 'SLES-LTSS-FOO/15.4/x86_64'
        mock_import_smt_cert.return_value = True
        mock_remove_state_file.return_value = True
        prod_reg_type = namedtuple(
            'prod_reg_type', ['returncode', 'output', 'error']
        )
        mock_register_product.side_effect = [
            prod_reg_type(returncode=0, output='all OK', error='stderr'),
            prod_reg_type(
                returncode=67, output='registration code', error='stderr'
            ),
        ]
        response = Response()
        response.status_code = requests.codes.ok
        json_mock = Mock()
        json_mock.return_value = {
            'id': 2001,
            'name': 'SUSE Linux Enterprise Server',
            'identifier': 'SLES',
            'former_identifier': 'SLES',
            'version': '15.4',
            'release_type': None,
            'release_stage': 'released',
            'arch': 'x86_64',
            'friendly_name': 'SUSE Linux Enterprise Server 15 SP4 x86_64',
            'product_class': '30',
            'extensions': [
                {
                    'id': 23,
                    'name': 'SUSE Linux Enterprise Server LTSS Foo',
                    'identifier': 'SLES-LTSS-FOO',
                    'former_identifier': 'SLES-LTSS-FOO',
                    'version': '15.4',
                    'release_type': None,
                    'release_stage': 'released',
                    'arch': 'x86_64',
                    'friendly_name': 'SUSE Linux Enterprise Server LTSS 15 SP4 x86_64',
                    'product_class': 'SLES15-SP4-LTSS-FOO-X86',
                    'free': False,
                    'repositories': [],
                    'product_type': 'extension',
                    'extensions': [],
                    'recommended': False,
                    'available': True,
                }
            ],
        }
        response.json = json_mock
        mock_requests_get.return_value = response
        mock_get_creds.return_value = 'SCC_foo', 'bar'
        base_product = dedent(
            '''\
            <?xml version="1.0" encoding="UTF-8"?>
            <product schemeversion="0">
              <vendor>SUSE</vendor>
              <name>SLES</name>
              <version>15.4</version>
              <baseversion>15</baseversion>
              <patchlevel>4</patchlevel>
              <release>0</release>
              <endoflife></endoflife>
              <arch>x86_64</arch></product>'''
        )
        mock_get_product_tree.return_value = etree.fromstring(
            base_product[base_product.index('<product') :]
        )
        mock_get_register_cmd.return_value = '/usr/sbin/SUSEConnect'
        mock_has_nvidia_support.return_value = False
        mock_find_repos.return_value = ['repo_a', 'repo_b']
        mock_get_repo_url.return_value = (
            'plugin:/susecloud?credentials=Basesystem_Module_x86_64&'
            'path=/repo/SUSE/Updates/SLE-Module-Basesystem/15-SP4/x86_64/update/'
        )
        findmnt_return = (
            b'{"filesystems": [{"target": "/","source": '
            + b'"/dev/sda3","fstype": "xfs","options": "ro"}]}'
        )
        mock_exec_subprocess.return_value = (findmnt_return, b'', 0)
        mock_os_path_exists.reset_mock()
        mock_os_path_exists.return_value = True
        mock_urlparse.return_value = ParseResult(
            scheme='https',
            netloc='susecloud.net:443',
            path='/some/repo',
            params='',
            query='highlight=params',
            fragment='url-parsing',
        )
        mock_set_proxy.return_value = False
        mock_setup_registry.return_value = False
        with tempfile.TemporaryDirectory(suffix='foo') as tdir:
            with patch(
                'cloudregister.registerutils.REGISTRATION_DATA_DIR', new=tdir
            ):
                with raises(SystemExit) as sys_exit:
                    register_cloud_guest.main(fake_args, Mock())
                    assert sys_exit.value.code == 1
