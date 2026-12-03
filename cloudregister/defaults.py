# Copyright (c) 2025, SUSE LLC, All rights reserved.
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 3.0 of the License, or (at your option) any later version.
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Lesser General Public License for more details.
# You should have received a copy of the GNU Lesser General Public
# License along with this library.
#
#
import os

LOG_FILE = '/var/log/cloudregister'

# etc content
APP_CONFIG = '/etc/regionserverclnt.cfg'
BASE_PRODUCT_PATH = '/etc/products.d/baseproduct'
DOCKER_CONFIG_PATH = '/etc/docker/daemon.json'
HOSTSFILE_PATH = '/etc/hosts'
KEY_CHAIN = '/etc/pki/trust/anchors'
PROFILE_LOCAL_PATH = '/etc/profile.local'
REGISTRIES_CONF_PATH = '/etc/containers/registries.conf'
REGISTRY_CREDENTIALS_PATH = '/etc/containers/config.json'
SUMA_REGISTRY_CONF_PATH = '/etc/uyuni/uyuni-tools.yaml'
ZYPP_CREDENTIALS_PATH = '/etc/zypp/credentials.d'
ZYPP_SERVICES = '/etc/zypp/services.d'

# var content
OLD_REGISTRATION_DATA_DIR = '/var/lib/cloudregister'
REGISTRATION_DATA_DIR = '/var/cache/cloudregister'
# git content management, the git directories are kept outside of the
# managed directories and are accessible to root only, see Git
GIT_CONTENT_DIR = '/var/lib/cloudregister/git'
# location of patch files with changes to managed files not done by
# the registration client, see Git
GIT_PATCH_DIR = '/var/tmp'

# constants
AVAILABLE_SMT_SERVER_DATA_FILE_NAME = 'availableSMTInfo_%s.obj'
BASE_CREDENTIALS_NAME = 'SCCcredentials'
CACHED_LICENSE = 'cached_license'
FRAMEWORK_IDENTIFIER = 'framework_info'
NEW_REGISTRATION_MARKER = 'newregistration'
REGISTERED_SMT_SERVER_DATA_FILE_NAME = 'currentSMTInfo.obj'
REGISTRATION_COMPLETED_MARKER = 'registrationcompleted'
REGSHARING_SYNC_TIME = 30
RMT_AS_SCC_PROXY_MARKER = 'rmt_is_scc_proxy'
SUSE_REGISTRY = 'registry.suse.com'
ZYPPER_PID = 'zypper_pid'

# suseconnect exit codes we care about
LIBZYPP_ERROR = 4
SERVER_ACCESS_ERROR = 65
SERVER_CONNECTION_REFUSED = 64
SERVER_GENERAL_ERROR = 67
SERVER_RESPONSE_ERROR = 66
ZYPPER_IS_LOCKED = 7
ZYPPER_UNKNOWN_ERROR = 1


class Defaults:
    @staticmethod
    def get_managed_files(directory):
        result = []
        managed = {
            '/etc': [
                '/etc/zypp',
                '/etc/pki/trust/anchors',
                SUMA_REGISTRY_CONF_PATH,
                DOCKER_CONFIG_PATH,
                REGISTRIES_CONF_PATH,
                PROFILE_LOCAL_PATH,
                REGISTRY_CREDENTIALS_PATH,
                HOSTSFILE_PATH,
            ]
        }
        for data in managed.get(directory) or []:
            if os.path.exists(data):
                result.append(data)
        return result
