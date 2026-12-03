#!/usr/bin/python3

# Copyright (c) 2024, SUSE LLC, All rights reserved.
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

"""This script obtains information from the configured region server in the
cloud environment and uses the information to register the guest with
the SMT server based on the information provided by the region server.

The configuration is in INI format and is located in
/etc/regionserverclnt.cfg

Logic:
1.) Check if we are in the same region
    + Comparing information received from the region server and the
      cached data
2.) Check if already registered
3.) Register"""

from contextlib import ExitStack
import argparse
import ipaddress
import os
import requests
import sys
import time
import urllib.parse

from cloudregister.lock import Lock
from cloudregister.git import Git, GIT_MISSING_MESSAGE
from cloudregister.exceptions import CloudRegisterError
from cloudregister.logger import Logger
from cloudregister.defaults import (
    AVAILABLE_SMT_SERVER_DATA_FILE_NAME,
    DOCKER_CONFIG_PATH,
    LIBZYPP_ERROR,
    LOG_FILE,
    REGISTERED_SMT_SERVER_DATA_FILE_NAME,
    REGISTRATION_DATA_DIR,
    SERVER_ACCESS_ERROR,
    SERVER_CONNECTION_REFUSED,
    SERVER_GENERAL_ERROR,
    SERVER_RESPONSE_ERROR,
    ZYPP_SERVICES,
    ZYPPER_IS_LOCKED,
    ZYPPER_UNKNOWN_ERROR,
)
import cloudregister.registerutils as utils

from cloudregister import smt
from lxml import etree
from requests.auth import HTTPBasicAuth

__version__ = '11.0.3'

log_instance = Logger()
log = Logger.get_logger()

# Disable the urllib warnings
# We have server certs that have no subject alt names
# We have to check the server state API without certificate validation
requests.packages.urllib3.disable_warnings(
    requests.packages.urllib3.exceptions.InsecureRequestWarning
)


# ----------------------------------------------------------------------------
def register_modules(
    extensions,
    products,
    registration_target,
    instance_data_filepath,
    regcode='',
    registered=None,
    failed=None,
    failed_undetermined=None,
    returncode=0,
):
    """Register modules obeying dependencies

    The given returncode is the failed registration status of the
    modules registered so far. It is recursively updated in case a
    module registrations fails. The very first call of register_modules()
    is expected to run without a returncode set, or explicitly set to 0,
    such that the final returncode from register_modules is either 0
    (if all module registrations succeeded) or the failed return code
    from the last module that has failed the registration.
    """
    if registered is None:
        registered = []
    if failed is None:
        failed = []
    if failed_undetermined is None:
        failed_undetermined = []

    for extension in extensions:
        # If the extension is recommended it gets installed with the
        # baseproduct registration. No need to run another registration
        if extension.get('recommended'):
            returncode = register_modules(
                extension.get('extensions'),
                products,
                registration_target,
                instance_data_filepath,
                regcode,
                registered,
                failed,
                failed_undetermined,
                returncode,
            )
            continue

        arch = extension.get('arch')
        identifier = extension.get('identifier')
        version = extension.get('version')
        triplet = '/'.join((identifier, version, arch))
        if triplet in products and triplet not in registered:
            prod_reg = utils.register_product(
                registration_target=registration_target,
                regcode=regcode,
                product=triplet,
                instance_data_filepath=instance_data_filepath,
            )
            # ZYPPER_IS_LOCKED triggers a wait loop in the registration
            # function. If we ens up here with his exit code we consider
            # it a failure
            reg_fail_codes = (
                LIBZYPP_ERROR,
                SERVER_ACCESS_ERROR,
                SERVER_CONNECTION_REFUSED,
                SERVER_GENERAL_ERROR,
                SERVER_RESPONSE_ERROR,
                ZYPPER_IS_LOCKED,
                ZYPPER_UNKNOWN_ERROR,
            )
            if prod_reg.returncode:
                # module registration has failed, set this returncode
                returncode = prod_reg.returncode

                # Older versions of SUSEConnect wrote error messages to stdout
                error_message = prod_reg.output
                if not error_message:
                    error_message = prod_reg.error
                if prod_reg.returncode in reg_fail_codes and (
                    'registration code' in error_message.lower()
                    or 'system credentials' in error_message.lower()
                ):
                    log.warning(
                        '\tModule registration unsuccesful: {} code {}'.format(
                            error_message, returncode
                        )
                    )
                    failed.append(triplet)
                else:
                    # Zypper sets codes that do not indicate registration
                    # failure but the registration is not clean
                    log.warning(
                        '\tModule registration status for {} undetermined: code {}'.format(
                            triplet, returncode
                        )
                    )
                    failed_undetermined.append(triplet)
            else:
                log.info('Registration of {} succeeded'.format(triplet))
                registered.append(triplet)

        returncode = register_modules(
            extension.get('extensions'),
            products,
            registration_target,
            instance_data_filepath,
            regcode,
            registered,
            failed,
            failed_undetermined,
            returncode,
        )

    return returncode


# ----------------------------------------------------------------------------
def cleanup(etc_content=None, var_cache_cloudregister_content=None):
    """
    Cleanup registration data. This covers sending
    delete requests to the API servers as well as deletion of
    cache and etc files. With content providers the cleanup
    of files will be handled through git.
    """
    if etc_content or var_cache_cloudregister_content:
        if etc_content:
            # changes not done by the registration client are preserved
            # before the deregistration changes the files
            etc_content.preserve_local_changes()
            utils.deregister_non_free_extensions()
            utils.deregister_from_update_infrastructure()
            utils.deregister_from_SCC()
            etc_content.done()
            etc_content.cleanup(with_patch=False)
            # the update server certificates are removed from the
            # anchors, update the trust store accordingly
            utils.update_ca_chain(['update-ca-certificates'])
        if var_cache_cloudregister_content:
            var_cache_cloudregister_content.done()
            var_cache_cloudregister_content.cleanup()
    else:
        utils.clean_all_standard()


# ----------------------------------------------------------------------------
def reset(etc_content=None, var_cache_cloudregister_content=None):
    """
    Remove the registration for a new registration. This covers
    sending delete requests to the API servers as well as the
    deletion of cache and etc files. With content providers the
    files are restored through git and the git is kept
    """
    if etc_content or var_cache_cloudregister_content:
        # changes not done by the registration client are preserved
        # before the deregistration changes the files
        if etc_content:
            etc_content.preserve_local_changes()
        utils.deregister_non_free_extensions()
        utils.deregister_from_update_infrastructure()
        utils.deregister_from_SCC()
        if etc_content:
            etc_content.reset(with_patch=False)
            # the update server certificates are removed from the
            # anchors, update the trust store accordingly
            utils.update_ca_chain(['update-ca-certificates'])
        if var_cache_cloudregister_content:
            var_cache_cloudregister_content.reset()
    else:
        utils.clean_all_standard()


# ----------------------------------------------------------------------------
def use_content_management(args):
    """
    Check if the git content management is used. It is used if
    requested with --git or if the system is already managed.
    A system which is registered without content management must
    be cleaned up first, which is done for --force-new. For --clean
    the standard cleanup is used
    """
    git_managed = Git.git_managed('/etc')
    if not args.git and not git_managed:
        return False
    registered = os.path.isfile(utils._get_registered_smt_file_path())
    if not git_managed and registered and args.clean_up:
        log.info('System is not git managed, using standard cleanup')
        return False
    # git is used from here on, check that it is installed before
    # anything is changed, e.g by the cleanup for --force-new
    if not Git.git_installed():
        log.error(GIT_MISSING_MESSAGE)
        sys.exit(1)
    if git_managed or not registered:
        return True
    if args.force_new_registration:
        log.info(
            'System is registered without git content management, '
            'cleaning up for a new registration with git'
        )
        utils.clean_all_standard()
        return True
    log.error(
        'System is registered without git content management. '
        'Use --force-new to register again with git content management, '
        'or --clean to remove the registration'
    )
    sys.exit(1)


# ----------------------------------------------------------------------------
def done(etc_content=None, var_cache_cloudregister_content=None):
    """
    With content providers mark them done
    """
    if etc_content:
        etc_content.done()
    if var_cache_cloudregister_content:
        var_cache_cloudregister_content.done()


# ----------------------------------------------------------------------------
def setup_registry(registration_target):
    """
    Run the registration process for the container registry
    """
    user, password = utils.get_credentials(
        utils.get_credentials_file(registration_target)
    )
    registry_fqdn = registration_target.get_registry_FQDN()

    with_docker = utils.is_docker_present()
    if not with_docker:
        log.debug(
            'docker config file {} not found. '
            'Registration for docker skipped. '
            'Install docker to add docker support.'.format(DOCKER_CONFIG_PATH)
        )

    if utils.is_registry_registered(registry_fqdn):
        if with_docker:
            # Special handling for the docker case:
            #
            # Docker is not a mandatory package and can be installed
            # to the system at a later point when the actual registry
            # registration was already performed. In addition docker
            # support is optional and allowed to be skipped at the
            # initial registration stage. Because of that any new
            # call of the registration process needs to check if
            # the docker setup conditions are met and setup docker
            # when needed. The following code will only effectively
            # write a new docker registry setup if the required
            # modifications are not already present.
            log.debug('Check/Add docker support')
            docker_setup_ok = utils.set_registries_conf_docker(registry_fqdn)

            # docker_setup_ok will take a True/False value on a real
            # action that happened. In any other case a None value is
            # present which indicates no action was performed.
            if docker_setup_ok is False:
                log.error(
                    'Registration failed(docker), see {0} for details'.format(
                        LOG_FILE
                    )
                )
                # This code path is reached if the client registration
                # has been performed already and a subsequent call of
                # the registration client found docker and configured
                # it. The set_registries_conf_docker() function returned
                # with a False value which means a configuration of
                # docker registries was required but failed. In this
                # situation we keep the general registry auth setup
                # and cleanup the docker specific configuration and
                # exit from the client.
                utils.clean_registries_conf_docker(registry_fqdn)
                sys.exit(1)

            elif docker_setup_ok is True:
                log.debug('Successfully added docker to the registry setup')
        log.debug(
            'Instance is setup to access container registry, nothing to do'
        )
        # Podman registry data is already set up, nothing to do
        return True
    log.debug('Adding registry setup to instance')
    registry_setup_ok = False
    if utils.prepare_registry_setup(registry_fqdn, user, password):
        log.info('Adding podman support')
        registry_setup_ok = utils.set_registries_conf_podman(registry_fqdn)
        if with_docker:
            log.info('Adding docker support')
            registry_setup_ok = utils.set_registries_conf_docker(registry_fqdn)
        if utils.is_suma_instance():
            registry_setup_ok = utils.set_registry_fqdn_suma(registry_fqdn)
    if not registry_setup_ok:
        log.error(
            'Registration failed(registry), see {0} for details'.format(
                LOG_FILE
            )
        )
        return False
    log.info(
        'Instance registry setup completed, '
        'all existing shell sessions require a restart !'
    )
    return True


# ----------------------------------------------------------------------------
def get_responding_update_servers(region_smt_servers):
    """
    Return the update servers that respond, in the order of the
    given update servers. If no update server responds, exit with
    an error message that lists the tested servers
    """
    responding_servers = []
    failed_servers_ips = []
    for smt_srv in region_smt_servers:
        if smt_srv.is_responsive():
            responding_servers.append(smt_srv)
        else:
            failed_servers_ips.append((smt_srv.get_ipv4(), smt_srv.get_ipv6()))

    if not responding_servers:
        # no server was found in the list that responded
        # It is possible that one or all update servers come back on
        # line by the time we want to register in the register_base_product()
        # function. However, we decide to exit early if we cannot reach
        # any update server at this point to simplify the process of
        # registration over all.
        log.error('No response from: {}'.format(failed_servers_ips))
        sys.exit(1)

    return responding_servers


# ----------------------------------------------------------------------------
def setup_ltss_registration(
    registration_target, regcode, instance_data_filepath
):
    """
    Run registration command to register LTSS for this instance
    """
    log.info('Running LTSS registration...this takes a little longer')
    product = utils.get_product_tree()
    if product is None:
        message = 'Cannot find baseproduct registration for LTSS'
        log.error(message)
        sys.exit(1)

    ltss_registered = False
    if os.path.isdir(ZYPP_SERVICES):
        for entry in os.listdir(ZYPP_SERVICES):
            if 'LTSS' in entry:
                ltss_registered = True
                break
    if ltss_registered:
        message = 'LTSS registration succeeded'
        log.info(message)
    else:
        base_product = utils.get_product_triplet(product)
        # LTSS registration is always SLES even for variants such as
        # SAP and HPC.
        ltss_product_triplet = 'SLES-LTSS/{0}/{1}'.format(
            base_product.version, base_product.arch
        )

        prod_reg = utils.register_product(
            registration_target=registration_target,
            product=ltss_product_triplet,
            regcode=regcode,
            instance_data_filepath=instance_data_filepath,
        )
        if prod_reg.returncode != 0:
            # Something went wrong...
            # Even on error SUSEConnect writes messages to stdout, go figure
            message = prod_reg.output
            log.error('LTSS registration failed')
            log.error(message)
            sys.exit(1)
        message = 'LTSS registration succeeded'
        log.info(message)


# ----------------------------------------------------------------------------
def register_base_product(instance_data_filepath, args, responding_smt_servers):
    """Register the base product

    The registration is attempted with the given update servers in
    turn, from the start to the end of the list, e.g. the responding
    ones as provided by get_responding_update_servers(). Every update
    server is attempted once, the attempts end with the first
    successful registration or once all update servers failed.

    Before its registration attempt an update server is setup as the
    current update server with its certificate imported. An update
    server whose certificate cannot be imported is skipped. The update
    server attempted last stays the current update server.

    Return the RMT update server registered with, or attempted to
    register with last, and the return code of the base product
    registration
    """
    returncode = 1
    registration_server = responding_smt_servers[0]
    failed_server = None
    for smt_srv in responding_smt_servers:
        if failed_server:
            log.error(
                'Registration with {}|{} failed. Trying {}|{}'.format(
                    failed_server.get_ipv4(),
                    failed_server.get_ipv6(),
                    smt_srv.get_ipv4(),
                    smt_srv.get_ipv6(),
                )
            )
            # cleanup such that the next try with a new server starts
            # from a clean state. The cleanup refers to the current
            # update server, which is the failed one
            utils.deregister_non_free_extensions()
            utils.deregister_from_update_infrastructure()
            utils.deregister_from_SCC()
            utils.clean_hosts_file(failed_server.get_domain_name())
            failed_server = None

        if not utils.import_smt_cert(smt_srv):
            log.error(
                'Importing the certificate of {}|{} failed, '
                'skipping it'.format(smt_srv.get_ipv4(), smt_srv.get_ipv6())
            )
            continue
        utils.set_as_current_smt(smt_srv)

        registration_server = smt_srv
        utils.add_hosts_entry(smt_srv)
        prod_reg = utils.register_product(
            registration_target=smt_srv,
            email=args.email,
            regcode=args.reg_code,
            instance_data_filepath=instance_data_filepath,
        )
        returncode = prod_reg.returncode
        if not returncode:
            utils.clear_new_registration_flag()
            if args.email or args.reg_code:
                utils.set_rmt_as_scc_proxy_flag()
            # All good, leave
            break

        # Failed, analyse to continue or not
        # Even on error SUSEConnect writes messages to stdout, go figure
        error_message = prod_reg.output
        log.error(error_message)
        if (
            returncode == SERVER_GENERAL_ERROR
            and 'registration code' in error_message.lower()
            and args.reg_code
        ):
            # registration failed because of an invalid reg code and
            # the SCC response will not change, independently of the
            # RMT sibling selected
            break

        failed_server = smt_srv

    # The caller handles the return code and takes care of the cleanup
    if not returncode:
        # returncode is 0
        log.debug('Baseproduct registration complete')
    else:
        # returncode is > 0
        log.error('Baseproduct registration failed')

    # Return in any case with the last server tried and its returncode
    return registration_server, returncode


# ----------------------------------------------------------------------------
def find_alive_registration_target(registration_smt, region_smt_servers):
    target_found = False
    if registration_smt:
        registration_smt_cache_file_name = os.path.join(
            REGISTRATION_DATA_DIR, REGISTERED_SMT_SERVER_DATA_FILE_NAME
        )

        updated = utils.update_rmt_cert(registration_smt)
        alive = registration_smt.is_responsive()
        if alive:
            msg = 'Instance is registered, and update server is reachable, '
            msg += 'nothing to do'
            # The cache data may have been cleared, write if necessary
            if not os.path.exists(registration_smt_cache_file_name) or updated:
                utils.store_smt_data(
                    registration_smt_cache_file_name, registration_smt
                )
                if not utils.has_rmt_in_hosts(registration_smt):
                    utils.clean_hosts_file(registration_smt.get_domain_name())
                    utils.add_hosts_entry(registration_smt)
            # The registry target may be missing, write if necessary
            if not utils.has_registry_in_hosts(registration_smt):
                utils.clean_hosts_file(registration_smt.get_domain_name())
                utils.add_hosts_entry(registration_smt)
            log.debug(msg)
            target_found = True
        else:
            # The current target server is not resposive, lets check if we can
            # find another server
            for new_target in region_smt_servers:
                if (
                    not new_target.is_responsive()
                    or not registration_smt.is_equivalent(new_target)
                ):
                    continue
                smt_ip = new_target.get_ipv4()
                if utils.has_rmt_ipv6_access(new_target):
                    smt_ip = new_target.get_ipv6()
                msg = 'Configured update server is unresponsive, switching '
                msg += 'to equivalent update server with ip %s' % smt_ip
                utils.replace_hosts_entry(registration_smt, new_target)
                utils.store_smt_data(
                    registration_smt_cache_file_name, new_target
                )
                utils.update_rmt_cert(new_target)
                registration_smt = new_target
                target_found = True
                break
            else:
                msg = 'Configured update server is unresponsive. '
                msg += 'Could not find a replacement update server '
                msg += 'in this region. Possible network configuration issue'
                log.error(msg)
                sys.exit(1)

    return registration_smt, target_found


# ----------------------------------------------------------------------------
def make_request(url, registration_target):
    headers = {'Accept': 'application/vnd.scc.suse.com.v4+json'}
    user, password = utils.get_credentials(
        utils.get_credentials_file(registration_target)
    )
    res = requests.get(url, auth=HTTPBasicAuth(user, password), headers=headers)
    if res.status_code != 200:
        err_msg = 'Unable to obtain product information from server "%s"\n'
        err_msg += '\t%s\n\t%s\nUnable to register modules, exiting.'
        ips = '%s,%s' % (
            registration_target.get_ipv4(),
            registration_target.get_ipv6(),
        )
        log.error(err_msg % (ips, res.reason, res.content.decode("UTF-8")))
        sys.exit(1)

    return res.json()


# ----------------------------------------------------------------------------
def get_system_products(registration_target):
    base_product = utils.get_product_triplet(utils.get_product_tree())
    query_args = 'identifier=%s&version=%s&arch=%s' % (
        base_product.name,
        base_product.version,
        base_product.arch,
    )
    system_products_url = 'https://%s/connect/systems/products?%s' % (
        registration_target.get_FQDN(),
        query_args,
    )
    # request the system products
    return make_request(system_products_url, registration_target)


# ----------------------------------------------------------------------------
def get_extensions(registration_target):
    prod_data = get_system_products(registration_target)
    return prod_data.get('extensions')


# ----------------------------------------------------------------------------
def get_proxies():
    """Return the proxies set in the environment in a dictionary or None."""
    proxies = None
    if utils.set_proxy():
        http_proxy = os.environ.get('http_proxy')
        https_proxy = os.environ.get('https_proxy')
        no_proxy = os.environ.get('no_proxy')
        proxies = {
            'http_proxy': http_proxy,
            'https_proxy': https_proxy,
            'no_proxy': no_proxy,
        }
        log.debug('Using proxy settings: %s' % proxies)

    return proxies


# ----------------------------------------------------------------------------
def get_region_smt_data(args, cfg, proxies):
    """Return the region SMT data."""
    if args.user_smt_ip:
        smt_xml = '<regionSMTdata><smtInfo '
        smt_xml += 'fingerprint="%s" ' % args.user_smt_fp
        smt_ip = ipaddress.ip_address(args.user_smt_ip)
        if isinstance(smt_ip, ipaddress.IPv6Address):
            smt_xml += 'SMTserverIPv6="%s" ' % args.user_smt_ip
        elif isinstance(smt_ip, ipaddress.IPv4Address):
            smt_xml += 'SMTserverIP="%s" ' % args.user_smt_ip
        smt_xml += 'SMTserverName="%s" ' % args.user_smt_fqdn
        registry_fqdn = 'registry-{}'.format(args.user_smt_fqdn.split('-')[1])
        smt_xml += 'SMTregistryName="%s"' % registry_fqdn
        smt_xml += '/></regionSMTdata>'
        return etree.fromstring(smt_xml)
    else:
        return utils.fetch_smt_data(cfg, proxies)


# ----------------------------------------------------------------------------
def get_update_servers(region_smt_data, cfg):
    """Return available update servers in a list."""
    region_smt_servers = []
    https_only = utils.https_only(cfg)
    for cnt, child in enumerate(region_smt_data, start=1):
        smt_server = smt.SMT(child, https_only)
        if smt_server not in region_smt_servers:
            region_smt_servers.append(smt_server)
            # Write the available servers to cache as well
            utils.store_smt_data(
                os.path.join(
                    REGISTRATION_DATA_DIR,
                    AVAILABLE_SMT_SERVER_DATA_FILE_NAME % cnt,
                ),
                smt_server,
            )

    return region_smt_servers


# ----------------------------------------------------------------------------
argparse = argparse.ArgumentParser(description='Register on-demand instance')
forcegroup = argparse.add_mutually_exclusive_group()
forcegroup.add_argument(
    '--clean',
    action='store_true',
    dest='clean_up',
    default=False,
    help='Clean up registration data',
)
argparse.add_argument(
    '--debug',
    action='store_true',
    default=False,
    dest='debug',
    help='Increase verbosity of logfile information',
)
argparse.add_argument(
    '--git',
    action='store_true',
    default=False,
    dest='git',
    help='Use git for content management of registration data',
)
argparse.add_argument(
    '-d',
    '--delay',
    default=0,
    dest='delay_time',
    help='Delay the start of registration by given value in seconds',
    type=int,
)
# default config file location not set it is encoded in the utils function
# get_config(()
argparse.add_argument(
    '-f',
    '--config-file',
    dest='config_file',
    help='Path to config file, default: /etc/regionserverclnt.cfg',
)
forcegroup.add_argument(
    '--force-new',
    action='store_true',
    dest='force_new_registration',
    default=False,
    help='Force a new registration, for exceptional cases only',
)
help_msg = 'The target update server cert fingerprint. '
help_msg += 'Use in exceptional cases only'
argparse.add_argument('--smt-fp', dest='user_smt_fp', help=help_msg)
help_msg = 'The target update server FQDN. '
help_msg += 'Use in exceptional cases only'
argparse.add_argument('--smt-fqdn', dest='user_smt_fqdn', help=help_msg)
help_msg = 'The target update server IP. '
help_msg += 'Use in exceptional cases only'
argparse.add_argument('--smt-ip', dest='user_smt_ip', help=help_msg)
help_msg = 'Email address for product registration'
argparse.add_argument('-e', '--email', dest='email', help=help_msg)
help_msg = 'The registration code'
argparse.add_argument('-r', '--regcode', dest='reg_code', help=help_msg)
argparse.add_argument('-v', '--version', action='version', version=__version__)


def main(args, etc_content=None, var_cache_cloudregister_content=None):
    log.debug('registercloudguest {}'.format(__version__))
    # Create our cache dir, we can nolonger handle this in the package.
    # Packaging content outside /usr and /etc is verboten even if we are
    # not really packaging any content
    utils.create_state_dir()
    if args.user_smt_ip or args.user_smt_fqdn or args.user_smt_fp:
        if not (args.user_smt_ip and args.user_smt_fqdn and args.user_smt_fp):
            msg = '--smt-ip, --smt-fqdn, and --smt-fp must be used together'
            log.error(msg)
            sys.exit(1)

        try:
            ipaddress.ip_address(args.user_smt_ip)
        except ValueError as err:
            msg = "--smt-ip value '{ip_addr}' is not correct: {err}".format(
                ip_addr=args.user_smt_ip, err=err
            )
            log.error(msg)
            sys.exit(1)

        if not utils.has_network_access_by_ip_address(args.user_smt_ip):
            error_message = (
                'Connection error: Could not establish a connection to {ip}.'
                'Please, make sure the network configuration supports the '
                'provided {ip} address version.'.format(ip=args.user_smt_ip)
            )
            log.error(error_message)
            sys.exit(1)

    # Using an e-mail requires a reg code
    if args.email and not args.reg_code:
        msg = '--email and --regcode must be used together'
        log.error(msg)
        sys.exit(1)

    time.sleep(int(args.delay_time))

    config_file = args.config_file
    if config_file:
        config_file = os.path.expanduser(args.config_file)
    cfg = utils.get_config(config_file)

    log_instance.set_logfile(LOG_FILE, args.debug)

    if args.clean_up:
        log.debug('Registration clean up initiated by user')
        cleanup(etc_content, var_cache_cloudregister_content)
        sys.exit(0)

    utils.create_state_dir()
    utils.set_new_registration_flag()
    if args.force_new_registration:
        log.debug('Forced new registration')

    if args.user_smt_ip:
        msg = 'Using user specified SMT server:\n'
        msg += '\n\t"IP:%s"' % args.user_smt_ip
        msg += '\n\t"FQDN:%s"' % args.user_smt_fqdn
        msg += '\n\t"Fingerprint:%s"' % args.user_smt_fp
        log.debug(msg)

    cached_smt_servers = utils.get_available_smt_servers()
    if cached_smt_servers:
        # If we have an update server cache the system is registered in
        # some way shape or form
        utils.clear_new_registration_flag()
        utils.set_registration_completed_flag()
    else:
        utils.write_framework_identifier(cfg)

    # Forced registration or user specified SMT, clear existing registration
    # data
    if (args.force_new_registration and cached_smt_servers) or args.user_smt_ip:
        if utils.is_zypper_running():
            msg = 'zypper is running: Registration with the update '
            msg += 'infrastructure is only possible if zypper is not running.\n'
            msg += 'Please re-run the force registration process after zypper '
            msg += 'has completed'
            log.warning(msg)
            sys.exit(1)
        reset(etc_content, var_cache_cloudregister_content)
        utils.set_new_registration_flag()
        utils.write_framework_identifier(cfg)
        cached_smt_servers = []

    # Proxy setup
    proxies = get_proxies()

    region_smt_data = get_region_smt_data(args, cfg, proxies)
    registration_smt = utils.get_current_smt()

    # Check if we are in the same region
    region_smt_servers = cached_smt_servers
    region_change = utils.has_region_changed(cfg)
    if region_change and utils.uses_rmt_as_scc_proxy():
        # We do not have the users registration code, stay connected to the
        # servers in a different region.
        # If the user also moved to a new framework registration will be broken
        # due to the instance data.
        # This code is a safe guard in case a user enabled the service on a BYOS
        # instance, which is not supposed to be the case or tries
        log.warning('Region change detected:')
        log.warning(
            '\tSystem uses SCC credentials, please re-register the system'
            ' to the update infrastrusture in this region\n'
            '\tregistercloudguest --clean\n'
            '\tregistercloudguest -r YOUR_REG_CODE'
        )
    elif region_change:
        log.debug('Region change detected, registering to new servers')
        reset(etc_content, var_cache_cloudregister_content)
        region_smt_servers = cached_smt_servers = []
        registration_smt = None
        utils.set_new_registration_flag()
        utils.write_framework_identifier(cfg)

    if not region_smt_servers:
        region_smt_servers = get_update_servers(region_smt_data, cfg)

    # Check if the target RMT for the registration is alive or if we can
    # find a server that is alive in this region
    registration_smt, registration_target_found = (
        find_alive_registration_target(registration_smt, region_smt_servers)
    )

    instance_data_filepath = utils.write_instance_data(cfg)
    if registration_target_found:
        # The system is properly registered, run through the checklist now:
        # Mark all created/modified files from the content manager as
        # done so far
        done(etc_content, var_cache_cloudregister_content)

        # 1. check/setup the container registry for this target
        if not setup_registry(registration_smt):
            if not etc_content:
                utils.clean_registry_setup()
            sys.exit(1)

        # 2. check/setup if we got a regcode which is handled as LTSS
        if args.reg_code:
            setup_ltss_registration(
                registration_smt, args.reg_code, instance_data_filepath
            )

        # Mark all created/modified files from the content manager as done
        done(etc_content, var_cache_cloudregister_content)

        # All done, time to leave...
        sys.exit(0)

    # We should not get here for a registered system that is a proxy. However,
    # it doesn't hurt to check and get out before breaking things
    if utils.uses_rmt_as_scc_proxy():
        log.debug(
            'System already uses the update infrastructure with a '
            'registration code, nothing to do'
        )
        # Mark all created/modified files from the content manager as done
        done(etc_content, var_cache_cloudregister_content)
        sys.exit(0)

    # The system is not yet registered, Figure out which server
    # is responsive and use it as registration target
    responding_smt_servers = get_responding_update_servers(region_smt_servers)
    registration_target = responding_smt_servers[0]

    # Create location to store data if it does not exist
    utils.create_state_dir()
    # Write the data of the current target server
    utils.set_as_current_smt(registration_target)

    # Check if registration is supported
    if not utils.is_registration_supported(cfg):
        sys.exit(0)

    register_cmd = utils.get_register_cmd()
    if not (os.path.exists(register_cmd) and os.access(register_cmd, os.X_OK)):
        err_msg = 'No registration executable found'
        log.error(err_msg)
        sys.exit(1)

    # get product list
    products = utils.get_installed_products()
    if products is None:
        log.error('No products installed on system')
        sys.exit(1)

    # Register the base product first
    registration_target, base_returncode = register_base_product(
        instance_data_filepath,
        args,
        responding_smt_servers,
    )
    if base_returncode:
        # Without the base product no other product can be registered,
        # this is fatal
        if os.path.exists(instance_data_filepath):
            os.unlink(instance_data_filepath)
        utils.deregister_non_free_extensions()
        utils.deregister_from_update_infrastructure()
        utils.deregister_from_SCC()
        utils.clean_hosts_file(registration_target.get_domain_name())
        utils.clean_base_credentials()
        utils.clean_cache()
        log.error(
            'Registration failed(baseproduct), see {0} for details'.format(
                LOG_FILE
            )
        )
        sys.exit(base_returncode)

    # Mark all created/modified files from the content manager for
    # the plain registration as done.
    done(etc_content, var_cache_cloudregister_content)

    extensions = get_extensions(registration_target)
    failed_extensions = []
    failed_extensions_undetermined = []
    register_modules(
        extensions,
        products,
        registration_target,
        instance_data_filepath,
        args.reg_code,
        failed=failed_extensions,
        failed_undetermined=failed_extensions_undetermined,
        returncode=0,
    )
    if os.path.exists(instance_data_filepath):
        os.unlink(instance_data_filepath)

    # Setup container registry
    if not setup_registry(registration_target):
        cleanup(etc_content, var_cache_cloudregister_content)
        sys.exit(1)

    utils.set_registration_completed_flag()

    # Mark all created/modified files from the content manager as done
    done(etc_content, var_cache_cloudregister_content)

    log.info('Registration succeeded')

    if failed_extensions:
        # Module registration issues do not invalidate the registration
        # of the system. The affected modules can be registered at a
        # later point in time
        msg = 'There are products that were not registered because they need '
        msg += 'an additional registration code, to register them please run '
        msg += 'the following command(s):\n'

        activate_prod_cmd = 'SUSEConnect -p {} -r ADDITIONAL REGCODE\n'
        if utils.is_transactional_system():
            activate_prod_cmd = 'transactional-update register -p {} '
            activate_prod_cmd += '-r ADDITIONAL REGCODE\n'

        for failed_extension in failed_extensions:
            msg += activate_prod_cmd.format(failed_extension)

        log.warning(msg)

    if failed_extensions_undetermined:
        # There are module registrations with an undetermined error code
        # Report this as a warning to the user.
        msg = 'Following module registration(s) failed '
        msg += 'with an undetermined error code, see {0} for details:\n'.format(
            LOG_FILE
        )

        for failed_extension in failed_extensions_undetermined:
            msg += '{}\n'.format(failed_extension)

        log.warning(msg)

    # Enable Nvidia repo if repo(s) are configured
    # and destination can be reached
    if utils.has_nvidia_support():
        nvidia_repo_names = utils.find_repos('nvidia')
        for repo_name in nvidia_repo_names:
            url = urllib.parse.urlparse(utils.get_repo_url(repo_name))
            cmd = ['ping', '-c', '2', url.hostname]
            out, err, code = utils.exec_subprocess(cmd)
            if code:
                msg = (
                    'Cannot reach host: "{hostname}", '
                    'will not enable repo "{repo_name}"'
                ).format(hostname=url.hostname, repo_name=repo_name)
                log.debug(msg)
            else:
                utils.enable_repository(repo_name)


def app():  # pragma: no cover
    args = argparse.parse_args()
    lock = Lock()
    try:
        fd = lock.acquire()
        if not fd == Lock.sameProcess():
            if use_content_management(args):
                try:
                    # The cache dir must exist to manage it
                    utils.create_state_dir()
                    with ExitStack() as stack:
                        utils.etc_content = Git('/etc')
                        stack.push(utils.etc_content)
                        utils.var_cache_cloudregister_content = Git(
                            REGISTRATION_DATA_DIR
                        )
                        stack.push(utils.var_cache_cloudregister_content)
                        main(
                            args,
                            utils.etc_content,
                            utils.var_cache_cloudregister_content,
                        )
                except CloudRegisterError as issue:
                    log.error(format(issue))
                    sys.exit(1)
            else:
                main(args)
    finally:
        lock.release(fd)
