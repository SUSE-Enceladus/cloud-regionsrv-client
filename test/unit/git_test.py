import os
import stat
import subprocess
from unittest.mock import patch
from pytest import raises, fixture

from lxml import etree

from cloudregister.logger import Logger
from cloudregister.smt import SMT
import cloudregister.git as git_module
from cloudregister.git import Git, managed_file_type
from cloudregister.exceptions import (
    CloudRegisterGitError,
    CloudRegisterScopeError,
    CloudRegisterPathError,
)

log_instance = Logger()
log = Logger.get_logger()


class TestGit:
    """
    Tests run git on a managed directory in a temporary location
    """

    @fixture(autouse=True)
    def inject_fixtures(self, caplog, tmp_path):
        self._caplog = caplog
        self.managed_dir = str(tmp_path / 'etc')
        self.git_content_dir = str(tmp_path / 'git')
        self.patch_dir = str(tmp_path / 'patches')
        os.makedirs(os.path.join(self.managed_dir, 'zypp', 'repos.d'))
        os.makedirs(os.path.join(self.managed_dir, 'zypp', 'credentials.d'))
        os.makedirs(self.patch_dir)
        self.hosts = self._path('hosts')
        self._write('hosts', 'origin\n')
        self._write('zypp/repos.d/user.repo', 'user repo\n')
        patches = [
            patch('cloudregister.git.GIT_CONTENT_DIR', self.git_content_dir),
            patch('cloudregister.git.GIT_PATCH_DIR', self.patch_dir),
            patch(
                'cloudregister.git.Defaults.get_managed_files',
                return_value=[self.hosts, self._path('zypp')],
            ),
        ]
        for active in patches:
            active.start()
        yield
        for active in patches:
            active.stop()

    def _path(self, name):
        return os.path.join(self.managed_dir, name)

    def _write(self, name, content):
        with open(self._path(name), 'w') as managed_file:
            managed_file.write(content)

    def _read(self, name):
        with open(self._path(name)) as managed_file:
            return managed_file.read()

    def _git_log(self, git, branch):
        return (
            subprocess.run(
                git.git_cmd + ['log', '--format=%s', branch],
                stdout=subprocess.PIPE,
                check=True,
            )
            .stdout.decode()
            .split('\n')[:-1]
        )

    def _register(self):
        """
        A successful registration run
        """
        with Git(self.managed_dir) as git:
            git.manage(self.hosts)
            git.manage(self._path('zypp/credentials.d/SCCcredentials'))
            self._write('hosts', 'origin\nregistered\n')
            self._write('zypp/credentials.d/SCCcredentials', 'secret\n')
            git.done()
        return git

    def test_create(self):
        git = Git(self.managed_dir)
        assert git.created is True
        assert git.managed_dir_git == Git.get_git_dir(self.managed_dir)
        assert os.path.dirname(git.managed_dir_git) == self.git_content_dir
        # the git directory is accessible to root only and nothing
        # is added to the managed directory
        assert stat.S_IMODE(os.stat(self.git_content_dir).st_mode) == 0o700
        assert sorted(os.listdir(self.managed_dir)) == ['hosts', 'zypp']
        assert self._git_log(git, 'main') == ['origin']
        assert self._git_log(git, 'registercloudguest') == ['origin']
        # the managed system files are known to git
        assert git._known_to_git(self.hosts) is True
        assert git._known_to_git(self._path('zypp/repos.d/user.repo')) is True
        # empty directories are recorded
        with open(git.directories_file) as record:
            assert self._path('zypp/credentials.d') in record.read()

    def test_init_existing_repository(self):
        Git(self.managed_dir)
        git = Git(self.managed_dir)
        assert git.created is False

    def test_init_no_git(self):
        with patch('cloudregister.git.shutil.which', return_value=None):
            with raises(CloudRegisterGitError) as issue:
                Git(self.managed_dir)
        assert 'please install git' in format(issue.value)

    def test_git_installed(self):
        with patch('cloudregister.git.shutil.which', return_value=None):
            assert Git.git_installed() is False
        with patch(
            'cloudregister.git.shutil.which', return_value='/usr/bin/git'
        ):
            assert Git.git_installed() is True

    def test_init_missing_directory(self):
        with raises(CloudRegisterPathError):
            Git(self._path('missing'))
        assert not os.path.exists(self.git_content_dir)

    def test_init_git_content_dir_error(self):
        with patch('cloudregister.git.os.makedirs', side_effect=OSError):
            with raises(CloudRegisterPathError):
                Git(self.managed_dir)

    @patch('cloudregister.git.exec_subprocess')
    def test_init_create_failed(self, mock_exec_subprocess):
        mock_exec_subprocess.return_value = (b'', b'error', 1)
        with raises(CloudRegisterGitError):
            Git(self.managed_dir)
        assert Git.git_managed(self.managed_dir) is False

    def test_init_commit_failed(self):
        real_git = Git._git

        def git_mock(self, arguments, index_file=None):
            if arguments[0] == 'commit':
                return (b'', b'error', 1)
            return real_git(self, arguments, index_file)

        with patch.object(Git, '_git', git_mock):
            with raises(CloudRegisterGitError):
                Git(self.managed_dir)
        assert Git.git_managed(self.managed_dir) is False

    def test_init_branch_failed(self):
        Git(self.managed_dir)
        with patch.object(Git, '_git', return_value=(b'', b'error', 1)):
            with raises(CloudRegisterGitError):
                Git(self.managed_dir)
        # an existing repository is kept
        assert Git.git_managed(self.managed_dir) is True

    def test_init_branch_failed_on_create(self):
        real_git = Git._git

        def git_mock(self, arguments, index_file=None):
            if arguments[0] == 'checkout' and 'registercloudguest' in arguments:
                return (b'', b'error', 1)
            return real_git(self, arguments, index_file)

        with patch.object(Git, '_git', git_mock):
            with raises(CloudRegisterGitError):
                Git(self.managed_dir)
        assert Git.git_managed(self.managed_dir) is False

    def test_head_failed(self):
        git = Git(self.managed_dir)
        with patch.object(Git, '_git', return_value=(b'', b'error', 1)):
            with raises(CloudRegisterGitError):
                git._head()

    def test_get_git_dir(self):
        assert Git.get_git_dir('/etc') == os.path.join(
            self.git_content_dir, 'etc'
        )
        assert Git.get_git_dir('/var/cache/cloudregister/') == os.path.join(
            self.git_content_dir, 'var_cache_cloudregister'
        )
        assert Git.get_git_dir('/') == os.path.join(
            self.git_content_dir, 'root'
        )

    def test_git_managed(self):
        assert Git.git_managed(self.managed_dir) is False
        Git(self.managed_dir)
        assert Git.git_managed(self.managed_dir) is True

    def test_is_managed(self):
        git = Git(self.managed_dir)
        with raises(CloudRegisterScopeError):
            git.manage('/outside/hosts')
        # a directory with the managed directory as prefix is outside
        with raises(CloudRegisterScopeError):
            git.manage(self.managed_dir + 'foo/hosts')
        assert git._is_managed(self.hosts) is False
        git.manage(self.hosts)
        assert git._is_managed(self.hosts) is True

    def test_manage(self):
        git = Git(self.managed_dir)
        new_file = self._path('zypp/credentials.d/SCCcredentials')
        git.manage(new_file)
        # a new file is not created by the content manager
        assert not os.path.exists(new_file)
        assert git.managed_files[new_file] == managed_file_type(
            new=True, done=False, restore_point=None
        )
        git.manage(self.hosts)
        assert git.managed_files[self.hosts].new is False
        assert git.managed_files[self.hosts].restore_point == git._head()
        # a file can explicitly be given as new
        repo = self._path('zypp/repos.d/user.repo')
        git.manage(repo, new=True)
        assert git.managed_files[repo].new is True
        # managing a file again does not change its state
        git.done(self.hosts)
        git.manage(self.hosts)
        assert git.managed_files[self.hosts].done is True

    def test_done(self):
        git = Git(self.managed_dir)
        repo = self._path('zypp/repos.d/user.repo')
        git.manage(self.hosts)
        git.manage(repo)
        git.done(self.hosts)
        assert git.managed_files[self.hosts].done is True
        assert git.managed_files[repo].done is False
        git.done()
        assert git.managed_files[repo].done is True

    def test_registration(self):
        git = self._register()
        assert self._git_log(git, 'registercloudguest') == [
            'registered',
            'origin',
        ]
        assert self._read('hosts') == 'origin\nregistered\n'
        assert self._read('zypp/credentials.d/SCCcredentials') == 'secret\n'

    def test_failed_first_run(self):
        with Git(self.managed_dir) as git:
            git.manage(self.hosts)
            git.manage(self._path('zypp/credentials.d/SCCcredentials'))
            self._write('hosts', 'origin\nregistered\n')
            self._write('zypp/credentials.d/SCCcredentials', 'secret\n')
        # the files are restored and the repository created for
        # the run is removed
        assert self._read('hosts') == 'origin\n'
        assert not os.path.exists(
            self._path('zypp/credentials.d/SCCcredentials')
        )
        assert Git.git_managed(self.managed_dir) is False

    def test_failed_run_new_file_not_written(self):
        with Git(self.managed_dir) as git:
            git.manage(self._path('zypp/credentials.d/SCCcredentials'))
        assert not os.path.exists(
            self._path('zypp/credentials.d/SCCcredentials')
        )

    def test_failed_run_keeps_registration(self):
        self._register()
        with Git(self.managed_dir) as git:
            git.manage(self.hosts)
            git.manage(self._path('zypp/repos.d/scc.repo'))
            self._write('hosts', 'origin\nregistered\nfailed\n')
            self._write('zypp/repos.d/scc.repo', 'scc repo\n')
        # only the changes of the failed run are restored
        assert self._read('hosts') == 'origin\nregistered\n'
        assert self._read('zypp/credentials.d/SCCcredentials') == 'secret\n'
        assert not os.path.exists(self._path('zypp/repos.d/scc.repo'))
        assert Git.git_managed(self.managed_dir) is True

    def test_failed_run_keeps_done_files(self):
        with Git(self.managed_dir) as git:
            git.manage(self.hosts)
            self._write('hosts', 'origin\nregistered\n')
            git.done()
            # e.g. the container registry setup failed
            git.manage(self._path('zypp/repos.d/registry.repo'))
            self._write('zypp/repos.d/registry.repo', 'registry\n')
        assert self._read('hosts') == 'origin\nregistered\n'
        assert not os.path.exists(self._path('zypp/repos.d/registry.repo'))
        assert self._git_log(git, 'registercloudguest')[0] == 'registered'

    def test_rollback_failed(self):
        git = Git(self.managed_dir)
        git.manage(self.hosts)
        with patch.object(Git, '_git', return_value=(b'', b'error', 1)):
            git._rollback([self.hosts])
        assert 'Failed to restore' in self._caplog.text

    def test_done_file_never_written(self):
        with Git(self.managed_dir) as git:
            git.manage(self.hosts)
            self._write('hosts', 'origin\nregistered\n')
            git.manage(self._path('zypp/credentials.d/unused'))
            git.done()
        assert self._git_log(git, 'registercloudguest')[0] == 'registered'

    def test_cleanup(self):
        self._register()
        git = Git(self.managed_dir)
        git.cleanup()
        assert self._read('hosts') == 'origin\n'
        assert not os.path.exists(
            self._path('zypp/credentials.d/SCCcredentials')
        )
        # the empty directory removed by git is recreated
        assert os.path.isdir(self._path('zypp/credentials.d'))
        assert Git.git_managed(self.managed_dir) is False
        assert os.listdir(self.patch_dir) == []
        # the context does not finalize after cleanup
        git.__exit__(None, None, None)
        assert Git.git_managed(self.managed_dir) is False

    def test_cleanup_preserves_local_changes(self):
        self._register()
        self._write('hosts', 'origin\nregistered\nuser change\n')
        with self._caplog.at_level('WARNING'):
            Git(self.managed_dir).cleanup()
        assert self._read('hosts') == 'origin\n'
        patches = os.listdir(self.patch_dir)
        assert len(patches) == 1
        patch_file = os.path.join(self.patch_dir, patches[0])
        # only root can read the patch
        assert stat.S_IMODE(os.stat(patch_file).st_mode) == 0o600
        with open(patch_file) as patch_data:
            assert '+user change' in patch_data.read()
        assert patch_file in self._caplog.text

    def test_cleanup_failed(self):
        self._register()
        git = Git(self.managed_dir)
        with patch.object(Git, '_git', return_value=(b'', b'error', 1)):
            with raises(CloudRegisterGitError):
                git.cleanup()
        # the repository is kept to not lose the origin state
        assert Git.git_managed(self.managed_dir) is True

    def test_cleanup_existing_untracked_file(self):
        # A file created after the content management started, e.g
        # by a package installation, is restored and not deleted
        Git(self.managed_dir)
        self._write('daemon.json', 'package\n')
        with Git(self.managed_dir) as git:
            git.manage(self._path('daemon.json'))
            self._write('daemon.json', 'registered\n')
            git.done()
        Git(self.managed_dir).cleanup()
        assert self._read('daemon.json') == 'package\n'

    def test_commit_to_origin_failed(self):
        git = Git(self.managed_dir)
        self._write('daemon.json', 'package\n')
        with patch.object(Git, '_git', return_value=(b'', b'error', 1)):
            with raises(CloudRegisterGitError):
                git._commit_to_origin('daemon.json')
        real_git = Git._git

        def git_mock(self, arguments, index_file=None):
            if arguments[0] == 'update-ref':
                return (b'', b'error', 1)
            return real_git(self, arguments, index_file)

        with patch.object(Git, '_git', git_mock):
            with raises(CloudRegisterGitError):
                git._commit_to_origin('daemon.json')
        assert not os.path.exists(
            os.path.join(git.managed_dir_git, 'origin.index')
        )

    def test_manage_existing_failed(self):
        git = Git(self.managed_dir)
        self._write('daemon.json', 'package\n')
        real_git = Git._git

        def git_mock(self, arguments, index_file=None):
            if arguments[0] == 'add':
                return (b'', b'error', 1)
            return real_git(self, arguments, index_file)

        with patch.object(Git, '_git', git_mock):
            with raises(CloudRegisterGitError):
                git.manage(self._path('daemon.json'))

    def test_reset(self):
        self._register()
        self._write('hosts', 'origin\nregistered\nuser change\n')
        git = Git(self.managed_dir)
        git.manage(self.hosts)
        git.reset()
        assert self._read('hosts') == 'origin\n'
        assert not os.path.exists(
            self._path('zypp/credentials.d/SCCcredentials')
        )
        assert os.path.isdir(self._path('zypp/credentials.d'))
        assert git.managed_files == {}
        assert Git.git_managed(self.managed_dir) is True
        assert self._git_log(git, 'registercloudguest') == ['origin']
        assert len(os.listdir(self.patch_dir)) == 1

    def test_reset_without_patch(self):
        self._register()
        self._write('hosts', 'origin\nregistered\nuser change\n')
        Git(self.managed_dir).reset(with_patch=False)
        assert self._read('hosts') == 'origin\n'
        assert os.listdir(self.patch_dir) == []

    def test_reset_failed(self):
        git = Git(self.managed_dir)
        with patch.object(Git, '_git', return_value=(b'', b'error', 1)):
            with raises(CloudRegisterGitError):
                git.reset()

    def _cleanup_with_restorecon(self, restorecon_result):
        """
        Cleanup with restorecon available, returns the restorecon calls
        """
        self._register()
        git = Git(self.managed_dir)
        restorecon_calls = []
        real_exec_subprocess = git_module.exec_subprocess

        def exec_subprocess_mock(command):
            if command[0] == 'restorecon':
                restorecon_calls.append(command)
                return restorecon_result
            return real_exec_subprocess(command)

        with patch(
            'cloudregister.git.shutil.which',
            side_effect=lambda name: '/usr/sbin/{}'.format(name),
        ), patch(
            'cloudregister.git.exec_subprocess',
            side_effect=exec_subprocess_mock,
        ):
            git.cleanup()
        return restorecon_calls

    def test_restore_directories_restorecon(self):
        restorecon_calls = self._cleanup_with_restorecon((b'', b'', 0))
        # only the recreated directory gets its SELinux label restored
        assert restorecon_calls == [
            ['restorecon', self._path('zypp/credentials.d')]
        ]
        assert os.path.isdir(self._path('zypp/credentials.d'))

    def test_restore_directories_restorecon_failed(self):
        with self._caplog.at_level('WARNING'):
            self._cleanup_with_restorecon((b'', b'restorecon issue', 1))
        assert 'Failed to restore SELinux labels: restorecon issue' in (
            self._caplog.text
        )
        # the directory is recreated anyway
        assert os.path.isdir(self._path('zypp/credentials.d'))

    def test_restore_directories_without_restorecon(self):
        self._register()
        git = Git(self.managed_dir)
        real_which = git_module.shutil.which
        with patch(
            'cloudregister.git.shutil.which',
            side_effect=lambda name: (
                None if name == 'restorecon' else real_which(name)
            ),
        ), patch(
            'cloudregister.git.exec_subprocess',
            wraps=git_module.exec_subprocess,
        ) as mock_exec_subprocess:
            git.cleanup()
        assert not [
            command
            for (command,), _ in mock_exec_subprocess.call_args_list
            if command[0] == 'restorecon'
        ]
        assert os.path.isdir(self._path('zypp/credentials.d'))

    def test_update_server_certificates(self):
        # the certificates written by the update server are managed
        anchors = self._path('pki/trust/anchors')
        os.makedirs(anchors)
        update_server = SMT(
            etree.fromstring(
                '<smtInfo fingerprint="00:11:22:33" '
                'SMTserverIP="192.168.1.1" SMTserverIPv6="fc00::1" '
                'SMTserverName="smt.example.com" region="r"/>'
            )
        )
        certificates = [
            os.path.join(anchors, 'registration_server_192_168_1_1.pem'),
            os.path.join(anchors, 'registration_server_fc00__1.pem'),
        ]
        with patch.object(SMT, 'get_cert', return_value='certificate'):
            # a failed run removes the certificates
            with Git(self.managed_dir) as git:
                assert update_server.write_cert(anchors, git) == 1
                assert all(os.path.exists(cert) for cert in certificates)
            assert not any(os.path.exists(cert) for cert in certificates)
            # the cleanup removes the certificates of a registration
            with Git(self.managed_dir) as git:
                update_server.write_cert(anchors, git)
                git.done()
        assert all(os.path.exists(cert) for cert in certificates)
        Git(self.managed_dir).cleanup()
        assert not any(os.path.exists(cert) for cert in certificates)

    def test_restore_directories_without_record(self):
        git = Git(self.managed_dir)
        os.unlink(git.directories_file)
        with self._caplog.at_level('WARNING'):
            git._restore_directories()
        assert 'Cannot read directory record' in self._caplog.text
