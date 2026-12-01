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
import os
import json
import shutil
import tempfile
from collections import namedtuple

from cloudregister.logger import Logger
from cloudregister.registerutils import exec_subprocess
from cloudregister.defaults import Defaults
from cloudregister.defaults import (
    GIT_CONTENT_DIR,
    GIT_PATCH_DIR,
)
from cloudregister.exceptions import (
    CloudRegisterPathError,
    CloudRegisterScopeError,
    CloudRegisterGitError,
)

log = Logger.get_logger()

# new: the file did not exist before it was managed
# done: the file is fully processed, see Git.done
# restore_point: commit with the content the file had when it was
#     managed, None for new files
managed_file_type = namedtuple(
    'managed_file_type', ['new', 'done', 'restore_point']
)

GIT_MISSING_MESSAGE = 'Content management requires git, please install git'

# branch with the state of the managed files prior registration
ORIGIN_BRANCH = 'main'

# branch with the state of the managed files after registration
WORK_BRANCH = 'registercloudguest'


class Git:
    """
    Use git for content management of data changed by cloudregister

    The git directory is kept outside of the managed directory below
    GIT_CONTENT_DIR, which is accessible to root only. This way an
    existing git repository in the managed directory, e.g from
    etckeeper, is not touched, and the copies of the managed files,
    which include credentials, are not readable for other users.

    The origin branch keeps the state of the managed files prior
    registration, the work branch the state after registration.
    A run of the registration client changes the managed files
    in the context of an instance of this class:

    * Files marked as done are committed to the work branch when
      the context ends
    * Files not marked as done, e.g because the registration
      failed, are restored to the state they had at the start of
      the run, see _rollback
    * cleanup restores the state prior registration and removes
      the git directory
    """

    def __init__(self, directory):
        self.cleanup_called = False
        self.created = False
        self.managed_dir = os.path.normpath(directory)
        self.managed_dir_git = Git.get_git_dir(self.managed_dir)
        self.directories_file = os.sep.join(
            [self.managed_dir_git, 'cloudregister-directories.json']
        )
        self.managed_files = {}
        self.git_cmd = [
            'git',
            '--git-dir',
            self.managed_dir_git,
            '--work-tree',
            self.managed_dir,
        ]
        if not Git.git_installed():
            raise CloudRegisterGitError(GIT_MISSING_MESSAGE)
        if not os.path.isdir(self.managed_dir):
            raise CloudRegisterPathError(
                'Managed directory {} does not exist'.format(self.managed_dir)
            )
        if not os.path.isdir(self.managed_dir_git):
            self._create()
        _, error, failed = self._git(['checkout', '-q', WORK_BRANCH])
        if failed:
            _, error, failed = self._git(['checkout', '-q', '-b', WORK_BRANCH])
        if failed:
            if self.created:
                self._remove_repository()
            raise CloudRegisterGitError(
                'Cannot init git for {}: {}'.format(
                    self.managed_dir, error.decode()
                )
            )

    def __enter__(self):
        return self

    def manage(self, filename, new=None):
        """
        Put the given file under content management before it is
        changed. A file which does not exist yet, or which is
        explicitly given as new, is removed on rollback and cleanup.
        For an existing file its current content is kept for rollback
        and cleanup
        """
        filename = os.path.normpath(filename)
        if self._is_managed(filename):
            return
        if new is None:
            new = not os.path.lexists(filename)
        if new:
            log.info('Manage new file: {}'.format(filename))
            self.managed_files[filename] = managed_file_type(
                new=True, done=False, restore_point=None
            )
        else:
            self._manage_existing(filename)

    def done(self, lookup_filename=None):
        """
        Mark file as being fully processed, this excludes it from
        the rollback when the context ends. If no lookup_filename is
        given, all files known to the instance will be marked as done
        """
        for filename, managed in self.managed_files.items():
            if lookup_filename and lookup_filename != filename:
                continue
            self.managed_files[filename] = managed._replace(done=True)

    def cleanup(self, with_patch=True):
        """
        Restore the state of the managed files prior registration
        and delete the git directory. Changes to managed files not
        done by the registration client are preserved in a patch file
        """
        self.cleanup_called = True
        if with_patch:
            self.preserve_local_changes()
        _, error, failed = self._git(['checkout', '-q', '-f', ORIGIN_BRANCH])
        if failed:
            raise CloudRegisterGitError(
                'Failed to restore {} to the state prior registration, '
                'the git directory {} is kept: {}'.format(
                    self.managed_dir, self.managed_dir_git, error.decode()
                )
            )
        self._restore_directories()
        self._remove_repository()

    def reset(self, with_patch=True):
        """
        Restore the state of the managed files prior registration
        and start a new work branch, the git directory is kept.
        Changes to managed files not done by the registration client
        are preserved in a patch file
        """
        if with_patch:
            self.preserve_local_changes()
        for command in (
            ['checkout', '-q', '-f', ORIGIN_BRANCH],
            ['branch', '-D', WORK_BRANCH],
            ['checkout', '-q', '-b', WORK_BRANCH],
        ):
            _, error, failed = self._git(command)
            if failed:
                raise CloudRegisterGitError(
                    'Failed to reset {}: {}'.format(
                        self.managed_dir, error.decode()
                    )
                )
        self._restore_directories()
        self.managed_files = {}

    @staticmethod
    def get_git_dir(directory):
        """
        Location of the git directory for the given managed directory
        """
        name = os.path.normpath(directory).strip(os.sep).replace(os.sep, '_')
        return os.sep.join([GIT_CONTENT_DIR, name or 'root'])

    @staticmethod
    def git_installed():
        """
        Check if git is installed, which is required for content
        management
        """
        return bool(shutil.which('git'))

    @staticmethod
    def git_managed(directory):
        return os.path.isdir(Git.get_git_dir(directory))

    def _git(self, arguments, index_file=None):
        command = self.git_cmd + arguments
        if index_file:
            command = ['env', 'GIT_INDEX_FILE={}'.format(index_file)] + command
        return exec_subprocess(command)

    def _head(self):
        stdout, error, failed = self._git(['rev-parse', 'HEAD'])
        if failed:
            raise CloudRegisterGitError(
                'Cannot read git HEAD for {}: {}'.format(
                    self.managed_dir, error.decode()
                )
            )
        return stdout.decode().strip()

    def _create(self):
        """
        Create the git directory and commit the state of the managed
        system files prior registration to the origin branch
        """
        log.info(
            'Creating git content management for {}'.format(self.managed_dir)
        )
        try:
            os.makedirs(GIT_CONTENT_DIR, mode=0o700, exist_ok=True)
            # the copies of the managed files include credentials
            os.chmod(GIT_CONTENT_DIR, 0o700)
        except OSError as issue:
            raise CloudRegisterPathError(
                'Failed to create {}: {}'.format(GIT_CONTENT_DIR, issue)
            )
        self.created = True
        failed = False
        error = b''
        for command in (
            ['init', '-q', '--template='],
            ['config', 'core.bare', 'false'],
            ['config', 'user.email', 'public-cloud-dev@susecloud.net'],
            ['config', 'user.name', 'Public Cloud Team'],
            # don't use signing and hooks from the system or user setup
            ['config', 'commit.gpgsign', 'false'],
            ['config', 'core.hooksPath', '/dev/null'],
            ['checkout', '-q', '-b', ORIGIN_BRANCH],
        ):
            if command[0] == 'init':
                # the work tree is not used to create the repository
                _, error, failed = exec_subprocess(
                    ['git', '--git-dir', self.managed_dir_git] + command
                )
            else:
                _, error, failed = self._git(command)
            if failed:
                break
        if not failed:
            self._record_directories()
            managed_system_files = Defaults.get_managed_files(self.managed_dir)
            if managed_system_files:
                _, error, failed = self._git(['add'] + managed_system_files)
        if not failed:
            _, error, failed = self._git(
                ['commit', '-q', '--no-verify', '--allow-empty', '-m', 'origin']
            )
        if failed:
            self._remove_repository()
            raise CloudRegisterGitError(
                'Cannot init git for {}: {}'.format(
                    self.managed_dir, error.decode()
                )
            )

    def _record_directories(self):
        """
        Record the empty directories in the managed directory. git
        deletes a directory when the last file in there is removed,
        e.g on cleanup, such a directory is recreated from the record,
        see _restore_directories
        """
        directories = []
        for root, dirs, files in os.walk(self.managed_dir):
            if not dirs and not files:
                status = os.lstat(root)
                directories.append(
                    [
                        root,
                        status.st_mode & 0o7777,
                        status.st_uid,
                        status.st_gid,
                    ]
                )
        with open(self.directories_file, 'w') as record:
            json.dump(directories, record)

    def _restore_directories(self):
        """
        Recreate the recorded directories which are missing, with
        their recorded mode and owner and the SELinux label of the
        policy
        """
        try:
            with open(self.directories_file) as record:
                directories = json.load(record)
        except (OSError, ValueError) as issue:
            log.warning('Cannot read directory record: {}'.format(issue))
            return
        recreated = []
        for directory, mode, uid, gid in sorted(directories):
            if not os.path.isdir(directory):
                log.info('Recreating directory: {}'.format(directory))
                os.makedirs(directory)
                os.chmod(directory, mode)
                os.chown(directory, uid, gid)
                recreated.append(directory)
        if recreated and shutil.which('restorecon'):
            # the recreated directories get the SELinux label of the
            # policy, as the removed directories had
            _, error, failed = exec_subprocess(['restorecon'] + recreated)
            if failed:
                log.warning(
                    'Failed to restore SELinux labels: {}'.format(
                        error.decode()
                    )
                )

    def _remove_repository(self):
        shutil.rmtree(self.managed_dir_git, ignore_errors=True)

    def preserve_local_changes(self):
        """
        Write changes to managed files which were done after their last
        commit into a patch file. The changes were not done by the
        registration client and are lost when the managed files are
        restored. The patch is relative to the registered state
        """
        stdout, _, failed = self._git(['diff', '--diff-filter=M'])
        if failed or not stdout:
            return
        patch_fd, patch_file = tempfile.mkstemp(
            prefix='cloudregister-', suffix='.patch', dir=GIT_PATCH_DIR
        )
        with os.fdopen(patch_fd, 'wb') as patch:
            patch.write(stdout)
        log.warning('Changes detected in cloudregister managed files')
        log.warning(
            'The changes are preserved in {}, relative to the registered '
            'state. Apply the changes again as needed to not lose '
            'them'.format(patch_file)
        )

    def _is_managed(self, filename):
        if not filename.startswith(self.managed_dir + os.sep):
            raise CloudRegisterScopeError(
                'Given filename {} is outside git scope dir: {}'.format(
                    filename, self.managed_dir
                )
            )
        if self.managed_files.get(filename):
            return True
        return False

    def _manage_existing(self, filename):
        """
        Keep the current content of an existing file for rollback and
        cleanup. A file not yet known to git is added to the origin
        branch too, such that cleanup restores it
        """
        log.info('Manage existing file: {}'.format(filename))
        relative_filename = os.path.relpath(filename, self.managed_dir)
        if self._known_to_git(filename):
            log.info('File {} already managed'.format(filename))
        else:
            self._commit_to_origin(relative_filename)
            stdout, stderr, failed = self._git(['add', filename])
            if not failed:
                stdout, stderr, failed = self._git(
                    [
                        'commit',
                        '-q',
                        '--no-verify',
                        '-m',
                        'origin:{}'.format(filename),
                    ]
                )
            if failed:
                raise CloudRegisterGitError(
                    'Failed to add managed file to git: {}:{}'.format(
                        stdout.decode(), stderr.decode()
                    )
                )
        self.managed_files[filename] = managed_file_type(
            new=False, done=False, restore_point=self._head()
        )

    def _commit_to_origin(self, relative_filename):
        """
        Commit the current content of the given file to the origin
        branch, without changing the checked out work branch
        """
        index_file = os.sep.join([self.managed_dir_git, 'origin.index'])
        failed = False
        stdout = error = b''
        for command in (
            ['read-tree', ORIGIN_BRANCH],
            ['update-index', '--add', '--', relative_filename],
            ['write-tree'],
        ):
            stdout, error, failed = self._git(command, index_file=index_file)
            if failed:
                break
        if not failed:
            stdout, error, failed = self._git(
                [
                    'commit-tree',
                    stdout.decode().strip(),
                    '-p',
                    ORIGIN_BRANCH,
                    '-m',
                    'origin:{}'.format(relative_filename),
                ]
            )
        if not failed:
            _, error, failed = self._git(
                [
                    'update-ref',
                    'refs/heads/{}'.format(ORIGIN_BRANCH),
                    stdout.decode().strip(),
                ]
            )
        if os.path.exists(index_file):
            os.unlink(index_file)
        if failed:
            raise CloudRegisterGitError(
                'Failed to add {} to the origin state: {}'.format(
                    relative_filename, error.decode()
                )
            )

    def _known_to_git(self, filename):
        _, _, failed = self._git(['ls-files', '--error-unmatch', filename])
        if not failed:
            return True
        return False

    def _rollback(self, filenames):
        """
        Restore the given files to the state they had when they
        were managed, new files are deleted
        """
        for filename in filenames:
            managed = self.managed_files[filename]
            log.info('Restoring managed file: {}'.format(filename))
            if managed.new:
                try:
                    os.unlink(filename)
                except FileNotFoundError:
                    pass
            else:
                _, error, failed = self._git(
                    ['checkout', '-q', managed.restore_point, '--', filename]
                )
                if failed:
                    log.error(
                        'Failed to restore {}: {}'.format(
                            filename, error.decode()
                        )
                    )

    def _finalize(self):
        """
        Commit the files marked as done and restore the files not marked
        as done to the state they had at the start of the run
        """
        done_files = []
        pending_files = []
        for filename, managed in self.managed_files.items():
            if managed.done:
                done_files.append(filename)
            else:
                pending_files.append(filename)
        if pending_files:
            self._rollback(pending_files)
        if done_files:
            stage_files = [
                filename
                for filename in done_files
                if os.path.lexists(filename) or self._known_to_git(filename)
            ]
            if stage_files:
                self._git(['add', '-A', '--'] + stage_files)
                self._git(['commit', '-q', '--no-verify', '-m', 'registered'])
        elif self.created:
            # The repository was created for this run, but nothing
            # was registered. Don't keep content management active
            # for the next run
            self._remove_repository()

    def __exit__(self, exc_type, exc_value, traceback):
        if not self.cleanup_called:
            self._finalize()
