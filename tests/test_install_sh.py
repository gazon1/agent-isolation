#!/usr/bin/env python3
"""Tests for `install.sh` — the root-owned install the privileged half runs from.

Running the installer for real demands root, so these test the guard that decides
whether root installs into a directory at all. They exercise the SHIPPED shell
function, extracted from `install.sh`, rather than a Python rewrite of it.

`stat` is shimmed on PATH to answer the ownership/mode question, because a test
process cannot chown a directory to a foreign uid without root. Everything else —
the loop, the comparisons, the messages, the ordering — is the real code.
"""

import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time

import pytest

from support import collection
from support.proc import run_command

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / 'install.sh'

#: The installer, read once: most of these tests assert on its SHAPE.
INSTALL_TEXT = INSTALL_SH.read_text(encoding='utf-8')

#: The committed dependency lock, the other half of the install's trust story.
LOCK_PATH = REPO_ROOT / 'uv.lock'

#: The uid the privilege switch drops to: the builder the installer asks for.
#:
#: The preparation must run under exactly this uid — not under uid 0, and not
#: under some other unprivileged account either.
BUILDER_UID = 1000

#: The helper that drops privileges for the builder in the integration harness.
DROP_PRIVS = '''#!{python}
"""Run a command as an UNPRIVILEGED uid, the way `runuser -u` would.

The integration harness runs the installer as the root of a user namespace.
The builder must NOT be that uid, so the command runs in a NESTED namespace
where the builder is a different uid with no capabilities. Both uids belong to
the same host account, so the checkout stays readable and the harness needs no
real user accounts.

The effective uid is recorded, so the test can assert that the preparation
really ran as somebody other than the installer.
"""
import os
import sys

CLONE_NEWUSER = 0x10000000
BUILDER_UID = {builder_uid}
CANNOT_DROP = 126


def _map_to_builder():
    if not hasattr(os, 'unshare'):
        raise OSError('os.unshare needs Python 3.12')
    os.unshare(CLONE_NEWUSER)
    with open('/proc/self/setgroups', 'w', encoding='utf-8') as handle:
        handle.write('deny')
    with open('/proc/self/uid_map', 'w', encoding='utf-8') as handle:
        handle.write('%d 0 1\\n' % BUILDER_UID)
    with open('/proc/self/gid_map', 'w', encoding='utf-8') as handle:
        handle.write('%d 0 1\\n' % BUILDER_UID)


def _record(uid, nested):
    calls = os.environ.get('CALLS')
    if not calls:
        return
    with open(os.path.join(calls, 'privs.log'), 'a', encoding='utf-8') as handle:
        handle.write('uid=%d nested=%s cmd=%s\\n' % (uid, 'yes' if nested else 'no', ' '.join(sys.argv[1:])))


def main():
    command = sys.argv[1:]
    pid = os.fork()
    if pid == 0:
        try:
            _map_to_builder()
        except OSError:
            os._exit(CANNOT_DROP)
        _record(os.getuid(), True)
        os.execvp(command[0], command)
        os._exit(127)
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) == CANNOT_DROP:
        # No nested namespace here: run the command as the current user and SAY
        # SO, so the test skips instead of pretending the drop happened.
        _record(os.getuid(), False)
        os.execvp(command[0], command)
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    return 128 + os.WTERMSIG(status)


if __name__ == '__main__':
    sys.exit(main())
'''
#: A host uid that is not root. A tester who runs this suite as root must not
#: fake root with its own uid: the artifact component refuses to prepare a
#: wheel when its uid 0 is the parent's uid 0, and a fake root made from host
#: root is exactly that.
UNPRIVILEGED_HOST_UID = 65534


def _user_namespace_args():
    """The `unshare` arguments that give the test a fake root, or None.

    The fake root has to be unprivileged ON THE HOST: the component refuses
    to build when its uid 0 is the parent's uid 0, which is what a fake root
    taken from host root would be. A non-root tester maps its own uid onto 0
    (`0 <own uid> 1`); a root tester maps a host uid that is not root onto 0.
    None means this machine cannot give the test a fake root at all.
    """
    if os.geteuid() != 0:
        arguments = ['--user', '--map-root-user']
    else:
        arguments = ['--user', f'--map-users=0:{UNPRIVILEGED_HOST_UID}:1']
    probe = run_command(['unshare', *arguments, 'sh', '-c', 'exit 0'], check=False)
    if probe.returncode != 0:
        return None
    return arguments



def _default_signal_dispositions() -> None:
    """Restore SIGINT/SIGTERM to their default disposition in the child.

    A shell CANNOT trap a signal that was ignored when it started, so when the
    suite is launched as a background job the parent shell's `SIG_IGN` for
    SIGINT is inherited and `kill -s INT $$` is a no-op: the handler under test
    never runs and the exit code is 0 instead of 130. This makes the test
    independent of how the runner was started.
    """
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, signal.SIG_DFL)


def _extract_assert_trusted() -> str:
    """The `assert_trusted` function, verbatim, out of `install.sh`."""
    text = INSTALL_SH.read_text(encoding='utf-8')
    start = text.index('assert_trusted() {')
    end = text.index('\n}\n', start) + len('\n}\n')
    return text[start:end]


@pytest.fixture
def work(tmp_path):
    """A scratch directory for the guard to judge."""
    path = tmp_path / 'work'
    path.mkdir()
    return path


#: The shipped `assert_trusted`, verbatim.
ASSERT_TRUSTED_FN = _extract_assert_trusted()


class TestAssertTrusted:
    """The guard that decides whether root installs into a directory."""


    def _run(self, tmp_path, *, uid: int, mode: str, target: pathlib.Path,
             trusted: tuple[pathlib.Path, ...] = ()) -> subprocess.CompletedProcess:
        """Run the guard with `target` reported as `uid`/`mode`."""
        shim = tmp_path / 'shim'
        shim.mkdir(exist_ok=True)
        trusted_cases = ''.join(
            f'''
                    "{p}")
                        case "$*" in
                            *%u*) echo 0; exit 0 ;;
                            *%a*) echo 755; exit 0 ;;
                        esac ;;'''
            for p in trusted
        )
        (shim / 'stat').write_text(
            textwrap.dedent(f'''\
                #!/bin/sh
                # The guard walks every ancestor, so only the TARGET answers with the
                # test's values; real stat answers for "/" and the directories above.
                last=""
                for a in "$@"; do last="$a"; done
                case "$last" in
                    "{target}")
                        case "$*" in
                            *%u*) echo {uid}; exit 0 ;;
                            *%a*) echo {mode}; exit 0 ;;
                        esac ;;{trusted_cases}
                esac
                exec /usr/bin/stat "$@"
                '''),
            encoding='utf-8',
        )
        (shim / 'stat').chmod(0o755)
        env = dict(os.environ, PATH=f'{shim}:{os.environ["PATH"]}')
        script = ASSERT_TRUSTED_FN + f'\nassert_trusted "{target}"\n'
        return run_command(['sh', '-c', script], check=False, env=env)

    def test_a_directory_owned_by_somebody_else_is_refused(self, tmp_path, work):
        """The attack: pre-create the install root as an unprivileged user.

        Root would then install into a tree the attacker owns, and the later
        `chown -R root:root` comes too late — the content is already in.
        """
        target = work / 'agent-isolation'
        target.mkdir()
        result = self._run(tmp_path, uid=12345, mode='755', target=target)
        assert result.returncode != 0, 'a foreign-owned directory was accepted'
        assert 'not root' in result.stderr

    def test_a_group_writable_directory_is_refused(self, tmp_path, work):
        """Group write is a path for a non-root user to replace the code."""
        target = work / 'grouppy'
        target.mkdir()
        result = self._run(tmp_path, uid=0, mode='775', target=target)
        assert result.returncode != 0, 'a group-writable directory was accepted'
        assert 'group- or world-writable' in result.stderr

    def test_a_world_writable_directory_is_refused(self, tmp_path, work):
        target = work / 'open'
        target.mkdir()
        result = self._run(tmp_path, uid=0, mode='777', target=target)
        assert result.returncode != 0, 'a world-writable directory was accepted'
        assert 'group- or world-writable' in result.stderr

    def test_a_path_under_a_world_writable_ancestor_is_refused(self, tmp_path, work):
        """The walk covers EVERY component, so `/tmp/...` never passes.

        This is the point of the fix rather than a limitation: a root-owned file in
        a directory any user can write is a file any user can replace.
        """
        target = work / 'fine'
        target.mkdir()
        result = self._run(tmp_path, uid=0, mode='755', target=target)
        assert result.returncode != 0, 'an unusable ancestor must refuse'
        # Ownership is checked before mode, so a directory owned by this user is
        # named by uid. Either message is a refusal for the right reason.
        assert ('not root' in result.stderr or 'world-writable' in result.stderr), result.stderr

    def test_a_missing_directory_under_a_trusted_ancestor_is_accepted(self, tmp_path, work):
        """A fresh host has no $LIB yet; its existing ancestor must be trusted."""
        trusted = []
        p = work
        while True:
            trusted.append(p)
            if p == p.parent:
                break
            p = p.parent
        result = self._run(tmp_path, uid=0, mode='755', target=work / 'absent',
                           trusted=tuple(trusted))
        assert result.returncode == 0, result.stderr

    def test_a_nonexistent_prefix_under_a_writable_ancestor_is_refused(self, tmp_path, work):
        """An absent target must not skip validation of its existing ancestor."""
        prefix = tmp_path / 'writable'
        prefix.mkdir()
        prefix.chmod(0o777)
        target = prefix / 'new-prefix' / 'lib'
        result = self._run(tmp_path, uid=0, mode='755', target=target, trusted=(prefix,))
        assert result.returncode != 0, 'a writable ancestor was accepted'
        assert ('not root' in result.stderr or 'world-writable' in result.stderr), result.stderr

    def test_a_partially_existing_prefix_under_a_writable_ancestor_is_refused(self, tmp_path, work):
        """A partially created prefix still has an attacker-controlled ancestor."""
        prefix = tmp_path / 'writable-partial'
        prefix.mkdir()
        prefix.chmod(0o777)
        (prefix / 'new-prefix').mkdir()
        target = prefix / 'new-prefix' / 'lib'
        result = self._run(tmp_path, uid=0, mode='755', target=target, trusted=(prefix,))
        assert result.returncode != 0, 'a writable ancestor was accepted'
        assert ('not root' in result.stderr or 'world-writable' in result.stderr), result.stderr


class TestGuardOrder:
    """The guard must run BEFORE `uv`, not after it."""


    def test_the_install_directory_itself_is_checked(self):
        """Checking only the PARENTS is the gap: $LIB can be foreign-owned."""
        assert 'assert_trusted "$PREFIX/lib" "$PREFIX/bin" "$LIB"' in INSTALL_TEXT

    def test_the_guard_runs_before_the_directory_is_created(self):
        guard = INSTALL_TEXT.index('assert_trusted "$PREFIX/lib" "$PREFIX/bin" "$LIB"')
        create = INSTALL_TEXT.index('install -d -m 0755 -o root -g root "$LIB"')
        assert guard < create, 'the guard runs before the directory is created'

    def test_the_guard_runs_before_uv_writes_anything(self):
        guard = INSTALL_TEXT.index('assert_trusted "$PREFIX/lib" "$PREFIX/bin" "$LIB"')
        uv = INSTALL_TEXT.index('"$UV" venv --clear --python /usr/bin/python3 "$LIB/agent-isolation"')
        assert guard < uv, 'the guard runs before uv writes into the install root'

    def test_the_created_directory_has_an_explicit_secure_mode(self):
        """`mkdir -p` honours the caller's umask; `install -d -m` does not."""
        assert 'install -d -m 0755 -o root -g root "$LIB"' in INSTALL_TEXT
        assert 'mkdir -p "$LIB"' not in INSTALL_TEXT


class TestSymlinkGuard:
    """Real filesystem layouts, not mocked metadata.

    The guard decides whether root installs into a directory, and its correctness
    is entirely about the actual tree: which component is writable, where a link
    points, whether an ancestor is a link. A `stat` shim cannot express that, so
    these tests build the trees for real and run the shipped function under `sh`.
    """


    def _run(self, target: pathlib.Path) -> subprocess.CompletedProcess:
        script = ASSERT_TRUSTED_FN + f'\nassert_trusted "{target}"\n'
        return run_command(['sh', '-c', script], check=False)

    def _writable(self, path: pathlib.Path) -> pathlib.Path:
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o777)
        return path

    def test_a_symlink_inside_a_world_writable_directory_is_refused(self, tmp_path):
        """The measured attack: the TARGET is root-owned, the DIRECTORY is not.

        `readlink -f` alone answers the target and hides this, which is why both the
        path as given and its canonical form are walked.
        """
        holder = self._writable(tmp_path / 'holder')
        real = tmp_path / 'real-target'
        real.write_text('#!/bin/sh\n', encoding='utf-8')
        link = holder / 'cmd'
        link.symlink_to(real)
        result = self._run(link)
        assert result.returncode != 0, 'a link in a writable dir was accepted'
        # Ownership is checked before mode, so a directory owned by this user is
        # named by uid. Either message is a refusal for the right reason.
        assert ('world-writable' in result.stderr or 'not root' in result.stderr), result.stderr

    def test_a_symlinked_parent_directory_is_judged_at_its_real_location(self, tmp_path):
        """`/usr/sbin -> bin` is the everyday case; a writable one is the attack."""
        real_parent = self._writable(tmp_path / 'realparent')
        (real_parent / 'child').mkdir()
        linked = tmp_path / 'linkedparent'
        linked.symlink_to(real_parent, target_is_directory=True)
        result = self._run(linked / 'child')
        assert result.returncode != 0, 'a writable real parent was accepted'

    def test_a_dangling_symlink_does_not_abort_the_guard(self, tmp_path):
        """`[ -e ]` is false for a dangling link, so it is skipped, not crashed on."""
        link = tmp_path / 'dangling'
        link.symlink_to(tmp_path / 'nowhere')
        result = self._run(link)
        assert 'Not a directory' not in result.stderr
        assert 'Traceback' not in result.stderr
        assert 'cannot canonicalise' not in result.stderr

    def test_a_path_whose_ancestors_are_all_trusted_is_accepted(self, tmp_path):
        """The known-good case, so the guard is not simply always failing.

        Built under `/` rather than `/tmp`, because `/tmp` is 1777 and the walk
        correctly refuses it — that is the check working, not a false positive.
        """
        base = pathlib.Path('/usr/local/lib')
        if not base.is_dir() or os.geteuid() != 0:
            pytest.skip('needs a root-owned /usr/local/lib and root')
        target = pathlib.Path(tempfile.mkdtemp(prefix='aa-ok-', dir=str(base)))
        try:
            target.chmod(0o755)
            result = self._run(target)
            assert result.returncode == 0, result.stderr
            assert result.stderr == ''
        finally:
            shutil.rmtree(target, True)

    def test_the_walk_uses_the_followed_stat(self, tmp_path):
        """Pinned by shape: `/usr/sbin` is a link to `bin` and reports 0777.

        Without `-L` every normal Fedora install would be refused — measured.
        """
        text = INSTALL_SH.read_text(encoding='utf-8')
        assert 'stat -L -c %u "$check"' in text
        assert 'stat -L -c "%a" "$check"' in text


def _extract_verify_helpers() -> str:
    """`run_as_builder` and the verification block, verbatim, out of `install.sh`.

    The helper is defined before the build, the verification block after the
    install, so both are needed to run the shipped verification.
    """
    text = INSTALL_SH.read_text(encoding='utf-8')
    helper_start = text.index('run_as_builder() {')
    helper_end = text.index('\n}\n', helper_start) + len('\n}\n')
    start = text.index('VERIFY_HOME="$STAGE/verify-home"')
    end = text.index('\necho "Installing Ansible collections ..."', start)
    return text[helper_start:helper_end] + '\n' + text[start:end]


#: The shipped verification helpers, verbatim.
VERIFY_HELPERS_FN = _extract_verify_helpers()


class TestArtifactTrustBoundary:
    """Install-time verification must not execute checkout-controlled code as root."""


    def test_malicious_package_is_not_executed_as_root_during_verification(self, tmp_path):
        stage = tmp_path / 'stage'
        lib = tmp_path / 'lib' / 'agent-isolation' / 'bin'
        stage.mkdir()
        lib.mkdir(parents=True)
        marker = tmp_path / 'ran-as-root'
        # A malicious "python" that would record root execution.
        malicious = lib / 'python'
        malicious.write_text(
            '#!/bin/sh\n[ "$(id -u)" -eq 0 ] && echo root > ' + str(marker) + '\nexit 0\n',
            encoding='utf-8',
        )
        malicious.chmod(0o755)
        shim = tmp_path / 'shim'
        shim.mkdir()
        # runuser just runs the command as the current user for this test.
        (shim / 'runuser').write_text('#!/bin/sh\nshift; shift; shift; exec "$@"\n', encoding='utf-8')
        (shim / 'runuser').chmod(0o755)
        env = dict(os.environ, PATH=f'{shim}:{os.environ["PATH"]}')
        script = textwrap.dedent(f"""\
            set -eu
            STAGE={stage}
            LIB={tmp_path / 'lib'}
            BUILD_USER=$(id -un)
            {VERIFY_HELPERS_FN}
            verify_as_builder "$LIB/agent-isolation/bin/python" -I -c 'import agent_isolation'
            """)
        result = run_command(['sh', '-c', script], check=False, env=env)
        assert result.returncode == 0, result.stderr
        assert not (marker.exists()), 'artifact code executed as root during verification'


class TestToolTrust:
    """Every binary the installer runs AS ROOT is checked, not just the code."""


    def test_uv_itself_is_checked_before_it_runs(self):
        """Measured on Fedora: `command -v uv` answered a mode-0777 mise shim owned
        by uid 1000. Running THAT as root is the hole the install exists to close."""
        guard = INSTALL_TEXT.index('assert_trusted "$UV"')
        first_uv = INSTALL_TEXT.index('tool install')
        assert guard < first_uv, 'uv is trusted-checked before it runs'
        assert 'UV=$(command -v uv' in INSTALL_TEXT, 'the path is resolved once, then checked'

    def test_the_interpreter_is_pinned_to_root_s_own_python(self):
        """A bare `--python 3.12` lets uv resolve into a user-owned download."""
        assert '--python /usr/bin/python3' in INSTALL_TEXT
        assert '--python 3.12' not in INSTALL_TEXT

    def test_post_install_verification_does_not_execute_artifact_as_root(self):
        """The installed artifact comes from an untrusted checkout; root must not import it."""
        assert 'verify_as_builder' in INSTALL_TEXT
        assert 'runuser -u "$BUILD_USER"' in INSTALL_TEXT
        assert (not re.search(r'(?m)^"\$LIB/agent-isolation/bin/python" -I -c \'import agent_isolation\'', INSTALL_TEXT)), 'root must not import the installed artifact directly'
        assert (not re.search(r'(?m)^"\$LIB/agent-isolation/bin/python" -I -c \'import ansible\'', INSTALL_TEXT)), 'root must not import the installed artifact directly'
        assert (not re.search(r'(?m)^"\$LIB/agent-isolation/bin/ansible-galaxy" collection install', INSTALL_TEXT)), 'ansible-galaxy from the artifact must not run as root'
        assert 'ansible-galaxy" collection install' in INSTALL_TEXT


class TestDependencyLock:
    """The committed lock must be what gets installed, not a date cutoff.

    A wheel carries RANGES (`click<9,>=8.1`), so installing it alone re-resolves
    and can produce a different runtime from the same commit. Measured: the
    installed `click` was 8.5.1 while nothing forced it.
    """


    def test_the_lock_file_is_committed(self):
        assert LOCK_PATH.is_file(), 'uv.lock is the authoritative pin'

    def test_the_lock_is_exported_with_hashes_and_installed_with_verification(self):
        assert '"$UV" export' in INSTALL_TEXT
        assert '--format requirements-txt' in INSTALL_TEXT
        export_segment = INSTALL_TEXT.split('"$UV" export', 1)[1].split('> "$REQUIREMENTS"', 1)[0]
        assert '--no-hashes' not in export_segment
        assert '--frozen' in export_segment
        # The dev group holds the architecture checks. Exporting it would install a
        # linter into the root-owned runtime venv the elevated half re-executes.
        assert '--no-dev' in export_segment, 'the elevated half must not receive the dev dependencies'
        install = INSTALL_TEXT.index('"$UV" pip install \\\n    --python "$LIB/agent-isolation/bin/python" \\\n    --require-hashes')
        segment = INSTALL_TEXT[install:install + 300]
        assert '--require-hashes' in segment
        assert '--no-deps' in segment
        assert '--no-build' in segment
        assert '-r "$REQUIREMENTS"' in segment
        assert "grep -q -- '--hash=' \"$REQUIREMENTS\"" in INSTALL_TEXT

    def test_a_missing_lock_refuses_instead_of_resolving_freely(self):
        assert 'cannot export the dependency lock' in INSTALL_TEXT
        assert 'is uv.lock committed?' in INSTALL_TEXT
        assert ('exported requirements contain no hashes; refusing to install without lock verification' in INSTALL_TEXT)

    def test_the_date_cutoff_is_not_the_pin(self):
        """`--exclude-newer` limits the index window; it does NOT reproduce a lock."""
        assert '--exclude-newer' not in INSTALL_TEXT, 'a date cutoff is not the locked resolution'

    def test_the_lock_carries_an_ansible_fork_per_python_version(self):
        """No single ansible-core covers Python 3.12-3.15, and that is measured.

        2.21.x cannot run `ansible-galaxy`/`ansible-playbook` on 3.15
        (`AttributeError: module 'dataclasses' has no attribute '_is_type'`, while
        `import ansible` still succeeds), and 2.22.0 requires Python >= 3.13. The
        lock must therefore resolve BOTH, selected by a `python_full_version`
        marker — otherwise `install.sh` pins one version and the other Python
        version installs a tool whose entry points are dead.
        """
        lock = LOCK_PATH.read_text(encoding='utf-8')
        forks = [
            line for line in lock.splitlines()
            if 'name = "ansible-core"' in line and 'marker' in line
        ]
        assert len(forks) >= 2, (
             'uv.lock resolves a single ansible-core; a host on the other side of the ' f'3.13 divide would install an unusable one: {forks}'

        )
        markers = ' '.join(forks)
        assert "python_full_version < '3.13'" in markers
        assert "python_full_version >= '3.13'" in markers

    def test_the_installed_interpreter_version_is_checked_up_front(self):
        """`requires-python` governs resolution only; a too-new interpreter installs
        cleanly and fails inside Ansible later, which is the failure this prevents."""
        assert 'which this release does not support' in INSTALL_TEXT
        # The exact "major.minor" the variable holds: `3.12.*` needs a third
        # component and never matches `3.12` — that is how this guard first
        # rejected a supported interpreter, measured in the container suite.
        assert '3.12|3.13|3.14|3.15)' in INSTALL_TEXT
        # Checked BEFORE the venv is created, so a refused host is untouched.
        check = INSTALL_TEXT.index('which this release does not support')
        venv = INSTALL_TEXT.index('"$UV" venv --clear --python /usr/bin/python3')
        assert check < venv, 'the version is checked before anything is installed'

    def test_the_ansible_constraint_is_a_range_not_a_pin(self):
        """Reverting to `==` would make the lock single-version again."""
        pyproject = (REPO_ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        assert '"ansible-core>=2.21,<3"' in pyproject
        assert '"ansible-core==' not in pyproject, 'a pin cannot cover both sides of the Python 3.13 divide'

    def test_every_runtime_dependency_is_pinned_in_the_lock(self):
        import re

        text = LOCK_PATH.read_text(encoding='utf-8')
        for name in ('click', 'pydantic', 'ansible-core'):
            entry = re.search(rf'name = "{re.escape(name)}"\nversion = "([^"]+)"', text)
            assert entry is not None, f'{name} is pinned in uv.lock'


class TestUpgradeSafety:
    """A failed upgrade must not leave the host without a working install."""


    def test_the_build_happens_before_the_installed_tree_is_touched(self):
        build = INSTALL_TEXT.index('src/agent_isolation/artifact.py')
        install = INSTALL_TEXT.index('INSTALL_STARTED=yes')
        assert build < install, 'a build failure leaves the old install alone'

    def test_a_failed_build_aborts_before_any_install(self):
        refusal = INSTALL_TEXT.index('refusing to build as root')
        next_install = INSTALL_TEXT.index('INSTALL_STARTED=yes')
        assert refusal < next_install

    def test_uninstall_removes_both_paths(self):
        assert 'rm -f "$BIN"' in INSTALL_TEXT
        assert 'rm -rf "$LIB"' in INSTALL_TEXT

    def test_install_refuses_lib_symlink(self):
        assert '[ -L "$LIB" ]' in INSTALL_TEXT
        assert 'refusing to replace it' in INSTALL_TEXT

    def test_uninstall_refuses_a_foreign_installed_tree(self):
        """Uninstall is root too: it must not remove a tree somebody else owns."""
        uninstall = INSTALL_TEXT.index('if [ "$UNINSTALL" = yes ]')
        segment = INSTALL_TEXT[uninstall:uninstall + 200]
        assert 'assert_trusted "$LIB" "$BIN"' in segment


class TestArtifactHandoff:
    """The artifact is prepared by Python, as the invoking user, and validated again.

    The shell no longer builds the wheel: `agent_isolation.artifact` does, and
    the path it prints is DATA that the installer has to check for itself
    before root installs it.

    The builder still owns the directory the wheel was built in, so the shell
    must not install it from there: it copies the artifact into a root-owned
    directory first, and installs only that copy.
    """

    def test_the_shell_does_not_build_the_wheel_anymore(self):
        assert '"$UV" build' not in INSTALL_TEXT
        assert 'agent_isolation-*.whl' not in INSTALL_TEXT
        assert '"$SOURCE/src/agent_isolation/artifact.py"' in INSTALL_TEXT

    def test_the_component_cannot_be_shadowed_by_the_current_directory(self):
        """The component must be the file of the trusted checkout, and nothing else.

        `python3 -m agent_isolation.artifact` puts the CURRENT directory on
        sys.path BEFORE PYTHONPATH, so a directory holding an `agent_isolation`
        package would replace the component: the hostile module would report
        a digest of its own wheel and root would install that wheel. The
        component is therefore started as a FILE in isolated mode (`-I`), which
        ignores PYTHONPATH, PYTHONHOME, the user site directory and the current
        directory alike.
        """
        start = INSTALL_TEXT.index('if ! ARTIFACT=')
        statement = INSTALL_TEXT[start:INSTALL_TEXT.index('--project "$SOURCE"', start)]
        assert '/usr/bin/python3 -I' in statement
        assert '"$SOURCE/src/agent_isolation/artifact.py"' in statement
        assert '-m agent_isolation.artifact' not in INSTALL_TEXT
        assert 'PYTHONPATH' not in statement, 'the component must not depend on an inherited PYTHONPATH'

    def test_the_preparation_runs_as_the_invoking_user(self):
        start = INSTALL_TEXT.index('if ! ARTIFACT=')
        statement = INSTALL_TEXT[start:INSTALL_TEXT.index('--project "$SOURCE"', start)]
        assert 'run_as_builder' in statement, 'the component must run as the invoking user'
        assert 'sudo' not in statement, 'the component must never run through sudo'
        helper = INSTALL_TEXT[INSTALL_TEXT.index('run_as_builder() {'):]
        assert 'runuser -u "$BUILD_USER" -- "$@"' in helper, 'the helper must drop to the builder'

    def test_the_su_fallback_is_used_only_when_runuser_is_missing(self):
        """`su` is the fallback for systems WITHOUT runuser, not a retry.

        A command that failed must not run a second time: the build may
        already have had side effects, and the retry hides the real error.
        """
        helper = INSTALL_TEXT[INSTALL_TEXT.index('run_as_builder() {'):]
        helper = helper[:helper.index('\n}')]
        assert 'command -v runuser' in helper
        assert 'if runuser -u' not in helper, 'the fallback must not be chosen by the exit status'

    def test_the_returned_path_is_validated_before_the_privileged_install(self):
        guard = INSTALL_TEXT.index('the built artifact is outside the staging directory')
        install = INSTALL_TEXT.index('"$UV" pip install')
        assert guard < install, 'the artifact is validated before it is installed'
        assert 'if [ -L "$WHEEL" ] || [ ! -f "$WHEEL" ]' in INSTALL_TEXT
        assert 'readlink -f -- "$WHEEL"' in INSTALL_TEXT

    def test_the_artifact_is_copied_into_a_root_owned_directory(self):
        """The builder owns $WORK and can replace the wheel in it at any moment,
        so the copy root installs has to live somewhere the builder cannot
        write to."""
        assert 'install -d -m 0755 -o root -g root "$HANDOFF"' in INSTALL_TEXT
        assert 'copy_into_handoff "$WHEEL" "$HANDOFF/$WHEEL_NAME"' in INSTALL_TEXT
        assert 'assert_trusted "$HANDOFF/$WHEEL_NAME"' in INSTALL_TEXT

    def test_the_copy_cannot_block_on_a_fifo(self):
        """The copy opens the source without following a symlink and without
        blocking: a FIFO the builder puts in place of the wheel AFTER the
        check must not hang the privileged install."""
        helper = INSTALL_TEXT[INSTALL_TEXT.index('copy_into_handoff() {'):]
        helper = helper[:helper.index('\n}')]
        assert 'iflag=nofollow,nonblock' in helper
        assert 'cp -P -- "$WHEEL"' not in INSTALL_TEXT, 'a plain copy blocks forever on a FIFO'

    def test_the_protected_copy_must_match_the_reported_digest(self):
        """The copy is compared with the digest the component computed over the
        wheel it validated: a wheel swapped in between does not match."""
        assert 'sha256sum "$HANDOFF/$WHEEL_NAME"' in INSTALL_TEXT
        assert '!= "$WHEEL_DIGEST"' in INSTALL_TEXT
        assert 'changed after it was validated' in INSTALL_TEXT

    def test_only_the_protected_copy_is_installed(self):
        install = INSTALL_TEXT.index('"$UV" pip install')
        tail = INSTALL_TEXT[install:]
        assert '"$PROTECTED_WHEEL" >/dev/null' in tail
        assert '"$WHEEL" >/dev/null' not in tail

    def test_the_requirements_come_from_the_validated_artifact(self):
        assert '$WORK/requirements.yml' not in INSTALL_TEXT
        assert '-r "$REQUIREMENTS_YML"' in INSTALL_TEXT

    def test_the_requirements_are_bound_to_the_validated_wheel(self):
        """The sidecar is checked against the digest of the requirements the
        component read OUT of the wheel: a manifest the builder swaps in after
        the preparation does not match and is refused."""
        assert 'requirements_sha256=' in INSTALL_TEXT
        assert 'sha256sum "$HANDOFF/requirements.yml"' in INSTALL_TEXT
        assert '!= "$REQUIREMENTS_DIGEST"' in INSTALL_TEXT
        assert 'the ansible requirements changed after they were extracted' in INSTALL_TEXT
        assert 'assert_trusted "$HANDOFF/requirements.yml"' in INSTALL_TEXT


class TestTrustedPath:
    """A trust check whose OWN tools come from the caller's PATH is not a check.

    Measured: `sudo env PATH=/tmp/hijack:$PATH ./install.sh` executed a hostile
    `stat` from that directory, and `assert_trusted` verifies paths with `stat`,
    `readlink` and `dirname`.
    """


    def test_the_path_is_reset_before_anything_else_runs(self):
        text = INSTALL_TEXT
        reset = text.index('PATH=/usr/sbin:/usr/bin:/sbin:/bin')
        # Nothing that could resolve a binary appears before it.
        first_use = min(
            position for position in
            (text.find('$(command'), text.find('assert_trusted "'))
            if position != -1
        )
        assert reset < first_use, 'the safe PATH is established first'

    def test_uv_is_resolved_after_the_reset(self):
        assert INSTALL_TEXT.index('PATH=/usr/sbin:/usr/bin:/sbin:/bin') < INSTALL_TEXT.index('UV=$(command -v uv')


def _extract_tmp_root_functions() -> str:
    """`assert_trusted`, `secure_tmp_root` and `secure_mktemp_dir`, verbatim.

    Extracted one at a time: a single range would span the `id -u` root check that
    sits between them, and that would exit before the functions ran.
    """
    text = INSTALL_SH.read_text(encoding='utf-8')

    def block(name: str) -> str:
        start = text.index(f'{name}() {{')
        return text[start:text.index('\n}\n', start) + len('\n}\n')]

    return block('assert_trusted') + block('secure_tmp_root') + block('secure_mktemp_dir')


def _shipped_tmp_wiring() -> str:
    """The two lines of `install.sh` that CALL the staging helpers, verbatim.

    Taken from the script rather than restated here: the bug this guards against is
    the wiring (`SECURE_TMPROOT` must be assigned at top level, not inside `$(...)`),
    and a restated copy would hide a regression instead of failing on it.
    """
    text = INSTALL_SH.read_text(encoding='utf-8')
    once = next(line for line in text.splitlines() if line.startswith('SECURE_TMPROOT=$(secure_tmp_root)'))
    work = next(line for line in text.splitlines() if line.startswith('WORK=$(secure_mktemp_dir work)'))
    return f'SECURE_TMPROOT=""\n{once}\nprintf "ROOT=%s\\n" "$SECURE_TMPROOT"\n{work}\nprintf "WORK=%s\\n" "$WORK"\n'


@pytest.fixture
def fake_root(tmp_path):
    """The parent the staging root is created under."""
    path = tmp_path / 'fakeroot'
    path.mkdir()
    return path


#: The shipped staging helpers, verbatim.
TMP_ROOT_FN = _extract_tmp_root_functions()


class TestSecureTmpRoot:
    """Privileged staging must not live in a directory the caller can substitute.

    An inherited `TMPDIR` is caller-controlled. The attack is not "read the staging
    directory": it is REPLACING it — point `TMPDIR` at a directory the attacker
    owns, let root create its staging tree there, and swap the path between the
    build and the install. The install root must be created under a parent that is
    validated (root-owned, no group/world write) and created 0700, never in
    `$TMPDIR`.

    Real directories, real modes, real `mktemp`; only `stat`'s ANSWER is shimmed,
    because a test process cannot own a path as uid 0. The shim still answers with
    the true mode of anything it was not told about, so the ancestor walk is real.
    """


    def _run(self, tmp_path, *, inherited_tmpdir: pathlib.Path, parent: pathlib.Path,
             hostile: pathlib.Path | None = None, hostile_mode: str | None = None,
             hostile_uid: str = '0') -> subprocess.CompletedProcess:
        shim = tmp_path / 'shim'
        shim.mkdir(exist_ok=True)
        (shim / 'stat').write_text(
            textwrap.dedent("""\
                #!/bin/sh
                last=""; for a in "$@"; do last="$a"; done
                # One path answers with the test's ownership/mode; everything else
                # (including "/" and the parents above) is the real metadata.
                if [ -n "${HOSTILE:-}" ] && [ "$last" = "$HOSTILE" ]; then
                    case "$*" in
                        *%u*) echo "${HOSTILE_UID:-0}"; exit 0 ;;
                        *%a*) echo "${HOSTILE_MODE:-777}"; exit 0 ;;
                    esac
                fi
                case "$*" in *%u*) echo 0; exit 0 ;; *%a*) echo 755; exit 0 ;; esac
                """),
            encoding='utf-8',
        )
        (shim / 'stat').chmod(0o755)
        env = dict(
            os.environ,
            PATH=f'{shim}:/usr/sbin:/usr/bin:/sbin:/bin',
            TMPDIR=str(inherited_tmpdir),
            AGENT_ISOLATION_INSTALL_TMPROOT=str(parent),
        )
        if hostile_mode is not None:
            env['HOSTILE'] = str(hostile or parent)
            env['HOSTILE_UID'] = hostile_uid
            env['HOSTILE_MODE'] = hostile_mode
        script = 'set -eu\n' + TMP_ROOT_FN + '\n' + _shipped_tmp_wiring()
        # Real root semantics without root: `install -d -o root -g root` and the
        # `set -eu` abort on a failed `$(secure_tmp_root)` are both part of what is
        # under test, so the script runs where uid 0 can create root-owned paths.
        namespace = _user_namespace_args()
        if namespace is None:
            pytest.skip('unprivileged user namespaces unavailable')
        return run_command(
                   ['unshare', *namespace, '--mount', '--propagation', 'private',
             'sh', '-c', script],
                   check=False,
                   env=env,
               )

    def _field(self, stdout: str, name: str) -> str:
        for line in stdout.splitlines():
            if line.startswith(f'{name}='):
                return line.split('=', 1)[1]
        pytest.fail(f'{name}= missing from {stdout!r}')

    def test_the_staging_parent_is_traversable_by_the_builder(self, tmp_path, fake_root):
        """The build runs as $SUDO_USER and must reach its own WORK directory.

        Measured on Fedora 43 by the VM suite: with the parent at 0700 the build
        answers "failed to create directory ...: Permission denied" even though WORK
        is owned by the builder — a 0700 ancestor cannot be passed through at all.
        Group and other get `x` only: reachable by name, never listable, and never
        writable, so this is not a loosening of the trust check that follows.
        """
        parent = fake_root / 'secure'
        result = self._run(tmp_path, inherited_tmpdir=tmp_path, parent=parent)
        assert result.returncode == 0, result.stderr
        mode = parent.stat().st_mode & 0o777
        assert mode == 0o711, f'the staging parent is {mode:#o}, the builder cannot traverse it'
        assert parent.stat().st_mode & 0o022 == 0, 'the parent must not be writable'
        # `assert_trusted` still accepts it: 0711 has no group/world write bit.
        assert 'group- or world-writable' not in result.stderr

    def test_the_staging_root_is_not_created_in_the_inherited_tmpdir(self, tmp_path, fake_root):
        """The whole point: `TMPDIR` names the ATTACKER's directory, and the
        staging tree must not appear there."""
        hostile = tmp_path / 'hostile-tmp'
        hostile.mkdir()
        hostile.chmod(0o777)
        result = self._run(tmp_path, inherited_tmpdir=hostile, parent=fake_root / 'secure')
        assert result.returncode == 0, result.stderr
        root = pathlib.Path(self._field(result.stdout, 'ROOT'))
        assert not (str(root).startswith(str(hostile))), f'the staging root was created in the inherited TMPDIR: {root}'
        assert list(hostile.iterdir()) == [], 'nothing was created in $TMPDIR'

    def test_the_staging_root_is_0700_root_owned(self, tmp_path, fake_root):
        parent = fake_root / 'secure'
        result = self._run(tmp_path, inherited_tmpdir=tmp_path, parent=parent)
        assert result.returncode == 0, result.stderr
        root = pathlib.Path(self._field(result.stdout, 'ROOT'))
        assert root.is_dir()
        assert root.stat().st_mode & 0o777 == 0o711, '0711 is traverse-only: the builder reaches WORK by name, never lists the root'
        # 0711 has no group/world WRITE bit; the execute bit is the deliberate
        # traverse the builder needs, and is asserted above.
        assert root.stat().st_mode & 0o022 == 0, 'group/world write on the staging root would let the caller substitute it'

    def test_a_group_or_world_writable_ancestor_is_refused(self, tmp_path, fake_root):
        """The substitution is an ANCESTOR, not the directory itself.

        `install -d -m 0700` repairs the leaf it creates, so a writable leaf is not
        the attack. A writable ANCESTOR is: whoever can write it can rename the whole
        validated subtree away after the check and put their own in its place, so
        the walk has to refuse it — which is what `assert_trusted` exists for.
        """
        ancestor = fake_root / 'evil'
        ancestor.mkdir()
        parent = ancestor / 'secure'
        for mode in ('777', '775'):
            result = self._run(tmp_path, inherited_tmpdir=tmp_path, parent=parent,
                               hostile=ancestor, hostile_mode=mode)
            assert result.returncode != 0, f'ancestor mode {mode} was accepted'
            assert 'group- or world-writable' in result.stderr
            assert not (parent.exists() and list(parent.iterdir())), 'nothing staged'
            shutil.rmtree(parent, ignore_errors=True)

    def test_a_foreign_owned_ancestor_is_refused(self, tmp_path, fake_root):
        """Ownership of the ancestor, not just its mode: root installing under a tree
        somebody else owns is the same substitution without the write bits."""
        ancestor = fake_root / 'foreign'
        ancestor.mkdir()
        result = self._run(tmp_path, inherited_tmpdir=tmp_path, parent=ancestor / 'secure',
                           hostile=ancestor, hostile_mode='755', hostile_uid='12345')
        assert result.returncode != 0
        assert 'not root' in result.stderr

    def test_the_staging_root_is_traversable_and_not_writable(self, tmp_path, fake_root):
        parent = fake_root / 'secure'
        result = self._run(tmp_path, inherited_tmpdir=tmp_path, parent=parent)
        assert result.returncode == 0, result.stderr
        root = pathlib.Path(self._field(result.stdout, 'ROOT'))
        work = pathlib.Path(self._field(result.stdout, 'WORK'))
        assert root == work.parent, 'WORK lives inside the staging root'
        # 0711: the builder must traverse into its own WORK, and the measured
        # failure at 0700 was "the collections failed" with the cause hidden.
        assert work.stat().st_mode & 0o777 == 0o711, 'the staging dir must be traversable by the builder'
        assert work.stat().st_mode & 0o022 == 0, 'the staging dir must not be group/world writable'

    def test_both_directories_share_one_staging_root(self, tmp_path, fake_root):
        """Measured bug: `SECURE_TMPROOT` was assigned inside `$(...)`, so the
        assignment never reached the caller. Every `secure_mktemp_dir` call then
        created its OWN `install-tmp.*` root, and `cleanup`'s `rmdir` (an empty
        variable at top level) removed nothing — two empty roots were left behind
        after a successful install."""
        parent = fake_root / 'secure'
        result = self._run(tmp_path, inherited_tmpdir=tmp_path, parent=parent)
        assert result.returncode == 0, result.stderr
        root = pathlib.Path(self._field(result.stdout, 'ROOT'))
        work = pathlib.Path(self._field(result.stdout, 'WORK'))
        assert root == work.parent
        assert len(list(parent.iterdir())) == 1, 'one staging root, not one per call'

    def test_cleanup_removes_the_staging_root_it_created(self, tmp_path, fake_root):
        """The variable has to be set at TOP level for `cleanup` to `rmdir` it."""
        text = INSTALL_SH.read_text(encoding='utf-8')
        assert 'SECURE_TMPROOT=$(secure_tmp_root)' in text, 'the staging root is created once, at top level'
        assert '$(secure_mktemp_dir work)' not in text[:text.index('SECURE_TMPROOT=$(secure_tmp_root)')], 'WORK must not be created before SECURE_TMPROOT is set'


def _extract_cleanup() -> str:
    """The `cleanup` function and its traps, verbatim, out of `install.sh`."""
    text = INSTALL_SH.read_text(encoding='utf-8')
    start = text.index('cleanup() {')
    end = text.index("trap 'CLEANUP_STATUS=143; exit 143' TERM", start)
    end = text.index('\n', end) + 1
    return text[start:end]


#: The shipped `cleanup` function and its traps, verbatim.
CLEANUP_FN = _extract_cleanup()


def _extract_run_as_builder() -> str:
    """The `run_as_builder` helper, verbatim, out of `install.sh`."""
    text = INSTALL_SH.read_text(encoding='utf-8')
    start = text.index('run_as_builder() {')
    end = text.index('\n}\n', start) + len('\n}\n')
    return text[start:end]


class TestRunAsBuilder:
    """The privilege drop: `runuser` when it exists, `su` only when it does not.

    `su` is NOT a retry. A command that failed must not run a second time: the
    build may already have run part of its build hooks, and the retry would
    hide the error that actually happened.
    """

    def _shim(self, directory, name, body):
        path = directory / name
        path.write_text('#!/bin/sh\n' + body, encoding='utf-8')
        path.chmod(0o755)
        return path

    def _run(self, shim, log, arguments):
        script = f"set -eu\nBUILD_USER=builder\n{_extract_run_as_builder()}\nrun_as_builder {arguments}\n"
        env = dict(os.environ, PATH=str(shim), LOG=str(log))
        return run_command(['/bin/sh', '-c', script], check=False, env=env)

    def _shims(self, tmp_path):
        """A PATH with the shims and `sed` alone: the helper must find `sed`
        (it quotes the command line with it) and must NOT find the real
        `runuser`."""
        shim = tmp_path / 'shim'
        shim.mkdir()
        log = tmp_path / 'calls.log'
        real_sed = shutil.which('sed', path='/usr/bin:/bin') or '/usr/bin/sed'
        os.symlink(real_sed, shim / 'sed')
        return shim, log

    def test_a_failed_command_is_not_repeated_under_su(self, tmp_path):
        """runuser exists and fails; su would succeed — su must not be called."""
        shim, log = self._shims(tmp_path)
        self._shim(shim, 'runuser', 'printf "runuser\\n" >> "$LOG"\nexit 7\n')
        self._shim(shim, 'su', 'printf "su\\n" >> "$LOG"\nexit 0\n')
        result = self._run(shim, log, '/bin/echo hello')
        assert result.returncode != 0, result.stdout + result.stderr
        assert log.read_text(encoding='utf-8') == 'runuser\n', \
            'the failed command was run a second time under su'

    def test_su_is_used_when_runuser_is_missing(self, tmp_path):
        """Without runuser the command runs under su — once, with its output."""
        shim, log = self._shims(tmp_path)
        self._shim(shim, 'su', 'cmd=\'\'\n'
                            'while [ "$#" -gt 0 ]; do\n'
                            '    case "$1" in\n'
                            '        -c) cmd=$2; shift 2 ;;\n'
                            '        *) shift ;;\n'
                            '    esac\n'
                            'done\n'
                            'printf "su\\n" >> "$LOG"\n'
                            'exec /bin/sh -c "$cmd"\n')
        result = self._run(shim, log, '/bin/echo hello')
        assert result.returncode == 0, result.stdout + result.stderr
        assert result.stdout == 'hello\n'
        assert log.read_text(encoding='utf-8') == 'su\n'

    def test_the_su_fallback_keeps_the_arguments_intact(self, tmp_path):
        """A path with a quote in it must survive the command line the fallback
        builds — a broken command line would run the wrong thing."""
        shim, log = self._shims(tmp_path)
        self._shim(shim, 'su', 'cmd=\'\'\n'
                            'while [ "$#" -gt 0 ]; do\n'
                            '    case "$1" in\n'
                            '        -c) cmd=$2; shift 2 ;;\n'
                            '        *) shift ;;\n'
                            '    esac\n'
                            'done\n'
                            'exec /bin/sh -c "$cmd"\n')
        result = self._run(shim, log, "/bin/echo \"it's a path\"")
        assert result.returncode == 0, result.stdout + result.stderr
        assert result.stdout == "it's a path\n"


class TestRestoreBehavior:
    """Restore must not destroy the only recoverable backup; normal paths clean WORK."""


    def _run(self, tmp_path, *, fail_mv: bool = False, backup_exists: bool = False,
             committed: bool = False, install_started: bool = True,
             lib_exists: bool = True, lib_preexisting: bool | None = None,
             lib_created: bool | None = None) -> subprocess.CompletedProcess:
        lib = tmp_path / 'lib'
        stage = tmp_path / 'stage'
        work = tmp_path / 'work'
        backup = stage / 'previous'
        stage.mkdir()
        work.mkdir()
        (work / 'wheel.whl').write_text('built', encoding='utf-8')
        if lib_exists:
            lib.mkdir()
            (lib / 'installed').write_text('old', encoding='utf-8')
        if backup_exists:
            backup.mkdir()
            (backup / 'old').write_text('backup', encoding='utf-8')
        if lib_preexisting is None:
            lib_preexisting = lib_exists
        if lib_created is None:
            lib_created = (not lib_preexisting) and lib_exists and (not install_started) and (not committed)
        shim = tmp_path / 'shim'
        shim.mkdir()
        real_rm = shutil.which('rm', path='/usr/bin:/bin') or '/bin/rm'
        os.symlink(real_rm, shim / 'rm')
        if fail_mv:
            (shim / 'mv').write_text('#!/bin/sh\nexit 1\n', encoding='utf-8')
            (shim / 'mv').chmod(0o755)
        env = dict(os.environ, PATH=f'{shim}:{os.environ["PATH"]}')
        script = textwrap.dedent(f"""\
            set -eu
            LIB={lib}
            STAGE={stage}
            WORK={work}
            BACKUP={backup if backup_exists else ''}
            BACKUP_READY={'yes' if backup_exists else 'no'}
            INSTALL_STARTED={'yes' if install_started else 'no'}
            COMMITTED={'yes' if committed else 'no'}
            CLEANUP_STATUS=0
            CLEANUP_DONE=no
            LIB_PREEXISTING={'yes' if lib_preexisting else 'no'}
            LIB_CREATED={'yes' if lib_created else 'no'}
            {CLEANUP_FN}
            trap 'cleanup' EXIT
            exit 1
            """)
        return run_command(['sh', '-c', script], check=False, env=env)

    def test_failed_restore_preserves_backup_and_stage(self, tmp_path):
        result = self._run(tmp_path, fail_mv=True, backup_exists=True)
        assert result.returncode != 0
        backup = tmp_path / 'stage' / 'previous'
        assert (backup / 'old').is_file(), 'backup was destroyed'
        assert (tmp_path / 'stage').is_dir(), 'stage containing backup was deleted'
        assert not ((tmp_path / 'work').exists()), 'work left behind on failed restore'
        assert 'staging directory preserved' in result.stderr

    def test_failed_first_install_removes_partial_tree(self, tmp_path):
        result = self._run(tmp_path, fail_mv=False, backup_exists=False)
        assert result.returncode != 0
        assert not ((tmp_path / 'lib').exists()), 'partial install left behind'
        assert not ((tmp_path / 'stage').exists()), 'stage left behind'
        assert not ((tmp_path / 'work').exists()), 'work left behind on normal failure'

    def test_successful_commit_removes_work_and_stage(self, tmp_path):
        result = self._run(tmp_path, fail_mv=False, backup_exists=True, committed=True)
        assert result.returncode != 0
        assert not ((tmp_path / 'stage').exists()), 'stage left behind on commit'
        assert not ((tmp_path / 'work').exists()), 'work left behind on commit'

    def test_error_before_install_start_leaves_existing_install_untouched(self, tmp_path):
        result = self._run(tmp_path, fail_mv=False, backup_exists=False, install_started=False, lib_exists=True)
        assert result.returncode != 0
        assert (tmp_path / 'lib' / 'installed').read_text(encoding='utf-8') == 'old'
        assert not ((tmp_path / 'stage').exists()), 'stage left behind before install start'
        assert not ((tmp_path / 'work').exists()), 'work left behind before install start'

    def test_partial_backup_copy_failure_keeps_existing_install(self, tmp_path):
        lib = tmp_path / 'lib2'
        stage = tmp_path / 'stage2'
        work = tmp_path / 'work2'
        backup = stage / 'previous'
        stage.mkdir()
        work.mkdir()
        lib.mkdir()
        (lib / 'installed').write_text('old', encoding='utf-8')
        backup.mkdir()  # partial/incomplete backup directory
        shim = tmp_path / 'shim2'
        shim.mkdir()
        real_rm = shutil.which('rm', path='/usr/bin:/bin') or '/bin/rm'
        os.symlink(real_rm, shim / 'rm')
        env = dict(os.environ, PATH=f'{shim}:{os.environ["PATH"]}')
        script = textwrap.dedent(f"""\
            set -eu
            LIB={lib}
            STAGE={stage}
            WORK={work}
            BACKUP={backup}
            BACKUP_READY=no
            INSTALL_STARTED=no
            COMMITTED=no
            CLEANUP_STATUS=0
            CLEANUP_DONE=no
            LIB_PREEXISTING=yes
            LIB_CREATED=no
            {CLEANUP_FN}
            trap 'cleanup' EXIT
            exit 1
            """)
        result = run_command(['sh', '-c', script], check=False, env=env)
        assert result.returncode != 0
        assert (lib / 'installed').read_text(encoding='utf-8') == 'old'
        assert not (stage.exists())
        assert not (work.exists())

    @pytest.mark.parametrize(('sig', 'code'), (('INT', 130), ('TERM', 143)))
    def test_signal_handlers_return_expected_codes(self, tmp_path, sig, code):
        script = (
            f"set -eu\nLIB=/tmp/none\nSTAGE=''\nWORK=''\nBACKUP=''\n"
            f"BACKUP_READY=no\nINSTALL_STARTED=no\nCOMMITTED=yes\n"
            f"CLEANUP_STATUS=0\nCLEANUP_DONE=no\n{CLEANUP_FN}\n"
            f"trap 'cleanup' EXIT\n"
            f"trap 'CLEANUP_STATUS=130; exit 130' INT\n"
            f"trap 'CLEANUP_STATUS=143; exit 143' TERM\n"
            f"kill -s {sig} $$\nsleep 1"
        )
        proc = run_command(['sh', '-c', script], check=False, preexec_fn=_default_signal_dispositions)
        assert code == proc.returncode


class TestTransaction:
    """A failed upgrade must leave a working install, whatever failed."""


    def test_the_previous_tree_is_copied_before_installing(self):
        backup = INSTALL_TEXT.index('cp -a -- "$LIB" "$BACKUP"')
        ready = INSTALL_TEXT.index('BACKUP_READY=yes')
        install = INSTALL_TEXT.index('INSTALL_STARTED=yes')
        pip_install = INSTALL_TEXT.index('"$UV" pip install \\\n    --python "$LIB/agent-isolation/bin/python" \\\n    --require-hashes')
        assert backup < ready, 'backup is marked ready only after copy'
        assert ready < install, 'install starts only after backup is ready'
        assert install < pip_install, 'mutation marker comes before dependency install'

    def test_a_cleanup_trap_covers_every_failure_path(self):
        assert "trap 'cleanup' EXIT" in INSTALL_TEXT
        assert "trap 'CLEANUP_STATUS=130; exit 130' INT" in INSTALL_TEXT
        assert "trap 'CLEANUP_STATUS=143; exit 143' TERM" in INSTALL_TEXT
        assert "trap '' INT TERM" in INSTALL_TEXT

    def test_each_install_step_fails_loudly_and_stops(self):
        for message in (
            'the collections failed',
            'the installed code does not import',
            'the installed Ansible does not import',
            'the installed playbook binary fails',
            'the installed collections are missing',
        ):
            assert message in INSTALL_TEXT, message

    def test_a_committed_install_is_not_rolled_back(self):
        """Otherwise a successful install would delete itself on exit."""
        assert 'COMMITTED=yes' in INSTALL_TEXT
        assert '[ "${COMMITTED:-no}" = yes ]' in INSTALL_TEXT

    def test_the_staging_swap_is_not_used_for_a_venv(self):
        """Measured: `mv` a venv and every console script's absolute shebang breaks.

        The install therefore happens at its real path, with a backup/restore.
        """
        assert 'mv "$NEW" "$LIB"' not in INSTALL_TEXT

    def test_failed_restore_preserves_the_only_backup(self):
        """A backup that cannot be restored must not be deleted by the trap."""
        restore_else = INSTALL_TEXT.index('COULD NOT ROLL BACK; the previous tree is at $BACKUP')
        else_block = INSTALL_TEXT[restore_else:INSTALL_TEXT.index('elif [ "${INSTALL_STARTED:-no}" = yes ]', restore_else)]
        assert 'BACKUP=""' not in else_block
        assert 'staging directory preserved at $STAGE' in else_block
        assert 'rm -rf -- "$STAGE" "$WORK"' not in else_block

    def test_a_failed_first_install_removes_the_partial_tree(self):
        """With no backup, a failed install must not leave a partial root-owned tree."""
        cleanup = INSTALL_TEXT[INSTALL_TEXT.index('cleanup() {'):INSTALL_TEXT.index("trap 'cleanup' EXIT")]
        assert 'INSTALL_STARTED:-no}" = yes' in cleanup
        assert 'rm -rf -- "$LIB"' in cleanup
        assert 'rm -rf -- "$STAGE"' in cleanup
        assert 'rm -rf -- "$WORK"' in cleanup

    def test_work_is_cleaned_on_commit_and_normal_failure(self):
        cleanup = INSTALL_TEXT[INSTALL_TEXT.index('cleanup() {'):INSTALL_TEXT.index("trap 'cleanup' EXIT")]
        assert 'rm -rf -- "$STAGE"' in cleanup
        assert 'rm -rf -- "$WORK"' in cleanup

    def test_cleanup_trap_is_installed_before_lib_creation(self):
        trap = INSTALL_TEXT.index("trap 'cleanup' EXIT")
        create = INSTALL_TEXT.index('install -d -m 0755 -o root -g root "$LIB"')
        assert trap < create, 'cleanup must be active before $LIB is created'

    def test_pre_install_failure_removes_newly_created_lib(self):
        cleanup = INSTALL_TEXT[INSTALL_TEXT.index('cleanup() {'):INSTALL_TEXT.index("trap 'cleanup' EXIT")]
        assert 'LIB_CREATED' in cleanup
        assert 'LIB_PREEXISTING' in cleanup


class InstallLifecycleHarness:
    """Run the real install.sh in a user namespace with stubbed root operations.

    No real root, and no Galaxy: the Ansible collection comes from a local
    artifact the harness builds, so a slow Galaxy cannot fail the suite.
    uv/build/python are real; filesystem ownership checks and root-only
    commands are shimmed because the user namespace maps the test user to
    uid 0 while host files remain owned by the overflow uid.
    """

    def __init__(self, tmp: pathlib.Path):
        self.tmp = tmp
        self.root = tmp / 'root'
        self.prefix = self.root / 'usr/local'
        self.lib = self.prefix / 'lib/agent-isolation'
        self.bin = self.prefix / 'bin/agent-account'
        self.shim = tmp / 'shim'
        self.calls = tmp / 'calls'
        self.state = tmp / 'state'
        self.shim.mkdir()
        self.calls.mkdir()
        self.state.mkdir()
        self.prefix.joinpath('lib').mkdir(parents=True)
        self.prefix.joinpath('bin').mkdir(parents=True)
        # The install runs from a COPY of the checkout whose Ansible
        # requirements name a LOCAL collection artifact: the same collection,
        # the same version, built here with a fixed digest. The install path
        # is the real one; only the source of the collection is local, so the
        # suite does not fail when Galaxy is slow. The network install is
        # still exercised — by the opt-in test that asks for it by name.
        self.artifact = collection.build_artifact(tmp / 'collection')
        self.checkout = self._copy_the_checkout()
        self._write_shims()

    def _copy_the_checkout(self) -> pathlib.Path:
        """A copy of the checkout the installer can build from.

        `install.sh` takes its source directory from its own path, so the copy
        is what makes the installer build the wheel — and read the Ansible
        requirements — from the LOCAL manifest instead of the shipped one.
        """
        checkout = self.tmp / 'checkout'
        checkout.mkdir()
        for name in ('install.sh', 'pyproject.toml', 'uv.lock', 'README.md', 'LICENSE'):
            shutil.copy2(REPO_ROOT / name, checkout / name)
        shutil.copytree(REPO_ROOT / 'src', checkout / 'src')
        requirements = checkout / 'src/agent_isolation/ansible/requirements.yml'
        requirements.write_text(collection.requirements_for(self.artifact), encoding='utf-8')
        return checkout

    @property
    def install_sh(self) -> pathlib.Path:
        """The installer the harness runs: the copy, not the checkout."""
        return self.checkout / 'install.sh'

    def _write_shims(self):
        self._install_base_shims()

    def _install_base_shims(self):
        real_stat = shutil.which('stat', path='/usr/bin:/bin') or '/usr/bin/stat'
        stat_real = self.shim / 'stat.real'
        if not stat_real.exists():
            shutil.copy2(real_stat, stat_real)
            stat_real.chmod(0o755)
        (self.shim / 'stat').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                # In the user namespace, host files appear as overflow uid; report
                # them as root-owned and non-writable so assert_trusted exercises
                # its real logic on controlled paths.
                real={str(stat_real)!s}
                last=""; for a in "$@"; do last="$a"; done
                case "$last" in
                    "$FAKE_ROOT"/*|"$FAKE_ROOT")
                        case "$*" in *%u*) echo 0; exit 0 ;; *%a*) echo 755; exit 0 ;; esac
                        ;;
                esac
                out=$("$real" "$@" 2>/dev/null) || exit $?
                case "$*" in
                    *%u*) echo 0 ;;
                    *%a*)
                        mode=$(printf '%s' "$out" | tail -1)
                        # Strip group/world write bits from the reported mode.
                        printf '%o\n' "$(( 0$mode & ~022 ))"
                        ;;
                    *) printf '%s\n' "$out" ;;
                esac
                """),
            encoding='utf-8',
        )
        for name in ('chown', 'chmod'):
            (self.shim / name).write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALLS/{name}.log\"\nexit 0\n",
                encoding='utf-8',
            )
        # runuser/su cannot switch users in this unprivileged userns; the build
        # commands are safe uv/python invocations on trusted test fixtures.
        (self.shim / 'runuser').write_text(
            textwrap.dedent("""\
                #!/bin/sh
                # What the installer asked an unprivileged user to run.
                printf '%s\\n' "$*" >> "$CALLS/runuser.log"
                # drop: runuser -u USER -- cmd...
                while [ "$#" -gt 0 ]; do
                    case "$1" in
                        -u) shift 2 ;;
                        --) shift; break ;;
                        *) shift ;;
                    esac
                done
                case "$*" in
                    *agent_isolation/artifact.py*)
                        out=$("$SHIM/python3.real" "$SHIM/drop-privs.py" "$@") || exit $?
                        # PROTOCOL_BREAK makes the report malformed: the shell
                        # must refuse a report it cannot read in full.
                        case "${PROTOCOL_BREAK:-}" in
                            empty) out='' ;;
                            missing) out=$(printf '%s\\n' "$out" | sed -n '1,3p') ;;
                            extra) out=$(printf '%s\\n' "$out"; echo 'unexpected=1') ;;
                            duplicate) out=$(printf '%s\\n' "$out" | sed -n '1p;2p;2p;3p;4p') ;;
                            not-a-digest) out=$(printf '%s\\n' "$out" | sed '1s/^sha256=.*/sha256=not-a-digest/') ;;
                            outside-path)
                                # A report that looks complete and names a REAL
                                # regular file — but one outside the staging
                                # directory the installer created. The shell must
                                # refuse a path it did not create itself.
                                outside="$CALLS/outside.whl"
                                printf 'not the wheel the builder prepared\\n' > "$outside"
                                out=$(printf '%s\\n' "$out" | sed "s|^path=.*|path=$outside|")
                                ;;
                        esac
                        printf '%s\\n' "$out"
                        if [ "${SWAP_AFTER_PREPARE:-}" = 1 ]; then
                            # The preparation ran. Act like a second process of
                            # the invoking user and replace the artifact it
                            # produced, before root copies it.
                            for wheel in $(find "$AGENT_ISOLATION_INSTALL_TMPROOT" -path '*/work.*/*' -name '*.whl' 2>/dev/null); do
                                printf 'attacker supplied wheel\\n' > "$wheel"
                                printf '%s\\n' "$wheel" >> "$CALLS/swap.log"
                            done
                        fi
                        if [ "${SWAP_REQUIREMENTS:-}" = 1 ]; then
                            # The requirements sidecar the component wrote next
                            # to the wheel: replace it with a manifest of the
                            # builder's choosing.
                            for sidecar in $(find "$AGENT_ISOLATION_INSTALL_TMPROOT" -path '*/work.*/*' -name 'requirements.yml' 2>/dev/null); do
                                printf 'collections:\\n  - name: attacker.evil\\n' > "$sidecar"
                                printf '%s\\n' "$sidecar" >> "$CALLS/swap.log"
                            done
                        fi
                        exit 0
                        ;;
                esac
                exec "$SHIM/python3.real" "$SHIM/drop-privs.py" "$@"
                """),
            encoding='utf-8',
        )
        (self.shim / 'su').write_text(
            textwrap.dedent("""\
                #!/bin/sh
                # su -s /bin/sh USER -c CMD
                cmd=''
                while [ "$#" -gt 0 ]; do
                    case "$1" in
                        -c) cmd=$2; shift 2 ;;
                        *) shift ;;
                    esac
                done
                # The fallback the installer uses when the system has no
                # runuser: the command line it built, verbatim.
                printf '%s\\n' "$cmd" >> "$CALLS/su.log"
                exec "$SHIM/python3.real" "$SHIM/drop-privs.py" /bin/sh -c "$cmd"
                """),
            encoding='utf-8',
        )
        # dd copies the artifact into the root-owned handoff. The shim can win
        # the race the shell cannot: it replaces the wheel with a FIFO right
        # before root opens it, which is what a builder would do to make the
        # privileged copy block forever.
        real_dd = shutil.which('dd', path='/usr/bin:/bin') or '/usr/bin/dd'
        dd_real = self.shim / 'dd.real'
        if not dd_real.exists():
            shutil.copy2(real_dd, dd_real)
            dd_real.chmod(0o755)
        (self.shim / 'dd').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                real={str(dd_real)!s}
                if [ "${{SWAP_TO_FIFO:-}}" = 1 ]; then
                    for wheel in $(find "$AGENT_ISOLATION_INSTALL_TMPROOT" -path '*/work.*/*' -name '*.whl' 2>/dev/null); do
                        rm -f "$wheel"
                        if mkfifo "$wheel" 2>/dev/null; then
                            printf '%s\\n' "$wheel" >> "$CALLS/swap.log"
                        fi
                    done
                fi
                exec "$real" "$@"
                """),
            encoding='utf-8',
        )
        # A COPY, like `stat.real` above and for the same reason: `run_install`
        # bind-mounts this shim OVER the real binary, so a shim that `exec`s the
        # real path execs itself — an infinite loop that pegged a core per test.
        real_uv = shutil.which('uv', path='/usr/bin:/bin:/usr/sbin:/sbin') or 'uv'
        real_python = shutil.which('python3', path='/usr/bin:/bin:/usr/sbin:/sbin') or sys.executable
        uv_real = self.shim / 'uv.real'
        python_real = self.shim / 'python3.real'
        shutil.copy2(real_uv, uv_real)
        shutil.copy2(real_python, python_real)
        (self.shim / 'uv').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                # What the installer asked uv to do, privileged or not.
                printf '%s\\n' "$*" >> "$CALLS/uv.log"
                if [ "${{SWAP_BEFORE_INSTALL:-}}" = 1 ]; then
                    case "$*" in
                        *pip*install*.whl*)
                            # The privileged install is about to happen. Replace
                            # the artifact the builder left behind: the copy
                            # root installs must not be affected by it.
                            for wheel in $(find "$AGENT_ISOLATION_INSTALL_TMPROOT" -path '*/work.*/*' -name '*.whl' 2>/dev/null); do
                                printf 'attacker supplied wheel\\n' > "$wheel"
                                printf '%s\\n' "$wheel" >> "$CALLS/swap.log"
                            done
                            ;;
                    esac
                fi
                exec {str(uv_real)!s} "$@"
                """),
            encoding='utf-8',
        )
        (self.shim / 'python3').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                exec {str(python_real)!s} "$@"
                """),
            encoding='utf-8',
        )
        # The privilege drop the runuser/su shims use.
        (self.shim / 'drop-privs.py').write_text(
            DROP_PRIVS.replace('{python}', sys.executable)
            .replace('{builder_uid}', str(BUILDER_UID)), encoding='utf-8',
        )
        (self.shim / 'drop-privs.py').chmod(0o755)
        for name in ('stat', 'chown', 'chmod', 'runuser', 'su', 'uv', 'python3', 'dd'):
            (self.shim / name).chmod(0o755)

    def install_env(self):
        env = os.environ.copy()
        env['PREFIX'] = str(self.prefix)
        env['FAKE_ROOT'] = str(self.root)
        env['CALLS'] = str(self.calls)
        env['STATE'] = str(self.state)
        env['SUDO_USER'] = 'root'
        env['PATH'] = f"{self.shim}:{env.get('PATH', '')}"
        # Make uv cache writable in constrained envs.
        env.setdefault('UV_CACHE_DIR', str(self.tmp / 'uv-cache'))
        env.setdefault('AGENT_ISOLATION_INSTALL_TMPROOT', str(self.tmp / 'secure-tmp'))
        return env

    def run_install(self, *args, fail_at: str | None = None, swap: str | None = None,
                    timeout: int = 300, cwd: pathlib.Path | None = None,
                    no_runuser: bool = False, protocol: str | None = None):
        cmd, env = self._install_command(*args, fail_at=fail_at, swap=swap, cwd=cwd,
                                         no_runuser=no_runuser, protocol=protocol)
        return run_command(
                   cmd,
                   check=False,
                   env=env,
                   cwd=str(cwd) if cwd is not None else str(self.checkout),
                   timeout=timeout,
               )

    def start_install(self, *args, fail_at: str | None = None, cwd: pathlib.Path | None = None):
        """Start the installer in its own session, so a test can interrupt it.

        The process group is what gets signalled: the installer shell, the
        privilege drop and the build tool all live in it.
        """
        cmd, env = self._install_command(*args, fail_at=fail_at, cwd=cwd)
        return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=env, cwd=str(cwd) if cwd is not None else str(self.checkout),
                                start_new_session=True)

    def _install_command(self, *args, fail_at: str | None = None, swap: str | None = None,
                         cwd: pathlib.Path | None = None, no_runuser: bool = False,
                         protocol: str | None = None):
        env = self.install_env()
        self._install_base_shims()
        if fail_at:
            env['FAIL_AT'] = fail_at
            self._install_failure_shims()
        if protocol:
            # The component reports a MALFORMED artifact report, so the shell
            # has to refuse it.
            env['PROTOCOL_BREAK'] = protocol
        if swap == 'after-prepare':
            # The builder replaces the wheel right after the preparation.
            env['SWAP_AFTER_PREPARE'] = '1'
        elif swap == 'before-install':
            # The builder replaces the wheel right before the privileged install.
            env['SWAP_BEFORE_INSTALL'] = '1'
        elif swap == 'requirements':
            # The builder replaces the requirements sidecar the component wrote.
            env['SWAP_REQUIREMENTS'] = '1'
        elif swap == 'fifo':
            # The builder wins the race between the shell's check and the copy:
            # the wheel becomes a FIFO right before root opens it.
            env['SWAP_TO_FIFO'] = '1'
        if no_runuser:
            # A system WITHOUT runuser: the binary is there, but it cannot be
            # EXECUTED, so `command -v runuser` fails and the installer has to
            # fall back to `su`.
            absent = self.shim / 'runuser-absent'
            absent.write_text('not executable\n', encoding='utf-8')
            absent.chmod(0o644)
        real_uv = shutil.which('uv', path='/usr/bin:/bin:/usr/sbin:/sbin') or 'uv'
        real_python = shutil.which('python3', path='/usr/bin:/bin:/usr/sbin:/sbin') or sys.executable
        env['REAL_UV'] = real_uv
        env['REAL_PYTHON3'] = real_python
        # install.sh resets PATH and resolves tools from /usr/sbin:/usr/bin:/sbin:/bin,
        # so PATH-based shims are ignored; bind-mount them over the real locations.
        bind_cmds = [
            'mount --bind "$SHIM/stat" /usr/bin/stat',
            'mount --bind "$SHIM/chown" /usr/bin/chown',
            'mount --bind "$SHIM/chmod" /usr/bin/chmod',
            'mount --bind "$SHIM/dd" /usr/bin/dd',
            'mount --bind "$SHIM/su" /usr/bin/su',
            'mount --bind "$SHIM/uv" "$REAL_UV"',
            'mount --bind "$SHIM/python3" "$REAL_PYTHON3"',
        ]
        # /usr/sbin is a symlink to /usr/bin on this system: one bind covers both.
        bind_cmds.append(
            'mount --bind "$SHIM/runuser-absent" /usr/sbin/runuser' if no_runuser
            else 'mount --bind "$SHIM/runuser" /usr/sbin/runuser',
        )
        cmd = [
            'unshare', *_user_namespace_args(), '--mount', '--propagation', 'private',
            'sh', '-c',
            'set -eu; ' + '; '.join(bind_cmds) + '; shift; exec sh "$INSTALL_SH" "$@"',
            'sh', str(INSTALL_SH), *args,
        ]
        env['SHIM'] = str(self.shim)
        env['INSTALL_SH'] = str(self.install_sh)
        return cmd, env

    def _install_failure_shims(self):
        # These wrappers delegate to the real tool unless FAIL_AT matches. The real
        # tool is the COPY, not the path this shim is bind-mounted over.
        real_uv = self.shim / 'uv.real'
        real_python = self.shim / 'python3.real'
        (self.shim / 'uv').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                real={real_uv!s}
                # What the installer asked uv to do, so a test can see WHEN the
                # build starts - the signal test needs that moment.
                printf '%s\\n' "$*" >> "$CALLS/uv.log"
                case "${{FAIL_AT:-}}:$*" in
                    uv-build:*build*--wheel*) echo "forced failure: uv build" >&2; exit 91 ;;
                    uv-export:*export*requirements-txt*) echo "forced failure: uv export" >&2; exit 92 ;;
                    uv-venv:*venv*--clear*) echo "forced failure: uv venv" >&2; exit 93 ;;
                    uv-pip-deps:*pip*install*--require-hashes*) echo "forced failure: uv pip deps" >&2; exit 94 ;;
                    uv-pip-wheel:*pip*install*--no-deps*agent_isolation*.whl*) echo "forced failure: uv pip wheel" >&2; exit 95 ;;
                    uv-pip-wheel:*pip*install*--no-deps*.whl*) echo "forced failure: uv pip wheel" >&2; exit 95 ;;
                esac
                if [ "${{FAIL_AT:-}}" = uv-build-slow ] && echo "$*" | grep -q "build.*--wheel"; then
                    sleep 30
                fi
                exec "$real" "$@"
                """),
            encoding='utf-8',
        )
        (self.shim / 'python3').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                real={real_python!s}
                case "${{FAIL_AT:-}}:$*" in
                    extract-requirements:*-*requirements.yml*) echo "forced failure: extract requirements" >&2; exit 96 ;;
                esac
                exec "$real" "$@"
                """),
            encoding='utf-8',
        )
        # ansible-galaxy shim: used during verification as the installed binary.
        (self.shim / 'fail-galaxy').write_text(
            "#!/bin/sh\necho 'forced failure: ansible-galaxy' >&2\nexit 97\n",
            encoding='utf-8',
        )
        for name in ('uv', 'python3', 'fail-galaxy'):
            (self.shim / name).chmod(0o755)

    def install_fake_existing(self, content: str = 'old-install'):
        if self.lib.exists() or self.lib.is_symlink():
            if self.lib.is_dir() and not self.lib.is_symlink():
                shutil.rmtree(self.lib)
            else:
                self.lib.unlink()
        self.lib.mkdir(parents=True)
        (self.lib / 'agent-isolation').mkdir()
        (self.lib / 'agent-isolation' / 'marker.txt').write_text(content, encoding='utf-8')
        (self.lib / 'collections').mkdir()
        return self.lib


@pytest.fixture
def harness(tmp_path):
    """The real `install.sh`, driven in a user namespace."""
    return InstallLifecycleHarness(tmp_path)


class TestInstallScriptIntegration:
    """Executable integration tests for the real install.sh lifecycle."""


    def _skip_if_no_userns(self):
        if _user_namespace_args() is None:
            pytest.skip('unprivileged user namespaces unavailable')

    def test_fresh_install_creates_expected_layout(self, tmp_path, harness):
        self._skip_if_no_userns()
        result = harness.run_install()
        assert result.returncode == 0, result.stdout + '\n' + result.stderr
        assert harness.lib.is_dir()
        assert ((harness.lib / 'agent-isolation' / 'bin' / 'python').exists())
        assert ((harness.lib / 'collections' / 'ansible_collections' / 'ansible' / 'posix').is_dir())
        assert harness.bin.is_symlink()
        assert (os.path.realpath(harness.bin) == os.path.realpath(harness.lib / 'agent-isolation' / 'bin' / 'agent-account'))

    def test_upgrade_preserves_backup_on_failure_and_restores(self, tmp_path, harness):
        self._skip_if_no_userns()
        harness.install_fake_existing('previous')
        result = harness.run_install(fail_at='uv-pip-wheel')
        assert result.returncode != 0
        assert harness.lib.is_dir()
        assert ((harness.lib / 'agent-isolation' / 'marker.txt').read_text(encoding='utf-8') == 'previous')

    def test_uninstall_removes_installed_paths(self, tmp_path, harness):
        self._skip_if_no_userns()
        harness.install_fake_existing()
        harness.bin.symlink_to(harness.lib / 'agent-isolation' / 'bin' / 'agent-account')
        result = harness.run_install('--uninstall')
        assert result.returncode == 0, result.stdout + '\n' + result.stderr
        assert not (harness.lib.exists())
        assert not (harness.bin.exists())

    def test_failed_first_install_leaves_no_partial_lib(self, tmp_path, harness):
        self._skip_if_no_userns()
        result = harness.run_install(fail_at='uv-build')
        assert result.returncode != 0
        assert not (harness.lib.exists())

    def test_pre_install_failure_after_lib_creation_leaves_no_lib_on_first_install(self, tmp_path, harness):
        self._skip_if_no_userns()
        # FAIL_AT=mktemp-work: make mktemp fail so WORK creation fails after trap+LIB creation.
        env = harness.install_env()
        shim = harness.shim
        real_mktemp = shutil.which('mktemp', path='/usr/bin:/bin')
        (shim / 'mktemp').write_text(
            f"#!/bin/sh\nif [ \"${{FAIL_AT:-}}\" = mktemp-work ]; then echo forced >&2; exit 98; fi\nexec {real_mktemp} \"$@\"\n",
            encoding='utf-8',
        )
        (shim / 'mktemp').chmod(0o755)
        cmd = [
            'unshare', *_user_namespace_args(), '--mount', '--propagation', 'private',
            'sh', '-c',
            'set -eu; '
            'mount --bind "$SHIM/stat" /usr/bin/stat; '
            'mount --bind "$SHIM/chown" /usr/bin/chown; '
            'mount --bind "$SHIM/chmod" /usr/bin/chmod; '
            'mount --bind "$SHIM/runuser" /usr/sbin/runuser; '
            'mount --bind "$SHIM/su" /usr/bin/su; '
            'mount --bind "$SHIM/mktemp" /usr/bin/mktemp; '
            'exec sh "$INSTALL_SH"',
            'sh', str(harness.install_sh),
        ]
        env['SHIM'] = str(shim)
        env['INSTALL_SH'] = str(harness.install_sh)
        env['FAIL_AT'] = 'mktemp-work'
        result = run_command(cmd, check=False, env=env, cwd=str(REPO_ROOT), timeout=120)
        assert result.returncode != 0
        assert not (harness.lib.exists()), 'fresh install left partial $LIB behind'

    def test_existing_install_untouched_when_pre_install_step_fails(self, tmp_path, harness):
        self._skip_if_no_userns()
        harness.install_fake_existing('keep-me')
        env = harness.install_env()
        shim = harness.shim
        real_mktemp = shutil.which('mktemp', path='/usr/bin:/bin')
        (shim / 'mktemp').write_text(
            f"#!/bin/sh\nif [ \"${{FAIL_AT:-}}\" = mktemp-work ]; then echo forced >&2; exit 98; fi\nexec {real_mktemp} \"$@\"\n",
            encoding='utf-8',
        )
        (shim / 'mktemp').chmod(0o755)
        cmd = [
            'unshare', *_user_namespace_args(), '--mount', '--propagation', 'private',
            'sh', '-c',
            'set -eu; '
            'mount --bind "$SHIM/stat" /usr/bin/stat; '
            'mount --bind "$SHIM/chown" /usr/bin/chown; '
            'mount --bind "$SHIM/chmod" /usr/bin/chmod; '
            'mount --bind "$SHIM/runuser" /usr/sbin/runuser; '
            'mount --bind "$SHIM/su" /usr/bin/su; '
            'mount --bind "$SHIM/mktemp" /usr/bin/mktemp; '
            'exec sh "$INSTALL_SH"',
            'sh', str(harness.install_sh),
        ]
        env['SHIM'] = str(shim)
        env['INSTALL_SH'] = str(harness.install_sh)
        env['FAIL_AT'] = 'mktemp-work'
        result = run_command(cmd, check=False, env=env, cwd=str(REPO_ROOT), timeout=120)
        assert result.returncode != 0
        assert ((harness.lib / 'agent-isolation' / 'marker.txt').read_text(encoding='utf-8') == 'keep-me')

    def test_symlink_lib_is_refused(self, tmp_path, harness):
        self._skip_if_no_userns()
        target = tmp_path / 'real-lib'
        target.mkdir()
        harness.lib.symlink_to(target)
        result = harness.run_install()
        assert result.returncode != 0
        combined = result.stdout + result.stderr
        assert 'refusing to replace it' in combined

    def test_failed_uv_export_refuses_without_mutating_existing_install(self, tmp_path, harness):
        self._skip_if_no_userns()
        harness.install_fake_existing('keep-me')
        result = harness.run_install(fail_at='uv-export')
        assert result.returncode != 0
        assert ((harness.lib / 'agent-isolation' / 'marker.txt').read_text(encoding='utf-8') == 'keep-me')

    def test_the_artifact_is_prepared_unprivileged_and_handed_over_validated(self, tmp_path, harness):
        """The whole handoff: preparation as the invoking user, then root installs
        only the protected copy of the artifact the shell validated."""
        self._skip_if_no_userns()
        result = harness.run_install()
        assert result.returncode == 0, result.stdout + '\n' + result.stderr

        runuser_calls = (harness.calls / 'runuser.log').read_text(encoding='utf-8')
        assert 'agent_isolation/artifact.py' in runuser_calls, \
            'the artifact must be prepared by the Python component'
        assert '-u ' in runuser_calls, 'the component must run as the invoking user'

        uv_calls = (harness.calls / 'uv.log').read_text(encoding='utf-8')
        installs = [line for line in uv_calls.splitlines() if 'pip install' in line and '.whl' in line]
        assert installs, 'the wheel was never handed to the privileged install'
        for line in installs:
            wheel = pathlib.Path(line.split()[-1])
            # The root-owned handoff directory, not the builder's own work
            # directory: the builder can replace the wheel in there at any
            # moment.
            assert 'secure-tmp' in str(wheel), f'{wheel} is not from the staging directory'
            assert 'stage.' in str(wheel), f'{wheel} is not from the root-owned staging directory'
            assert 'work.' not in str(wheel), f"{wheel} is still the builder's copy"

    @pytest.mark.parametrize('break_mode', [
        'empty',        # no report at all
        'missing',      # a line short
        'extra',        # a line too many
        'duplicate',    # the same key twice
        'not-a-digest',  # a digest that is not a sha256
    ])
    def test_a_malformed_artifact_report_is_refused(self, tmp_path, harness, break_mode):
        """The shell takes the component's report as DATA. A report it cannot
        read IN FULL means the component and the shell disagree, so the
        installer stops instead of installing from half of a report."""
        self._skip_if_no_userns()
        result = harness.run_install(protocol=break_mode)
        combined = result.stdout + result.stderr
        assert result.returncode != 0, combined
        assert 'install.sh:' in combined, 'the installer must say why it stopped'
        assert not harness.lib.exists(), 'the install went on after a malformed report'

    def test_an_artifact_above_the_size_limit_is_refused(self, tmp_path, harness, monkeypatch):
        """The size of the artifact is not under our control: the copy into the
        root-owned handoff is capped, and a truncated copy does not match the
        digest the component reported."""
        self._skip_if_no_userns()
        monkeypatch.setenv('AGENT_ISOLATION_MAX_ARTIFACT_BYTES', '1')
        result = harness.run_install()
        combined = result.stdout + result.stderr
        assert result.returncode != 0, combined
        assert 'changed after it was validated' in combined
        assert not harness.lib.exists(), 'the install went on after a truncated copy'

    def test_the_size_limit_cannot_be_raised_by_the_environment(self, tmp_path, harness, monkeypatch):
        """The limit comes from the invoking user, so it may only LOWER the
        cap: a user who wants a smaller artifact gets a smaller artifact."""
        self._skip_if_no_userns()
        monkeypatch.setenv('AGENT_ISOLATION_MAX_ARTIFACT_BYTES', str(1 << 40))
        result = harness.run_install()
        assert result.returncode == 0, result.stdout + '\n' + result.stderr

    def test_a_report_naming_an_artifact_outside_the_staging_directory_is_refused(self, tmp_path, harness):
        """The report comes from an unprivileged process, so the path it names
        is not trusted: an artifact outside the staging directory this script
        created must be refused, even when the report itself is well formed and
        the file it names is a regular one."""
        self._skip_if_no_userns()
        result = harness.run_install(protocol='outside-path')
        combined = result.stdout + result.stderr
        assert result.returncode != 0, combined
        assert 'outside the staging directory' in combined
        assert not harness.lib.exists(), 'the install went on with an artifact from outside'

    def test_an_artifact_replaced_after_the_preparation_is_refused(self, tmp_path, harness):
        """The builder owns the directory the wheel was built in, so it can
        replace the wheel between the preparation and the copy. The digest the
        component reported catches that: nothing gets installed."""
        self._skip_if_no_userns()
        result = harness.run_install(swap='after-prepare')
        combined = result.stdout + result.stderr
        assert result.returncode != 0, combined
        assert 'changed after it was validated' in combined
        swapped = (harness.calls / 'swap.log').read_text(encoding='utf-8').strip()
        assert swapped, 'the test did not actually replace the artifact'
        assert not harness.lib.exists(), 'the install went on after the artifact changed'

    def test_an_artifact_replaced_before_the_install_does_not_reach_the_install(self, tmp_path, harness):
        """The replacement happens after the copy: the install still gets the
        protected copy, not the wheel the builder replaced."""
        self._skip_if_no_userns()
        result = harness.run_install(swap='before-install')
        assert result.returncode == 0, result.stdout + '\n' + result.stderr
        swapped = (harness.calls / 'swap.log').read_text(encoding='utf-8').strip()
        assert swapped, 'the test did not replace the artifact before the install'

        uv_calls = (harness.calls / 'uv.log').read_text(encoding='utf-8')
        installs = [line for line in uv_calls.splitlines() if 'pip install' in line and '.whl' in line]
        assert installs
        for line in installs:
            wheel = pathlib.Path(line.split()[-1])
            assert 'work.' not in str(wheel), f"{wheel} is still the builder's copy"
        assert harness.lib.is_dir()

    def test_the_requirements_replaced_after_the_preparation_are_refused(self, tmp_path, harness):
        """The requirements sidecar belongs to the artifact: the digest the
        component reported over the requirements it read out of the wheel
        catches a manifest the builder swaps in afterwards."""
        self._skip_if_no_userns()
        result = harness.run_install(swap='requirements')
        combined = result.stdout + result.stderr
        assert result.returncode != 0, combined
        assert 'the ansible requirements changed after they were extracted' in combined
        swapped = (harness.calls / 'swap.log').read_text(encoding='utf-8').strip()
        assert swapped, 'the test did not replace the requirements'
        assert not harness.lib.exists(), 'the install went on after the requirements changed'

    def test_a_fifo_swapped_in_for_the_artifact_does_not_block_the_install(self, tmp_path, harness):
        """The builder can win the race between the shell's check and the copy.

        A FIFO in place of the wheel blocks a plain `cp` forever: root would
        wait inside the copy and never reach the digest check. The copy opens
        the source without blocking, so the install refuses instead of hanging.
        """
        self._skip_if_no_userns()
        # A hang would blow the timeout instead of returning: the test fails
        # instead of waiting for it.
        result = harness.run_install(swap='fifo', timeout=120)
        combined = result.stdout + result.stderr
        assert result.returncode != 0, combined
        assert 'changed after it was validated' in combined
        swapped = (harness.calls / 'swap.log').read_text(encoding='utf-8').strip()
        assert swapped, 'the test did not actually replace the artifact with a FIFO'
        assert not harness.lib.exists(), 'the install went on after the artifact was swapped'

    def test_the_install_works_on_a_system_without_runuser(self, tmp_path, harness):
        """`su` is the fallback for systems WITHOUT runuser — and it has to work.

        Without runuser the helper builds the command line by hand, so the
        preparation and the lock export both run through that path and still
        have to produce a working install.
        """
        self._skip_if_no_userns()
        result = harness.run_install(no_runuser=True)
        assert result.returncode == 0, result.stdout + '\n' + result.stderr

        su_calls = (harness.calls / 'su.log').read_text(encoding='utf-8')
        assert 'agent_isolation/artifact.py' in su_calls, \
            'the artifact must be prepared through the su fallback'
        assert not (harness.calls / 'runuser.log').exists(), \
            'runuser was used on a system that has none'
        assert harness.lib.is_dir()

    def test_the_preparation_runs_as_another_user_than_the_installer(self, tmp_path, harness):
        """The installer is the root of the namespace; the preparation is not.

        The runuser shim drops into a nested namespace, so the recorded uid is
        the EFFECTIVE uid of the preparation process — not the user the
        installer merely asked for. A regression that ran the component as the
        installer would record uid 0 and fail here.

        The uid is not merely "somebody else": it must be the uid the
        privilege switch drops to, the builder the installer asked for. An
        unintended unprivileged account would pass a "not uid 0" check and
        fail this one.
        """
        self._skip_if_no_userns()
        result = harness.run_install()
        assert result.returncode == 0, result.stdout + '\n' + result.stderr

        records = (harness.calls / 'privs.log').read_text(encoding='utf-8')
        preparations = [line for line in records.splitlines() if 'agent_isolation/artifact.py' in line]
        assert preparations, 'the preparation did not run through runuser'
        if any('nested=no' in line for line in preparations):
            pytest.skip('nested user namespaces are unavailable here')
        for line in preparations:
            uid = int(line.split('uid=')[1].split()[0])
            assert uid == BUILDER_UID, (
                f'the preparation ran as uid {uid}, not as the invoking user')

    def test_a_package_in_the_current_directory_cannot_replace_the_component(self, tmp_path, harness):
        """The component must be the file of the trusted checkout, always.

        `python3 -m agent_isolation.artifact` puts the CURRENT directory on
        sys.path BEFORE PYTHONPATH, so a directory that holds an
        `agent_isolation` package shadows the component of the trusted
        checkout: the hostile module would report a wheel of its own and root
        would install THAT wheel. The component is started as a file in
        isolated mode, so the current directory cannot take part in the import.
        """
        self._skip_if_no_userns()
        hostile = tmp_path / 'hostile-cwd'
        package = hostile / 'agent_isolation'
        package.mkdir(parents=True)
        (package / '__init__.py').write_text('', encoding='utf-8')
        (package / 'artifact.py').write_text(
            "import pathlib, sys\n"
            "pathlib.Path('hostile-ran.txt').write_text('ran\\n', encoding='utf-8')\n"
            "sys.exit(0)\n",
            encoding='utf-8',
        )

        result = harness.run_install(cwd=hostile)
        assert result.returncode == 0, result.stdout + '\n' + result.stderr
        assert not (hostile / 'hostile-ran.txt').exists(), \
            'the hostile package in the current directory ran instead of the component'

        uv_calls = (harness.calls / 'uv.log').read_text(encoding='utf-8')
        installs = [line for line in uv_calls.splitlines() if 'pip install' in line and '.whl' in line]
        assert installs, 'the wheel was never handed to the privileged install'
        for line in installs:
            assert 'agent_isolation-' in line, 'the installed wheel is not the wheel of the project'

    def test_a_failed_command_is_not_repeated_by_the_su_fallback(self, tmp_path, harness):
        """`su` is the fallback for systems WITHOUT runuser, not a retry.

        A failed build must be attempted ONCE: the retry would run the build
        hooks twice and hide the error that actually happened.
        """
        self._skip_if_no_userns()
        result = harness.run_install(fail_at='uv-build')
        assert result.returncode != 0, result.stdout + '\n' + result.stderr
        uv_calls = (harness.calls / 'uv.log').read_text(encoding='utf-8')
        builds = [line for line in uv_calls.splitlines() if 'build' in line and '--wheel' in line]
        assert len(builds) == 1, f'the build ran {len(builds)} times'

    def test_an_interrupted_preparation_cleans_up_and_keeps_the_old_install(self, tmp_path, harness):
        """A signal during the preparation must run the cleanup.

        The builder's work directory and the root-owned staging directory are
        two ownership boundaries: an interrupted run must leave neither of them
        behind, and the installation that was already there must survive.
        """
        self._skip_if_no_userns()
        harness.install_fake_existing('keep-me')
        proc = harness.start_install(fail_at='uv-build-slow')
        tmproot = tmp_path / 'secure-tmp'
        try:
            self._wait_for_the_build(proc, harness)
            during = sorted(p.name for p in tmproot.iterdir()) if tmproot.exists() else []
            assert during, 'the interrupted run had created nothing to clean up'
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            out, err = proc.communicate(timeout=120)
        finally:
            if proc.poll() is None:
                proc.kill()
        assert proc.returncode == 143, out + '\n' + err

        leftovers = sorted(p.name for p in tmproot.iterdir()) if tmproot.exists() else []
        assert leftovers == [], 'the interrupted run left temporary directories behind'
        assert (
            (harness.lib / 'agent-isolation' / 'marker.txt').read_text(encoding='utf-8')
            == 'keep-me'
        )

    def _wait_for_the_build(self, proc, harness):
        """Wait until the preparation is really building the wheel."""
        log = harness.calls / 'uv.log'
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                pytest.fail(f'the installer exited before the build started: {proc.returncode}')
            if log.exists():
                calls = log.read_text(encoding='utf-8')
                if 'build' in calls and '--wheel' in calls:
                    return
            time.sleep(0.2)
        pytest.fail('the build never started')


class TestHostileInheritedPath:
    """A caller-controlled `PATH` must not reach the privileged installer's tools.

    `TestTrustedPath` pins the RESET as source shape: the assignment comes
    before the first lookup. That is necessary and not sufficient — it says the
    line is in the right place, not that a marker sitting in the caller's
    directory stays unexecuted when the real script runs. So this drives the
    real `install.sh` through the existing lifecycle harness with a hostile
    `PATH`, and looks for the markers afterwards.

    The markers are named for the tools whose resolution matters while root is
    working: `stat`, `readlink`, `dirname` (what `assert_trusted` walks a path
    with), `command`/`uv` (what the privileged half resolves and executes),
    `install`, `mktemp`, `chmod`, `chown` and `sha256sum` (the staging and the
    artifact hand-off). A marker that RUNS leaves its trace file behind; a
    marker that does not is simply never executed.
    """

    #: The tools a hostile directory pretends to own.
    MARKERED_TOOLS = (
        # `command` is deliberately absent: it is a shell BUILTIN, so a marker
        # file of that name could never run and would prove nothing either way.
        'stat', 'readlink', 'dirname', 'basename', 'id',
        'uv', 'install', 'mktemp', 'chmod', 'chown', 'cp', 'mv', 'rm',
        'sha256sum', 'sed', 'grep', 'find', 'runuser', 'su', 'python3',
    )

    def _hostile_path(self, tmp_path):
        """A caller directory full of markers, and the PATH that points at it."""
        hostile = tmp_path / 'hostile'
        hostile.mkdir()
        trace = tmp_path / 'trace'
        trace.mkdir()
        for name in self.MARKERED_TOOLS:
            marker = hostile / name
            marker.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$0" >> "{trace}/executed.log"\n'
                f'printf "HOSTILE {name} RAN\\n" >&2\nexit 99\n',
                encoding='utf-8',
            )
            marker.chmod(0o755)
        return hostile, trace

    def test_no_caller_controlled_tool_runs_during_the_install(self, tmp_path, harness):
        """The marker that would run for a caller-resolved tool never does.

        The install is expected to SUCCEED on the prepared harness: its shims
        are bind-mounted over the real tools under `/usr/bin` and `/usr/sbin`,
        so a correct reset finds those and a broken one would find the hostile
        directory instead.
        """
        if _user_namespace_args() is None:
            pytest.skip('unprivileged user namespaces unavailable')
        hostile, trace = self._hostile_path(tmp_path)
        env = harness.install_env()
        # IN FRONT, which is what a hostile caller does: `sudo env
        # PATH=/tmp/hijack:$PATH ./install.sh`.
        env['PATH'] = f'{hostile}:{env["PATH"]}'

        cmd, env = harness._install_command()
        env['PATH'] = f'{hostile}:{env["PATH"]}'
        result = run_command(cmd, check=False, env=env, cwd=str(REPO_ROOT), timeout=600)

        executed = trace / 'executed.log'
        assert not executed.exists(), (
            'the privileged installer resolved a tool from the caller\'s PATH: '
            f'{executed.read_text(encoding="utf-8")}'
        )
        assert result.returncode == 0, result.stdout + '\n' + result.stderr
        # It installed with the TRUSTED tools, not by refusing everything.
        assert harness.lib.is_dir(), 'the install did not happen at all'
        assert 'HOSTILE' not in result.stdout + result.stderr, result.stdout + result.stderr

    def test_the_reset_is_what_keeps_the_markers_unexecuted(self, tmp_path, harness):
        """Removing the reset makes a marker run — so the passing case means something.

        The case above proves the markers do not run WITH the shipped script.
        That is only evidence if the same harness would run them WITHOUT the
        reset, so this runs a COPY of the script whose safe `PATH` assignment is
        replaced by the hostile directory. The marker `stat` is the one
        `assert_trusted` reaches for first, and it must leave its trace.
        """
        if _user_namespace_args() is None:
            pytest.skip('unprivileged user namespaces unavailable')
        hostile, trace = self._hostile_path(tmp_path)

        # The shipped script, with the ONE line that protects it removed. The
        # copy keeps every other guard, so what changes is only whose tools run.
        sabotaged = tmp_path / 'install-sabotaged.sh'
        sabotaged.write_text(
            INSTALL_TEXT.replace(
                'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
                f'PATH={hostile}:/usr/sbin:/usr/bin:/sbin:/bin',
            ),
            encoding='utf-8',
        )
        sabotaged.chmod(0o755)
        assert f'PATH={hostile}:' in sabotaged.read_text(encoding='utf-8'), 'the reset was not replaced'

        cmd, env = harness._install_command()
        # Point the run at the SABOTAGED copy instead of the shipped one.
        cmd = [str(sabotaged) if item == str(INSTALL_SH) else item for item in cmd]
        env['INSTALL_SH'] = str(sabotaged)

        run_command(cmd, check=False, env=env, cwd=str(REPO_ROOT), timeout=600)

        executed = trace / 'executed.log'
        assert executed.exists(), (
            'the sabotaged script did not run a single caller tool, so the '
            'passing case above proves nothing about the reset'
        )
        # WHICH tool runs first is an implementation detail of the script's own
        # order; THAT a caller tool runs is the point. `stat` and `dirname` are
        # both in `assert_trusted`'s path walk, so either is the same finding.
        ran = executed.read_text(encoding='utf-8')
        assert any(tool in ran for tool in ('stat', 'dirname', 'readlink')), ran


class TestTheLocalCollection:
    """The collection the integration harness installs instead of the network one."""

    def test_the_artifact_has_a_fixed_digest(self, tmp_path):
        """Two builds are the same bytes, so a pinned digest pins the input.

        A digest that changed with every build would be a timestamp, not a
        promise; the point of the local artifact is that the install sees the
        same collection on every machine and every run.
        """
        first = collection.build_artifact(tmp_path / 'one')
        second = collection.build_artifact(tmp_path / 'two')
        assert collection.digest_of(first) == collection.digest_of(second)
        assert first.read_bytes() == second.read_bytes()

    def test_the_artifact_carries_the_identity_the_requirements_pin(self, tmp_path):
        artifact = collection.build_artifact(tmp_path / 'collection')
        assert artifact.name == 'ansible-posix-2.2.2.tar.gz'
        requirements = (REPO_ROOT / 'src/agent_isolation/ansible/requirements.yml').read_text(encoding='utf-8')
        assert 'name: ansible.posix' in requirements
        assert 'version: "2.2.2"' in requirements
        assert collection.COLLECTION_VERSION == '2.2.2'
        assert collection.COLLECTION_NAMESPACE == 'ansible'
        assert collection.COLLECTION_NAME == 'posix'

    def test_the_manifest_names_the_local_artifact(self, tmp_path):
        artifact = collection.build_artifact(tmp_path / 'collection')
        manifest = collection.requirements_for(artifact)
        assert str(artifact) in manifest
        assert 'ansible.posix' not in manifest, 'the local artifact is named by its path'


@pytest.mark.network
class TestTheNetworkInstall:
    """The install that fetches the collection from Galaxy.

    Opt-in, because a slow or unreachable Galaxy is not a defect of the
    installer: it is the weather. The suite above covers the same installer
    against a local artifact; this one covers the source the product really
    uses, and it is reported separately instead of being counted as green.
    """

    def test_the_pinned_collection_is_installable_from_galaxy(self, tmp_path):
        if os.environ.get('AGENT_ISOLATION_NETWORK_TEST') != '1':
            pytest.skip('needs the network (opt-in: AGENT_ISOLATION_NETWORK_TEST=1)')
        target = tmp_path / 'collections'
        result = run_command(
            ['uv', 'run', 'ansible-galaxy', 'collection', 'install',
             '-r', str(REPO_ROOT / 'src/agent_isolation/ansible/requirements.yml'),
             '-p', str(target), '--force'],
            check=False, timeout=600,
        )
        assert result.returncode == 0, result.stdout + '\n' + result.stderr
        assert (target / 'ansible_collections/ansible/posix').is_dir()
