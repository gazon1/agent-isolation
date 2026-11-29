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

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / 'install.sh'

#: The installer, read once: most of these tests assert on its SHAPE.
INSTALL_TEXT = INSTALL_SH.read_text(encoding='utf-8')

#: The committed dependency lock, the other half of the install's trust story.
LOCK_PATH = REPO_ROOT / 'uv.lock'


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
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True,
                              check=False, env=env)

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
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True, check=False)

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
        result = self._run(target)
        assert result.returncode == 0, result.stderr
        assert result.stderr == ''

    def test_the_walk_uses_the_followed_stat(self, tmp_path):
        """Pinned by shape: `/usr/sbin` is a link to `bin` and reports 0777.

        Without `-L` every normal Fedora install would be refused — measured.
        """
        text = INSTALL_SH.read_text(encoding='utf-8')
        assert 'stat -L -c %u "$check"' in text
        assert 'stat -L -c "%a" "$check"' in text


def _extract_verify_helpers() -> str:
    text = INSTALL_SH.read_text(encoding='utf-8')
    start = text.index('VERIFY_HOME="$STAGE/verify-home"')
    end = text.index('\necho "Installing Ansible collections ..."', start)
    return text[start:end]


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
        result = subprocess.run(['sh', '-c', script], capture_output=True, text=True,
                                check=False, env=env)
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
        build = INSTALL_TEXT.index('build --wheel --out-dir "$WORK"')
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
        probe = subprocess.run(['unshare', '--user', '--map-root-user', 'sh', '-c', 'exit 0'],
                               capture_output=True, check=False)
        if probe.returncode != 0:
            pytest.skip('unprivileged user namespaces unavailable')
        return subprocess.run(
            ['unshare', '--user', '--map-root-user', '--mount', '--propagation', 'private',
             'sh', '-c', script],
            capture_output=True, text=True, check=False, env=env,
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
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True,
                              check=False, env=env)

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
        result = subprocess.run(['sh', '-c', script], capture_output=True, text=True,
                                check=False, env=env)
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
        proc = subprocess.run(['sh', '-c', script], capture_output=True, text=True, check=False,
                              preexec_fn=_default_signal_dispositions)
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

    No real root, no network. uv/build/python are real; filesystem ownership
    checks and root-only commands are shimmed because the user namespace maps
    the test user to uid 0 while host files remain owned by the overflow uid.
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
        self._write_shims()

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
                # drop: runuser -u USER -- cmd...
                while [ "$#" -gt 0 ]; do
                    case "$1" in
                        -u) shift 2 ;;
                        --) shift; break ;;
                        *) shift ;;
                    esac
                done
                exec "$@"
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
                exec /bin/sh -c "$cmd"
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
        for name in ('stat', 'chown', 'chmod', 'runuser', 'su', 'uv', 'python3'):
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

    def run_install(self, *args, fail_at: str | None = None, timeout: int = 300):
        env = self.install_env()
        self._install_base_shims()
        if fail_at:
            env['FAIL_AT'] = fail_at
            self._install_failure_shims()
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
            'mount --bind "$SHIM/runuser" /usr/sbin/runuser',
            'mount --bind "$SHIM/su" /usr/bin/su',
            'mount --bind "$SHIM/uv" "$REAL_UV"',
            'mount --bind "$SHIM/python3" "$REAL_PYTHON3"',
        ]
        cmd = [
            'unshare', '--user', '--map-root-user', '--mount', '--propagation', 'private',
            'sh', '-c',
            'set -eu; ' + '; '.join(bind_cmds) + '; shift; exec sh "$INSTALL_SH" "$@"',
            'sh', str(INSTALL_SH), *args,
        ]
        env['SHIM'] = str(self.shim)
        env['INSTALL_SH'] = str(INSTALL_SH)
        return subprocess.run(cmd, capture_output=True, text=True, check=False, env=env,
                              cwd=str(REPO_ROOT), timeout=timeout)

    def _install_failure_shims(self):
        # These wrappers delegate to the real tool unless FAIL_AT matches. The real
        # tool is the COPY, not the path this shim is bind-mounted over.
        real_uv = self.shim / 'uv.real'
        real_python = self.shim / 'python3.real'
        (self.shim / 'uv').write_text(
            textwrap.dedent(f"""\
                #!/bin/sh
                real={real_uv!s}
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
        probe = subprocess.run(
            ['unshare', '--user', '--map-root-user', 'sh', '-c', 'exit 0'],
            capture_output=True, text=True, check=False,
        )
        if probe.returncode != 0:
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
            'unshare', '--user', '--map-root-user', '--mount', '--propagation', 'private',
            'sh', '-c',
            'set -eu; '
            'mount --bind "$SHIM/stat" /usr/bin/stat; '
            'mount --bind "$SHIM/chown" /usr/bin/chown; '
            'mount --bind "$SHIM/chmod" /usr/bin/chmod; '
            'mount --bind "$SHIM/runuser" /usr/sbin/runuser; '
            'mount --bind "$SHIM/su" /usr/bin/su; '
            'mount --bind "$SHIM/mktemp" /usr/bin/mktemp; '
            'exec sh "$INSTALL_SH"',
            'sh', str(INSTALL_SH),
        ]
        env['SHIM'] = str(shim)
        env['INSTALL_SH'] = str(INSTALL_SH)
        env['FAIL_AT'] = 'mktemp-work'
        result = subprocess.run(cmd, capture_output=True, text=True, check=False, env=env,
                                cwd=str(REPO_ROOT), timeout=120)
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
            'unshare', '--user', '--map-root-user', '--mount', '--propagation', 'private',
            'sh', '-c',
            'set -eu; '
            'mount --bind "$SHIM/stat" /usr/bin/stat; '
            'mount --bind "$SHIM/chown" /usr/bin/chown; '
            'mount --bind "$SHIM/chmod" /usr/bin/chmod; '
            'mount --bind "$SHIM/runuser" /usr/sbin/runuser; '
            'mount --bind "$SHIM/su" /usr/bin/su; '
            'mount --bind "$SHIM/mktemp" /usr/bin/mktemp; '
            'exec sh "$INSTALL_SH"',
            'sh', str(INSTALL_SH),
        ]
        env['SHIM'] = str(shim)
        env['INSTALL_SH'] = str(INSTALL_SH)
        env['FAIL_AT'] = 'mktemp-work'
        result = subprocess.run(cmd, capture_output=True, text=True, check=False, env=env,
                                cwd=str(REPO_ROOT), timeout=120)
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
