"""The durable invocation registry (issue #87).

The crash window: the launcher mints a session id and publishes it on stderr;
the host reads it and writes its own ledger. A crash between the two leaves a
running scope nobody can name.

The fix is a durable mapping written BEFORE the transition: invocation id ->
session id. A restarted host can recover the session id by invocation id.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_isolation import cli, invocations
from agent_isolation.errors import AgentAccountError
from support.builders import build_launcher


class TestInvocationRegistry:
    def test_records_and_looks_up(self, tmp_path):
        directory = tmp_path / "invocations"
        record = invocations.record_invocation(
            directory, invocation_id="req-1", session_id="0" * 32, agent_user="agent"
        )
        found = invocations.lookup_invocation(directory, "req-1")
        assert found == record
        assert found.session_id == "0" * 32
        assert found.agent_user == "agent"

    def test_record_is_a_small_json_file(self, tmp_path):
        directory = tmp_path / "invocations"
        record = invocations.record_invocation(
            directory, invocation_id="req-1", session_id="a" * 32, agent_user="agent"
        )
        data = json.loads((directory / "req-1.json").read_text(encoding="utf-8"))
        assert data["invocation_id"] == record.invocation_id
        assert data["session_id"] == "a" * 32
        assert data["version"] == 1

    def test_rejects_unsafe_invocation_id(self, tmp_path):
        directory = tmp_path / "invocations"
        for bad in ("", "../x", "a/b", "a\\b", ".", ".."):
            with pytest.raises(AgentAccountError):
                invocations.record_invocation(
                    directory, invocation_id=bad, session_id="b" * 32, agent_user="agent"
                )

    def test_lookup_missing_is_a_refusal(self, tmp_path):
        with pytest.raises(AgentAccountError, match="no session is recorded"):
            invocations.lookup_invocation(tmp_path, "missing")

    def test_rejects_reused_invocation_id(self, tmp_path):
        directory = tmp_path / "invocations"
        invocations.record_invocation(
            directory, invocation_id="req-1", session_id="1" * 32, agent_user="agent"
        )
        with pytest.raises(AgentAccountError, match="already recorded"):
            invocations.record_invocation(
                directory, invocation_id="req-1", session_id="2" * 32, agent_user="agent"
            )

    def test_rejects_invalid_session_id(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text('{"version":1,"invocation_id":"bad","session_id":"not-hex","agent_user":"agent","created_at":1}', encoding="utf-8")
        path.chmod(0o600)
        with pytest.raises(AgentAccountError, match="invalid session_id"):
            invocations.lookup_invocation(tmp_path, "bad")

    def test_rejects_wrong_version(self, tmp_path):
        path = tmp_path / "x.json"
        path.write_text('{"version":99,"invocation_id":"x","session_id":"' + "c" * 32 + '","agent_user":"agent","created_at":1}', encoding="utf-8")
        path.chmod(0o600)
        with pytest.raises(AgentAccountError, match="version"):
            invocations.lookup_invocation(tmp_path, "x")


class TestLauncherRecordsInvocation:
    def test_run_records_invocation_before_exec(self, tree, tmp_path):
        captured = {}
        registry = tmp_path / "inv"
        launcher = build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=lambda name, argv: captured.setdefault("argv", (name, argv)),
            invocation_id="inv-123",
            invocation_dir=registry,
        )
        launcher.run(("true",))

        record = invocations.lookup_invocation(registry, "inv-123")
        assert record.session_id == launcher.session.value
        assert record.agent_user == tree.context().cfg.agent_user
        # recorded before exec: execvp was called, and record exists
        assert "argv" in captured

    def test_run_without_invocation_id_writes_no_record(self, tree, tmp_path, monkeypatch):
        registry = tmp_path / "inv"
        monkeypatch.setenv(invocations.REGISTRY_DIR_ENV, str(registry))
        launcher = build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=lambda name, argv: None,
        )
        launcher.run(("true",))
        assert not registry.exists() or list(registry.iterdir()) == []

    def test_record_is_written_before_exec_even_if_exec_fails(self, tree, tmp_path):
        registry = tmp_path / "inv"
        def boom(name, argv):
            raise OSError("nope")
        launcher = build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=boom,
            invocation_id="inv-fail",
            invocation_dir=registry,
        )
        with pytest.raises(AgentAccountError):
            launcher.run(("true",))
        # the mapping is durable even though exec failed after recording
        record = invocations.lookup_invocation(registry, "inv-fail")
        assert record.session_id == launcher.session.value

    def test_reused_invocation_id_is_refused_before_transition(self, tree, tmp_path):
        registry = tmp_path / "inv"
        build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=lambda name, argv: None,
            invocation_id="dup",
            invocation_dir=registry,
        ).run(("true",))
        called = {}
        launcher = build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=lambda name, argv: called.setdefault("called", True),
            invocation_id="dup",
            invocation_dir=registry,
        )
        with pytest.raises(AgentAccountError, match="already recorded"):
            launcher.run(("true",))
        assert "called" not in called


class TestInvocationSafety:
    def test_empty_id_is_rejected_not_silent_disable(self, tmp_path):
        with pytest.raises(AgentAccountError, match="invocation id"):
            invocations.record_invocation(tmp_path, invocation_id="", session_id="1" * 32, agent_user="agent")

    def test_newline_and_control_chars_rejected(self, tmp_path):
        for bad in ["a\nb", "a\rb", "a\tb", "a b", "idé", "a" * 129]:
            with pytest.raises(AgentAccountError, match="invocation id"):
                invocations.record_invocation(tmp_path, invocation_id=bad, session_id="1" * 32, agent_user="agent")

    def test_lookup_rejects_bad_id_before_filesystem(self, tmp_path):
        with pytest.raises(AgentAccountError, match="invocation id"):
            invocations.lookup_invocation(tmp_path, "../etc/passwd")

    def test_rejects_symlink_registry_file(self, tmp_path):
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o700)
        target = tmp_path / "target.json"
        target.write_text('{"version":1,"invocation_id":"x","session_id":"' + "e" * 32 + '","agent_user":"agent","created_at":1}', encoding="utf-8")
        target.chmod(0o600)
        (directory / "x.json").symlink_to(target)
        with pytest.raises(AgentAccountError, match="symlink"):
            invocations.lookup_invocation(directory, "x")

    def test_rejects_unsafe_existing_directory_mode(self, tmp_path):
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o755)
        with pytest.raises(AgentAccountError, match="unsafe permissions"):
            invocations.record_invocation(directory, invocation_id="ok1", session_id="1" * 32, agent_user="agent")

    def test_rejects_symlink_directory_component(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir(mode=0o700)
        link = tmp_path / "link"
        link.symlink_to(real)
        with pytest.raises(AgentAccountError, match="symlink"):
            invocations.record_invocation(link, invocation_id="ok2", session_id="2" * 32, agent_user="agent")

    def test_override_must_be_absolute(self, monkeypatch, tmp_path):
        monkeypatch.setenv(invocations.REGISTRY_DIR_ENV, "relative/dir")
        with pytest.raises(AgentAccountError, match="absolute"):
            invocations.record_invocation(Path("relative/dir"), invocation_id="ok3", session_id="3" * 32, agent_user="agent")

    def test_syncs_parent_when_creating_registry_dirs(self, tmp_path, monkeypatch):
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        monkeypatch.delenv(invocations.REGISTRY_DIR_ENV, raising=False)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        synced = []
        real = invocations.sync_the_directory
        def spy(path):
            synced.append(Path(path))
            return real(path)
        monkeypatch.setattr(invocations, "sync_the_directory", spy)
        directory = runtime / "agent-isolation" / "invocations"
        invocations.record_invocation(directory, invocation_id="sync1", session_id="9" * 32, agent_user="agent")
        # parent of each created dir must be synced: runtime (for agent-isolation) and agent-isolation (for invocations)
        assert runtime in synced
        assert (runtime / "agent-isolation") in synced

    def test_mkdir_parent_sync_failure_is_refusal(self, tmp_path, monkeypatch):
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        monkeypatch.delenv(invocations.REGISTRY_DIR_ENV, raising=False)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        def boom(path):
            raise OSError("disk died")
        monkeypatch.setattr(invocations, "sync_the_directory", boom)
        directory = runtime / "agent-isolation" / "invocations"
        with pytest.raises(AgentAccountError, match="sync"):
            invocations.record_invocation(directory, invocation_id="syncfail", session_id="a" * 32, agent_user="agent")
        # no record committed
        assert not (directory / "syncfail.json").exists()

    def test_retry_after_parent_sync_failure_retries_parent_sync(self, tmp_path, monkeypatch):
        """A failed parent fsync after mkdir must not be 'healed' by a later call.

        First call: mkdir(agent-isolation) succeeds, fsync(runtime) fails -> refusal.
        Second call: agent-isolation already exists, but runtime must be fsynced again;
        if it fails again, no JSON record may be created.
        """
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        monkeypatch.delenv(invocations.REGISTRY_DIR_ENV, raising=False)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        real = invocations.sync_the_directory
        calls = []

        def flaky(path):
            calls.append(Path(path))
            if Path(path) == runtime:
                raise OSError("simulated parent fsync failure")
            return real(path)

        monkeypatch.setattr(invocations, "sync_the_directory", flaky)
        directory = runtime / "agent-isolation" / "invocations"

        with pytest.raises(AgentAccountError, match="sync invocation registry parent"):
            invocations.record_invocation(directory, invocation_id="retry1", session_id="b" * 32, agent_user="agent")
        assert not (directory / "retry1.json").exists()
        calls.clear()

        with pytest.raises(AgentAccountError, match="sync invocation registry parent"):
            invocations.record_invocation(directory, invocation_id="retry1", session_id="b" * 32, agent_user="agent")
        assert runtime in calls
        assert not (directory / "retry1.json").exists()

    def test_retry_when_final_dir_exists_still_syncs_parent(self, tmp_path, monkeypatch):
        """If final dir exists but its parent name may not be durable, retry must fsync parent."""
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        monkeypatch.delenv(invocations.REGISTRY_DIR_ENV, raising=False)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        real = invocations.sync_the_directory
        directory = runtime / "agent-isolation" / "invocations"
        agent_iso = runtime / "agent-isolation"
        calls = []

        def flaky(path):
            calls.append(Path(path))
            # Fail when syncing parent of final dir (agent-isolation) after invocations was created.
            if Path(path) == agent_iso and directory.exists():
                raise OSError("simulated parent fsync failure")
            return real(path)

        monkeypatch.setattr(invocations, "sync_the_directory", flaky)
        with pytest.raises(AgentAccountError, match="sync invocation registry parent"):
            invocations.record_invocation(directory, invocation_id="retry2", session_id="c" * 32, agent_user="agent")
        assert directory.exists()
        assert not (directory / "retry2.json").exists()
        calls.clear()

        # Second attempt: final dir exists already; must still fsync agent-isolation and fail.
        with pytest.raises(AgentAccountError, match="sync invocation registry parent"):
            invocations.record_invocation(directory, invocation_id="retry2", session_id="c" * 32, agent_user="agent")
        assert agent_iso in calls
        assert not (directory / "retry2.json").exists()

    def test_override_under_root_owned_sticky_parent_syncs_parent(self, tmp_path, monkeypatch):
        """A supported override under /tmp-like sticky root must fsync that parent on mkdir."""
        # Simulate a root-owned sticky parent (like /tmp) containing our per-user dir.
        root_parent = tmp_path / "sticky"
        root_parent.mkdir(mode=0o1777)
        real_lstat = os.lstat

        def fake_lstat(path, *a, **k):
            p = Path(path)
            st = real_lstat(p, *a, **k)
            if p == root_parent:
                mode = (st.st_mode & ~0o7777) | stat.S_ISVTX | 0o777
                return os.stat_result((mode, st.st_ino, st.st_dev, st.st_nlink, 0, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            return st

        monkeypatch.setattr(os, "lstat", fake_lstat)

        registry = root_parent / "my-private-registry"
        real_sync = invocations.sync_the_directory
        synced = []

        def spy(path):
            synced.append(Path(path))
            return real_sync(path)

        monkeypatch.setattr(invocations, "sync_the_directory", spy)

        invocations.record_invocation(registry, invocation_id="sticky1", session_id="1" * 32, agent_user="agent")
        assert root_parent in synced
        assert (registry / "sticky1.json").exists()

    def test_override_parent_sync_failure_prevents_record(self, tmp_path, monkeypatch):
        root_parent = tmp_path / "sticky"
        root_parent.mkdir(mode=0o1777)
        real_lstat = os.lstat

        def fake_lstat(path, *a, **k):
            p = Path(path)
            st = real_lstat(p, *a, **k)
            if p == root_parent:
                mode = (st.st_mode & ~0o7777) | stat.S_ISVTX | 0o777
                return os.stat_result((mode, st.st_ino, st.st_dev, st.st_nlink, 0, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            return st

        monkeypatch.setattr(os, "lstat", fake_lstat)

        registry = root_parent / "my-private-registry"
        real_sync = invocations.sync_the_directory

        def flaky(path):
            if Path(path) == root_parent:
                raise OSError("simulated sticky parent fsync failure")
            return real_sync(path)

        monkeypatch.setattr(invocations, "sync_the_directory", flaky)

        with pytest.raises(AgentAccountError, match="sync invocation registry parent"):
            invocations.record_invocation(registry, invocation_id="sticky2", session_id="2" * 32, agent_user="agent")
        # mkdir may have happened, but record must not be committed
        assert not (registry / "sticky2.json").exists()


    def test_recorded_mapping_can_be_read_while_session_state_is_still_unknown(self, tmp_path, monkeypatch):
        """Models the transition race: mapping is durable, scope not created yet.

        A host recovering in this window must see a valid mapping and then get
        unknown state from systemd (not stopped, not permission to rerun). The
        mapping remains readable after state becomes known.
        """
        from agent_isolation import systemd
        from agent_isolation.runner import Result
        from support.fakes import FakeRunner

        class Accounts:
            def passwd(self, name):
                assert name == "agent"
                return type("E", (), {"uid": 2001})()

        directory = tmp_path / "inv"
        session_id = "e" * 32
        invocations.record_invocation(directory, invocation_id="race1", session_id=session_id, agent_user="agent")

        # Before scope appears: manager/journal do not know it -> unknown.
        before_runner = FakeRunner()
        before_runner.responses = [
            (systemd.manager_argv(2001, "agent", systemd.scope_show_argv(systemd.unit_name(systemd.SessionId(session_id)))),
             Result(0, "LoadState=not-found\nActiveState=inactive\nControlGroup=\nTasksCurrent=0\n", "")),
            (systemd.manager_argv(2001, "agent", systemd.scope_journal_argv(systemd.unit_name(systemd.SessionId(session_id)))),
             Result(0, "", "")),
        ]
        before = systemd.Scopes("agent", Accounts(), before_runner)
        rec = invocations.lookup_invocation(directory, "race1")
        assert rec.session_id == session_id
        assert rec.agent_user == "agent"
        assert before.state(systemd.SessionId(session_id)) == systemd.STATE_UNKNOWN

        # After scope appears: same mapping resolves to a real scope state.
        scope = systemd.scope_name(systemd.unit_name(systemd.SessionId(session_id)))
        loaded = (
            "LoadState=loaded\n"
            "ActiveState=active\n"
            f"ControlGroup=/user.slice/user-2001.slice/{scope}\n"
            "TasksCurrent=1\n"
        )
        runner = FakeRunner()
        runner.responses = [(
            systemd.manager_argv(2001, "agent", systemd.scope_show_argv(systemd.unit_name(systemd.SessionId(session_id)))),
            Result(0, loaded, ""),
        )]
        after = systemd.Scopes("agent", Accounts(), runner)
        state = after.state(systemd.SessionId(session_id))
        assert state == systemd.STATE_RUNNING

        # Crucially: while/after unknown, rerun with same invocation id is refused.
        with pytest.raises(AgentAccountError, match="already recorded"):
            invocations.record_invocation(directory, invocation_id="race1", session_id="f" * 32, agent_user="agent")


    def test_lookup_rejects_wrong_owner_file(self, tmp_path, monkeypatch):
        directory = tmp_path / "inv"
        invocations.record_invocation(directory, invocation_id="ownok", session_id="4" * 32, agent_user="agent")
        real_fstat = os.fstat
        def fake_fstat(fd):
            st = real_fstat(fd)
            # only fake the record file (regular file in our dir), not dirs
            if stat.S_ISREG(st.st_mode):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid + 1, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            return st
        monkeypatch.setattr(os, "fstat", fake_fstat)
        with pytest.raises(AgentAccountError, match="owned by uid"):
            invocations.lookup_invocation(directory, "ownok")

    def test_missing_xdg_runtime_dir_without_override_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        monkeypatch.delenv(invocations.REGISTRY_DIR_ENV, raising=False)
        with pytest.raises(AgentAccountError, match="XDG_RUNTIME_DIR"):
            invocations.registry_dir()

    def test_empty_invocation_id_does_not_disable_mechanism_in_launcher(self, tree, tmp_path):
        called = {}
        launcher = build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=lambda name, argv: called.setdefault("called", True),
            invocation_id="",
            invocation_dir=tmp_path / "inv",
        )
        with pytest.raises(AgentAccountError, match="invocation id"):
            launcher.run(("true",))
        assert "called" not in called



class TestInvocationRecoverySemantics:
    def test_record_survives_process_exit_and_is_readable_by_new_process(self, tmp_path):
        import subprocess
        import sys
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o700)
        code = r'''
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["PY"])
from agent_isolation import invocations
invocations.record_invocation(Path(sys.argv[1]), invocation_id=sys.argv[2], session_id="5"*32, agent_user="agent")
'''
        env = dict(os.environ)
        env["PY"] = str(Path(__file__).resolve().parents[1] / "src")
        r = subprocess.run([sys.executable, "-c", code, str(directory), "req-exit"], env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr + r.stdout
        found = invocations.lookup_invocation(directory, "req-exit")
        assert found.session_id == "5" * 32

    def test_multiprocess_same_id_allows_only_one_winner(self, tmp_path):
        import subprocess
        import sys
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o700)
        code = r'''
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["PY"])
from agent_isolation import invocations
from agent_isolation.errors import AgentAccountError
try:
    invocations.record_invocation(Path(sys.argv[1]), invocation_id="same", session_id=sys.argv[2], agent_user="agent")
    print("ok")
except AgentAccountError as e:
    print("refused")
'''
        env = dict(os.environ)
        env["PY"] = str(Path(__file__).resolve().parents[1] / "src")
        procs = [
            subprocess.Popen([sys.executable, "-c", code, str(directory), ("a" if i == 0 else "b") * 32], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for i in range(2)
        ]
        outs = [p.communicate(timeout=30) for p in procs]
        results = [o[0].strip() for o in outs]
        assert sorted(results) == ["ok", "refused"], outs
        found = invocations.lookup_invocation(directory, "same")
        assert found.session_id in {"a" * 32, "b" * 32}

    def test_persistence_failure_blocks_exec(self, tree, tmp_path, monkeypatch):
        # Point registry at a non-directory path to force failure.
        bad = tmp_path / "not-a-dir"
        bad.write_text("x", encoding="utf-8")
        called = {}
        launcher = build_launcher(
            tree.context(),
            scope=lambda: True,
            execvp=lambda name, argv: called.setdefault("called", True),
            invocation_id="willfail",
            invocation_dir=bad,
        )
        with pytest.raises(AgentAccountError):
            launcher.run(("true",))
        assert "called" not in called

    def test_existing_record_is_not_clobbered(self, tmp_path):
        directory = tmp_path / "inv"
        invocations.record_invocation(directory, invocation_id="keep", session_id="6" * 32, agent_user="agent")
        with pytest.raises(AgentAccountError, match="already recorded"):
            invocations.record_invocation(directory, invocation_id="keep", session_id="7" * 32, agent_user="agent")
        assert invocations.lookup_invocation(directory, "keep").session_id == "6" * 32

    def test_corrupt_json_is_refused(self, tmp_path):
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o700)
        p = directory / "broken.json"
        p.write_text("{not json", encoding="utf-8")
        p.chmod(0o600)
        with pytest.raises(AgentAccountError, match="cannot read invocation record"):
            invocations.lookup_invocation(directory, "broken")

    def test_dir_fsync_failure_after_link_keeps_record_discoverable(self, tmp_path, monkeypatch):
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o700)
        real_sync = invocations.sync_the_directory

        def flaky(path):
            if Path(path) == directory and (directory / "fsynced.json").exists():
                raise OSError("simulated dir fsync failure")
            return real_sync(path)

        monkeypatch.setattr(invocations, "sync_the_directory", flaky)
        with pytest.raises(AgentAccountError, match="use `agent-account invocation` to confirm before retrying"):
            invocations.record_invocation(directory, invocation_id="fsynced", session_id="8" * 32, agent_user="agent")
        # The record is committed (link happened before dir fsync) — lookup must find it.
        found = invocations.lookup_invocation(directory, "fsynced")
        assert found.session_id == "8" * 32

    def test_concurrent_readers_never_see_partial_record(self, tmp_path):
        import os
        import subprocess
        import sys
        directory = tmp_path / "inv"
        directory.mkdir(mode=0o700)
        writer = r"""
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["PY"])
from agent_isolation import invocations
d = Path(sys.argv[1])
for i in range(100):
    invocations.record_invocation(d, invocation_id=f"r{i}", session_id=("%032x" % i), agent_user="agent")
print("done")
"""
        reader = r"""
import os, sys, time
from pathlib import Path
sys.path.insert(0, os.environ["PY"])
from agent_isolation import invocations
from agent_isolation.errors import AgentAccountError
d = Path(sys.argv[1])
deadline = time.time() + 10
seen = set()
expected = {f"r{i}" for i in range(100)}
while time.time() < deadline and seen != expected:
    for i in range(100):
        name = f"r{i}"
        if name in seen:
            continue
        try:
            rec = invocations.lookup_invocation(d, name)
        except AgentAccountError as err:
            # Only "not recorded yet" is tolerable while writer is in progress.
            # Any corruption/invalid-record/unsafe-path error must fail the reader.
            if f"no session is recorded for invocation {name!r}" in str(err):
                continue
            raise
        assert rec.invocation_id == name
        assert rec.session_id == ("%032x" % i)
        assert rec.agent_user == "agent"
        seen.add(name)
print(len(seen))
if seen != expected:
    missing = sorted(expected - seen)
    raise SystemExit(f"missing records: {missing[:5]} (total {len(missing)})")
"""
        env = dict(os.environ)
        env["PY"] = str(Path(__file__).resolve().parents[1] / "src")
        w = subprocess.Popen([sys.executable, "-c", writer, str(directory)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        rproc = subprocess.Popen([sys.executable, "-c", reader, str(directory)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        wo, we = w.communicate(timeout=30)
        ro, re = rproc.communicate(timeout=30)
        assert w.returncode == 0, we + wo
        assert rproc.returncode == 0, re + ro
        assert ro.strip() == "100", ro + re


class TestCapabilitiesCommand:
    def test_capabilities_is_versioned_json(self):
        result = CliRunner().invoke(cli.cli, ["capabilities"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert data["version"] == 1
        assert data["capabilities"]["invocation_registry"] is True
        assert data["capabilities"]["session_id_before_command"] is True
        assert isinstance(data["launcher_version"], str)

    def test_invocation_command_returns_record(self, tmp_path):
        directory = tmp_path / "inv"
        invocations.record_invocation(
            directory, invocation_id="req-7", session_id="d" * 32, agent_user="agent"
        )
        result = CliRunner().invoke(
            cli.cli, ["invocation", "req-7", "--dir", str(directory)]
        )
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert data["invocation_id"] == "req-7"
        assert data["session_id"] == "d" * 32

    def test_invocation_command_missing_is_refusal(self, tmp_path):
        result = CliRunner().invoke(
            cli.cli, ["invocation", "nope", "--dir", str(tmp_path)]
        )
        assert result.exit_code != 0
        assert "no session is recorded" in result.output

    def test_invocation_command_bad_id_is_refusal_not_traceback(self, tmp_path):
        result = CliRunner().invoke(cli.cli, ["invocation", "../bad", "--dir", str(tmp_path)])
        assert result.exit_code == 2
        assert "invocation id" in result.output
        assert "Traceback" not in result.output

    def test_invocation_command_unsafe_dir_is_refusal(self, tmp_path):
        bad = tmp_path / "bad"
        bad.mkdir(mode=0o755)
        result = CliRunner().invoke(cli.cli, ["invocation", "req-x", "--dir", str(bad)])
        assert result.exit_code == 2
        assert "unsafe permissions" in result.output
        assert "Traceback" not in result.output
