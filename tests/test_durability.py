"""A directory that was created has to be a directory that SURVIVES.

A directory whose entry was not synced is a directory the machine may
forget: the parent does not know it, so the directory — and everything
inside it — can be gone while the journal says it is there. The worst case
is the ACL directory: the journal names a snapshot inside it, and a
snapshot whose directory was forgotten is a rollback that has nothing to
restore with.

So the order is the contract: the name of the directory is made durable
FIRST, and only then does anything go into it.
"""

import os
from pathlib import Path

import pytest

from agent_isolation import heavy
from agent_isolation.heavy import publish_directory
from agent_isolation.state import StateStore


def _the_calls(monkeypatch):
    """Every mkdir, publish and fsync, in the order they happened.

    The name of the thing that was synced is read out of the descriptor the
    kernel gave it, the same way the tool itself reads a file's identity.
    """
    calls = []
    real_mkdir = os.mkdir
    real_fsync = os.fsync
    real_answer = heavy.renameat2.answer

    def the_name(descriptor):
        try:
            return Path(os.readlink(f"/proc/self/fd/{descriptor}"))
        except OSError:
            return Path("?")

    def recording_mkdir(path, mode=0o777, **kwargs):
        calls.append(("mkdir", Path(path)))
        return real_mkdir(path, mode, **kwargs)

    def recording_fsync(descriptor):
        calls.append(("fsync", the_name(descriptor)))
        return real_fsync(descriptor)

    def recording_answer(source, target):
        calls.append(("rename", Path(target)))
        return real_answer(source, target)

    monkeypatch.setattr(os, "mkdir", recording_mkdir)
    monkeypatch.setattr(os, "fsync", recording_fsync)
    monkeypatch.setattr(heavy.renameat2, "answer", recording_answer)
    return calls


class TestTheDirectoryIsDurableBeforeItsContents:
    """The name of the directory is made durable before anything goes into it."""

    def test_the_order_is_mkdir_then_sync_then_content(self, monkeypatch, tmp_path):
        calls = _the_calls(monkeypatch)
        state = tmp_path / "state"
        StateStore(state).write_dump("/the/target", "the dump")

        assert calls[:4] == [
            ("mkdir", state),
            ("fsync", tmp_path),
            ("mkdir", state / "acl"),
            ("fsync", state),
        ], calls
        # And the CONTENT is on the disk before the directory that holds it
        # is synced: the file's own flush comes first.
        flushed = [path for event, path in calls[4:] if event == "fsync"]
        assert flushed[0].parent == state / "acl", calls
        assert flushed[-1] == state / "acl", calls

    def test_the_acl_and_the_heavy_directory_are_durable_on_a_clean_state_directory(self, monkeypatch, tmp_path):
        calls = _the_calls(monkeypatch)
        state = tmp_path / "state"
        StateStore(state).write_dump("/the/target", "the dump")
        publish_directory(state, state / "heavy", 0o770)

        # The state directory's own name is durable in its parent.
        assert ("fsync", tmp_path) in calls, calls
        # The acl entry is durable in the state directory.
        acl = next(i for i, (event, path) in enumerate(calls) if event == "mkdir" and path == state / "acl")
        synced = [i for i, (event, path) in enumerate(calls) if event == "fsync" and path == state]
        assert any(i > acl for i in synced), calls
        # And the heavy entry is durable in the state directory: the state
        # directory is synced AFTER the publish, not only before it.
        renamed = next(i for i, (event, path) in enumerate(calls) if event == "rename")
        assert max(synced) > renamed, calls

    def test_a_directory_that_is_already_there_costs_nothing(self, monkeypatch, tmp_path):
        """A repeated call must not turn into a stream of fsyncs."""
        state = tmp_path / "state"
        (state / "acl").mkdir(parents=True)
        calls = _the_calls(monkeypatch)
        StateStore(state).write_dump("/the/target", "the dump")
        publish_directory(state, state / "heavy", 0o770)

        # Nothing was created but the prepared directory of the publish, and
        # the parent of the state directory was NOT synced: the state
        # directory was there already, and its name was made durable when
        # it was created.
        created = [path for event, path in calls if event == "mkdir"]
        assert all(path.name.startswith(heavy.PUBLISH_PREFIX) for path in created), created
        synced = [path for event, path in calls if event == "fsync"]
        assert tmp_path not in synced, calls


class TestASyncThatFailsIsNotASuccess:
    """The guarantee was not made, so the operation must not look successful."""

    @staticmethod
    def _the_fsync_of(directory, fails):
        real_fsync = os.fsync

        def failing_fsync(descriptor):
            try:
                name = os.readlink(f"/proc/self/fd/{descriptor}")
            except OSError:
                name = ""
            if name == str(directory):
                raise OSError(5, "Input/output error", "the directory")
            return real_fsync(descriptor)

        return failing_fsync

    def test_the_snapshot_is_not_written_when_the_directory_cannot_be_made_durable(self, monkeypatch, tmp_path):
        state = tmp_path / "state"
        store = StateStore(state)
        monkeypatch.setattr(os, "fsync", self._the_fsync_of(state, True))

        with pytest.raises(OSError):
            store.write_dump("/the/target", "the dump")
        assert not store.dump_exists(store.dump_name("/the/target")), "the snapshot was written anyway"

    def test_nothing_is_published_when_the_directory_cannot_be_made_durable(self, monkeypatch, tmp_path):
        state = tmp_path / "state"
        monkeypatch.setattr(os, "fsync", self._the_fsync_of(state, True))

        with pytest.raises(OSError):
            publish_directory(state, state / "heavy", 0o770)
        assert not (state / "heavy").exists(), "the directory was published anyway"
        assert [path for path in state.iterdir() if path.name.startswith(heavy.PUBLISH_PREFIX)] == [], (
            "the prepared directory was left behind"
        )
