"""The filesystem the sudoers protocol speaks through.

Every primitive here is asked the same question: is the file behind this name
the file the caller named? The tests inject the failures that question is
about — a name taken over between the look and the open, between the look and
the move, between the link and the give-up — and they check that the file of
somebody else is never removed and never replaced.
"""

import os
import pathlib

import pytest

from agent_isolation.errors import AgentAccountError
from agent_isolation.sudoers_fs import (
    device_and_inode,
    identity_of_descriptor,
    identity_of_entry,
    link_onto_a_free_name,
    read_the_file_at,
    remove_the_file_at,
)
from support.fakes import CloseThatReleasesAndFails, the_descriptor_is_gone


def _the_pair(path):
    """The device and the inode of the file at `path` — what a name is worth."""
    status = os.stat(path)
    return (status.st_dev, status.st_ino)


def _the_identity(path):
    """The WHOLE identity of the file at `path` — what a removal compares."""
    entry = read_the_file_at(path)
    assert entry is not None, path
    return entry[1]


class TestTheFileIsLookedAtAgain:
    """A name can be taken over between the look and the open."""

    def test_a_file_that_is_taken_over_while_it_is_opened_is_refused(self, tmp_path, monkeypatch):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        # The file of somebody else is made FIRST: a file that is created
        # after the original is gone can be given the very same inode, and a
        # takeover that keeps the inode is not a takeover the tool can see.
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        real_open = os.open

        def taking_open(name, flags, *args, **kwargs):
            if name == 'sudoers':
                # Somebody else takes the name between the look and the open.
                os.replace(other, path)
            return real_open(name, flags, *args, **kwargs)

        monkeypatch.setattr(os, 'open', taking_open)
        with pytest.raises(AgentAccountError) as caught:
            read_the_file_at(path)
        assert 'was taken over while it was being opened' in str(caught.value), str(caught.value)

    def test_the_file_that_is_read_is_the_one_the_name_named(self, tmp_path):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        entry = read_the_file_at(path)
        assert entry is not None
        content, identity = entry
        assert content == 'rule', content
        assert identity.inode == os.stat(path).st_ino


class TestAnErrorIsNotAnAbsence:
    """Only "there is nothing there" is an absence."""

    def test_a_name_that_cannot_be_looked_at_is_refused(self, tmp_path, monkeypatch):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        real_stat = os.stat

        def refusing_stat(target, *args, **kwargs):
            if os.fspath(target) == str(path):
                raise PermissionError(13, 'Permission denied', str(target))
            return real_stat(target, *args, **kwargs)

        monkeypatch.setattr(os, 'stat', refusing_stat)
        with pytest.raises(AgentAccountError) as caught:
            identity_of_entry(path)
        assert 'cannot look at' in str(caught.value), str(caught.value)

    def test_a_name_that_is_not_there_is_an_absence(self, tmp_path):
        assert identity_of_entry(tmp_path / 'sudoers') is None


class TestTheLinkNeverReplaces:
    """A name is only ever CREATED with a link, and the file that landed is checked."""

    def test_a_file_that_is_taken_over_before_the_link_is_not_installed(self, tmp_path, monkeypatch):
        """The source is swapped right before the link: the NAME is given back.

        The link then makes a name for the file of somebody else, and that
        file must not stay in the directory `sudo` reads. Only the name is
        given back — the file itself lives on at the source, where somebody
        else put it.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        # The file of somebody else exists before the one it takes over, so
        # the two cannot share an inode.
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        real_link = os.link

        def taking_link(source_name, target_name, *args, **kwargs):
            # Somebody else takes the name of the file that was written.
            os.replace(other, source)
            return real_link(source_name, target_name, *args, **kwargs)

        monkeypatch.setattr(os, 'link', taking_link)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'not_created', outcome
        assert 'does not hold the file this apply wrote' in outcome.note, outcome.note
        assert not target.exists(), 'the file of somebody else was left in the sudoers directory'
        assert source.read_text(encoding='utf-8') == 'somebody else\n', 'the file of somebody else was removed'

    def test_the_name_that_is_taken_over_again_is_put_back_and_told(self, tmp_path, monkeypatch):
        """The target is taken over a second time WHILE the name is given back.

        The file that took the place is not this tool's to remove: it is put
        back where it was, and the operator is told the exact path that is
        left.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        second = tmp_path / 'second'
        second.write_text('somebody else, too\n', encoding='utf-8')
        real_link = os.link
        real_rename = os.rename
        swapped = {'done': False}

        def taking_link(source_name, target_name, *args, **kwargs):
            if not swapped['done']:
                swapped['done'] = True
                # Somebody else takes the name of the file that was written.
                os.replace(other, source)
            return real_link(source_name, target_name, *args, **kwargs)

        def taking_rename(source_name, destination, *args, **kwargs):
            if os.fspath(source_name) == str(target):
                # ...and takes the name of the target again, while the name
                # is being given back.
                os.replace(second, target)
            return real_rename(source_name, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'link', taking_link)
        monkeypatch.setattr(os, 'rename', taking_rename)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'not_created', outcome
        assert 'does not hold the file this apply wrote' in outcome.note, outcome.note
        assert str(target) in outcome.note, outcome.note
        assert target.read_text(encoding='utf-8') == 'somebody else, too\n', \
            'the file of somebody else was removed'

    def test_the_name_that_cannot_be_given_back_is_told(self, tmp_path, monkeypatch):
        """The cleanup fails: the exact path that is left is told.

        A name that could not be given back is a file in the directory `sudo`
        reads that nobody knows about — so the operator is told where it is.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        real_link = os.link
        real_unlink = os.unlink

        def taking_link(source_name, target_name, *args, **kwargs):
            # Somebody else takes the name of the file that was written.
            os.replace(other, source)
            return real_link(source_name, target_name, *args, **kwargs)

        def refusing_unlink(name, *args, **kwargs):
            if os.path.basename(os.fspath(name)) == 'sudoers' and kwargs.get('dir_fd') is not None:
                raise OSError(13, 'Permission denied', str(name))
            return real_unlink(name, *args, **kwargs)

        monkeypatch.setattr(os, 'link', taking_link)
        monkeypatch.setattr(os, 'unlink', refusing_unlink)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'not_created', outcome
        assert 'does not hold the file this apply wrote' in outcome.note, outcome.note
        assert 'could not be removed' in outcome.note, outcome.note
        assert str(target) in outcome.note, outcome.note

    def test_the_name_of_the_source_is_only_given_up_when_it_still_holds_the_file(
        self, tmp_path, monkeypatch
    ):
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        real_link = os.link

        def taking_link(source_name, target_name, *args, **kwargs):
            result = real_link(source_name, target_name, *args, **kwargs)
            # Somebody else takes the name of the file that was written, after
            # the link was made.
            source_name.unlink()
            source_name.write_text('somebody else\n', encoding='utf-8')
            return result

        monkeypatch.setattr(os, 'link', taking_link)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'created', outcome
        assert 'was taken over' in outcome.note, outcome.note
        assert source.read_text(encoding='utf-8') == 'somebody else\n', 'somebody else was removed'
        assert target.read_text(encoding='utf-8') == 'rule\n', 'the file of this apply was not installed'

    def test_the_link_that_worked_is_not_undone_by_a_descriptor_that_cannot_be_closed(
        self, tmp_path, monkeypatch
    ):
        """The link worked, and the descriptor of the source cannot be closed.

        A descriptor that cannot be closed does not undo the link: the result
        says what the link did, and the error goes into the note. A raise here
        would be read as "nothing was installed" — and the name would hold the
        rule with nobody owning it.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        real_open = os.open
        real_link = os.link
        opened = []
        victim = {}

        def recording_open(name, flags, *args, **kwargs):
            descriptor = real_open(name, flags, *args, **kwargs)
            opened.append((descriptor, flags))
            return descriptor

        def taking_link(*args, **kwargs):
            # The source is held open while the link is made: its descriptor is
            # the last one that was opened.
            victim['fd'] = opened[-1][0]
            return real_link(*args, **kwargs)

        monkeypatch.setattr(os, 'open', recording_open)
        # The ONE close fake: it lets go of the descriptor and reports the
        # error all the same, which is what the kernel does.
        closer = CloseThatReleasesAndFails(
            target=lambda descriptor: descriptor == victim.get('fd'),
            message='the disk had a moment',
        ).install(monkeypatch)
        monkeypatch.setattr(os, 'link', taking_link)
        outcome = link_onto_a_free_name(source, target, expected)
        assert victim.get('fd'), 'the link was not made where it was told to'
        assert outcome.state == 'created', outcome
        assert 'could not be closed' in outcome.note, outcome.note
        assert target.read_text(encoding='utf-8') == 'rule\n', 'the rule was not installed'
        assert closer.calls == 1, f'the close was tried {closer.calls} times'
        assert the_descriptor_is_gone(victim['fd']), 'the descriptor was not let go of'

    def test_the_link_that_worked_is_not_reported_as_a_refusal(self, tmp_path, monkeypatch):
        """The link worked, and the temporary file cannot be read afterwards.

        The name holds the file this apply wrote, and the caller has to know
        it: a result that says "nothing was created" would make the caller
        remove the temporary file and leave the rule where `sudo` reads it
        with nobody owning it.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)

        def failing_read(descriptor, size):
            raise OSError(5, 'the disk had a moment')

        monkeypatch.setattr(os, 'read', failing_read)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'created', outcome
        assert 'could not be removed' in outcome.note, outcome.note
        assert str(source) in outcome.note, outcome.note
        assert target.read_text(encoding='utf-8') == 'rule\n', 'the rule was not installed'

    def test_the_source_that_is_a_symlink_is_not_installed(self, tmp_path, monkeypatch):
        """The source is replaced by a symlink right before the link.

        The link does not follow a symlink, so the name holds the symlink
        itself and not the rule. The symlink of somebody else is not removed,
        and the name cannot be given back safely — so the result says so and
        names the path that is left.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        real_link = os.link
        swapped = {}

        def taking_link(source_name, target_name, *args, **kwargs):
            # Somebody else replaces the source with a symlink.
            pathlib.Path(source_name).unlink()
            pathlib.Path(source_name).symlink_to(other)
            swapped['inode'] = os.stat(source_name, follow_symlinks=False).st_ino
            return real_link(source_name, target_name, *args, **kwargs)

        monkeypatch.setattr(os, 'link', taking_link)
        outcome = link_onto_a_free_name(source, target, expected)
        # The file this apply wrote is held open while the link is made, so the
        # inode of it is not given to the file that took its place.
        assert swapped['inode'] != expected[1], 'the inode of the file was given to another file'
        assert outcome.state == 'created_but_unverified', outcome
        assert str(target) in outcome.note, outcome.note
        assert source.is_symlink(), 'the symlink of somebody else was removed'
        assert target.is_symlink(), 'the name does not hold what was linked'

    def test_the_source_that_is_a_fifo_is_not_installed(self, tmp_path, monkeypatch):
        """The source is replaced by a FIFO right before the link.

        A FIFO would block the read for ever: it is refused by its kind, so
        the tool does not hang, and the result says what is at the name.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        real_link = os.link
        swapped = {}

        def taking_link(source_name, target_name, *args, **kwargs):
            # Somebody else replaces the source with a FIFO.
            pathlib.Path(source_name).unlink()
            os.mkfifo(source_name)
            swapped['inode'] = os.stat(source_name, follow_symlinks=False).st_ino
            return real_link(source_name, target_name, *args, **kwargs)

        monkeypatch.setattr(os, 'link', taking_link)
        outcome = link_onto_a_free_name(source, target, expected)
        # The file this apply wrote is held open while the link is made, so the
        # inode of it is not given to the file that took its place.
        assert swapped['inode'] != expected[1], 'the inode of the file was given to another file'
        assert outcome.state == 'created_but_unverified', outcome
        assert str(target) in outcome.note, outcome.note
        assert pathlib.Path(source).is_fifo(), 'the FIFO of somebody else was removed'

    def test_a_temporary_file_that_cannot_be_removed_is_reported(self, tmp_path, monkeypatch):
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        real_unlink = os.unlink

        def refusing_unlink(name, *args, **kwargs):
            if os.path.basename(os.fspath(name)) == '.sudoers.tmp':
                raise OSError(13, 'Permission denied', str(name))
            return real_unlink(name, *args, **kwargs)

        monkeypatch.setattr(os, 'unlink', refusing_unlink)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'created', outcome
        assert 'could not be removed' in outcome.note, outcome.note
        assert target.exists(), 'the rule was not installed'

    def test_the_source_is_not_removed_when_it_is_taken_over_before_the_removal(
        self, tmp_path, monkeypatch
    ):
        """The name of the source is taken over between the last check and the
        removal — and the file of somebody else is not removed.

        The removal does not unlink the name where it stands: the file is
        moved onto a name of this tool's own, looked at there, and removed
        there. So the file that was moved aside is found to be another file,
        put back where it was, and kept.
        """
        source = tmp_path / '.sudoers.tmp'
        source.write_text('rule\n', encoding='utf-8')
        target = tmp_path / 'sudoers'
        expected = _the_pair(source)
        # The file of somebody else exists before the one it takes over, so
        # the two cannot share an inode.
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        real_rename = os.rename

        def taking_rename(source_name, destination, *args, **kwargs):
            # Somebody else takes the name between the last check and the move.
            os.replace(other, source_name)
            return real_rename(source_name, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', taking_rename)
        outcome = link_onto_a_free_name(source, target, expected)
        assert outcome.state == 'created', outcome
        assert 'could not be removed' in outcome.note, outcome.note
        assert source.read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was removed'
        assert target.read_text(encoding='utf-8') == 'rule\n', 'the rule was not installed'


class TestTheRemovalMovesTheFileFirst:
    """A name is REMOVED only when the file behind it was proven to be ours."""

    def test_the_file_is_removed_on_a_name_of_its_own(self, tmp_path, monkeypatch):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        removed = []
        real_unlink = os.unlink

        def recording_unlink(name, *args, **kwargs):
            removed.append(os.fspath(name))
            return real_unlink(name, *args, **kwargs)

        monkeypatch.setattr(os, 'unlink', recording_unlink)
        removal = remove_the_file_at(path, expected)
        assert removal.gone, removal
        assert not path.exists(), 'the file was not removed'
        assert removed, 'nothing was removed'
        for name in removed:
            assert name != str(path), 'the public name was unlinked where it stood'
        assert list(tmp_path.glob('.sudoers.*')) == [], 'the private directory was left behind'

    def test_the_removal_that_worked_is_not_made_unknown_by_a_descriptor_that_cannot_be_closed(
        self, tmp_path, monkeypatch
    ):
        """The file was removed, and the descriptor of the private directory cannot be closed.

        The result says what ACTUALLY happened: the file IS gone, and the
        error goes into the detail. An exception here would hide a removal
        that already happened — and the caller would not know that the file is
        gone.
        """
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        real_open = os.open
        real_unlink = os.unlink
        opened = []
        victim = {}

        def recording_open(name, flags, *args, **kwargs):
            descriptor = real_open(name, flags, *args, **kwargs)
            opened.append((descriptor, flags))
            return descriptor

        def taking_unlink(name, *args, **kwargs):
            # The private directory of this tool is the last DIRECTORY that
            # was opened: the file inside it was opened after it.
            for descriptor, flags in reversed(opened):
                if flags & os.O_DIRECTORY:
                    victim['fd'] = descriptor
                    break
            return real_unlink(name, *args, **kwargs)

        monkeypatch.setattr(os, 'open', recording_open)
        # The ONE close fake: it lets go of the descriptor and reports the
        # error all the same, which is what the kernel does.
        closer = CloseThatReleasesAndFails(
            target=lambda descriptor: descriptor == victim.get('fd'),
            message='the disk had a moment',
        ).install(monkeypatch)
        monkeypatch.setattr(os, 'unlink', taking_unlink)
        removal = remove_the_file_at(path, expected)
        assert victim.get('fd'), 'the file was not removed where it was told to'
        assert removal.gone, removal
        assert 'could not be closed' in removal.detail, removal.detail
        assert not path.exists(), 'the file was not removed'
        assert list(tmp_path.glob('.sudoers.*')) == [], 'the private directory was left behind'
        # The number of the descriptor is let go of, and the file that takes
        # it afterwards is let go of as well: nothing is left open.
        assert closer.calls >= 1, 'the close was not tried at all'
        assert the_descriptor_is_gone(victim['fd']), 'the descriptor was not let go of'

    def test_a_file_that_is_not_the_one_that_was_named_is_not_removed(self, tmp_path):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        other = tmp_path / 'other'
        other.write_text('rule\n', encoding='utf-8')
        removal = remove_the_file_at(path, _the_identity(other))
        assert not removal.gone, removal
        assert removal.reason == 'replaced', removal
        assert path.exists(), 'the file of somebody else was removed'

    def test_a_file_whose_mode_was_changed_is_not_removed(self, tmp_path):
        """The metadata of the file was changed under the tool.

        The change time is part of the identity, so a file whose mode was
        changed is not the file that was named — and a file of somebody else's
        is not this tool's to remove.
        """
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        path.chmod(0o640)
        removal = remove_the_file_at(path, expected)
        assert not removal.gone, removal
        assert removal.reason == 'changed', removal
        assert path.exists(), 'the changed file was removed'

    def test_a_file_that_is_taken_over_before_the_move_is_put_back(self, tmp_path, monkeypatch):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        # The file of somebody else exists before the one it takes over, so
        # the two cannot share an inode.
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        real_rename = os.rename

        def taking_rename(source, destination, *args, **kwargs):
            # Somebody else takes the name between the look and the move.
            os.replace(other, path)
            return real_rename(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', taking_rename)
        removal = remove_the_file_at(path, expected)
        assert not removal.gone, removal
        assert removal.reason == 'swapped', removal
        assert path.read_text(encoding='utf-8') == 'somebody else\n', 'somebody else was removed'
        assert list(tmp_path.glob('.sudoers.*')) == [], 'the private directory was left behind'

    def test_a_file_that_is_changed_after_the_move_is_put_back(self, tmp_path, monkeypatch):
        """The file is changed AFTER it was moved aside: it is put back.

        The move is atomic, so the file that is looked at is the file that was
        at the path — but a file that was changed in the meantime is not the
        file that was named, and it goes back where it was.
        """
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        real_rename = os.rename

        def taking_rename(source, destination, *args, **kwargs):
            result = real_rename(source, destination, *args, **kwargs)
            # Somebody else changes the file that was moved aside.
            with open(destination, 'a', encoding='utf-8') as handle:
                handle.write('somebody else\n')
            return result

        monkeypatch.setattr(os, 'rename', taking_rename)
        removal = remove_the_file_at(path, expected)
        assert not removal.gone, removal
        assert removal.reason == 'changed', removal
        assert path.read_text(encoding='utf-8') == 'rule\nsomebody else\n', \
            'the changed file was not put back'
        assert list(tmp_path.glob('.sudoers.*')) == [], 'the private directory was left behind'

    def test_the_path_of_a_file_that_cannot_be_put_back_is_told(self, tmp_path, monkeypatch):
        """The file cannot go back where it was: the operator is told where it is."""
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        # The file of somebody else exists before the one it takes over, so
        # the two cannot share an inode.
        other = tmp_path / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        second = tmp_path / 'second'
        second.write_text('somebody else, too\n', encoding='utf-8')
        real_rename = os.rename

        def taking_rename(source, destination, *args, **kwargs):
            # Somebody else takes the name before the move...
            os.replace(other, source)
            result = real_rename(source, destination, *args, **kwargs)
            # ...and takes it again after it, so the file cannot go back.
            os.replace(second, source)
            return result

        monkeypatch.setattr(os, 'rename', taking_rename)
        removal = remove_the_file_at(path, expected)
        assert not removal.gone, removal
        assert removal.reason == 'swapped', removal
        assert 'is at ' in removal.detail, removal.detail
        assert path.read_text(encoding='utf-8') == 'somebody else, too\n', \
            'the file of somebody else was removed'

    def test_a_file_that_was_changed_in_place_is_put_back(self, tmp_path):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        # Somebody else changes the file under the tool: the inode is the same,
        # the bytes are not.
        path.write_text('somebody else\n', encoding='utf-8')
        removal = remove_the_file_at(path, expected, 'rule')
        assert not removal.gone, removal
        assert removal.reason == 'changed', removal
        assert path.read_text(encoding='utf-8') == 'somebody else\n', 'the changed file was removed'

    def test_a_file_that_is_not_there_is_already_gone(self, tmp_path):
        removal = remove_the_file_at(tmp_path / 'sudoers', (1, 2, 3, 4, 'digest'))
        assert removal.gone, removal

    def test_a_file_that_cannot_be_read_is_not_an_absence(self, tmp_path, monkeypatch):
        """The read fails: the file may well be there, and it was not removed.

        "I cannot see it" and "it is not there" are different facts, and only
        the second one is a reason to go on.
        """
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)

        def failing_read(descriptor, size):
            raise OSError(5, 'the disk had a moment')

        monkeypatch.setattr(os, 'read', failing_read)
        removal = remove_the_file_at(path, expected)
        assert not removal.gone, removal
        assert removal.reason == 'unreadable', removal
        assert path.exists(), 'the file was removed'

    def test_the_directory_of_the_tool_is_reported_when_it_cannot_be_removed(
        self, tmp_path, monkeypatch
    ):
        """A directory nobody knows about, in a directory `sudo` reads, is reported."""
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        expected = _the_identity(path)
        tried = []

        def refusing_rmdir(name, *args, **kwargs):
            tried.append(os.fspath(name))
            raise OSError(13, 'Permission denied', str(name))

        monkeypatch.setattr(os, 'rmdir', refusing_rmdir)
        removal = remove_the_file_at(path, expected)
        assert removal.gone, removal
        assert not path.exists(), 'the file was not removed'
        assert tried, 'the directory of the tool was not tried to be removed'
        assert tried[0] in removal.detail, removal.detail


class TestTheDescriptorIsTheFile:
    """A descriptor cannot be pointed at another file."""

    def test_the_device_and_the_inode_are_read_from_the_descriptor(self, tmp_path):
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        descriptor = os.open(path, os.O_RDONLY)
        try:
            assert device_and_inode(descriptor) == _the_pair(path)
        finally:
            os.close(descriptor)


class TestTheIdentityIsOneThing:
    """The identity is made in one place, from a descriptor, and it is stable."""

    def test_the_descriptor_and_the_name_say_the_same_thing(self, tmp_path):
        """One implementation: both ways of asking give the same identity."""
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        entry = read_the_file_at(path)
        assert entry is not None
        descriptor = os.open(path, os.O_RDONLY)
        try:
            assert identity_of_descriptor(descriptor) == entry[1]
        finally:
            os.close(descriptor)

    def test_a_file_that_is_changed_while_it_is_read_is_refused(self, tmp_path, monkeypatch):
        """The file was changed WHILE it was being read.

        The digest and the metadata would be of two different moments, and an
        identity made of both is the identity of nothing: so the file is
        refused instead of being read.
        """
        path = tmp_path / 'sudoers'
        path.write_text('rule\n', encoding='utf-8')
        real_read = os.read

        def changing_read(descriptor, size):
            block = real_read(descriptor, size)
            if block:
                # Somebody else changes the file under the tool.
                os.chmod(path, 0o600)
            return block

        monkeypatch.setattr(os, 'read', changing_read)
        with pytest.raises(AgentAccountError) as caught:
            read_the_file_at(path)
        assert 'was changed while it was being read' in str(caught.value), str(caught.value)
