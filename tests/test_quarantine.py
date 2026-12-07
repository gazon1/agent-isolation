"""The quarantine: what is moved aside is what was named, and nothing else.

The removal of a directory works on a PATH, and a path is free to mean
something else by the time the removal happens. So the object is moved into a
directory this tool owns, and the object AT ITS NEW NAME is the one that is
looked at and removed.
"""

import errno
import os
import stat

from agent_isolation import claims, quarantine


def _the_identity_of(path):
    """The identity a path carries now, as the journal would record it."""
    info = os.lstat(path)
    return claims.decode_identity(claims.encode_identity(info.st_dev, info.st_ino))


def _a_directory(tmp_path, name='pool', marker='token'):
    path = tmp_path / name
    path.mkdir()
    (path / 'slot-0').write_text('x', encoding='utf-8')
    if marker is not None:
        claims.write_marker(path, marker)
    return path


def _the_marker_of(path):
    """The token a directory carries now, as the journal would record it."""
    return claims.read_marker(path).token


class TestTheObjectThatIsMoved:
    def test_the_object_that_is_named_is_moved_aside(self, tmp_path):
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)

        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert taken.moved, taken.detail
        assert not path.exists(), 'the object is still where it was'
        assert taken.moved_to is not None and taken.moved_to.is_dir()
        assert (taken.moved_to / 'slot-0').exists(), 'the object that moved is not the one that was there'

    def test_the_object_that_moved_carries_the_same_identity(self, tmp_path):
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)

        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert taken.moved_to is not None
        assert _the_identity_of(taken.moved_to) == expected, 'a rename does not change what the object is'

    def test_the_quarantine_is_private(self, tmp_path):
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)

        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert taken.moved_to is not None
        assert stat.S_IMODE(taken.moved_to.parent.stat().st_mode) == 0o700, 'the quarantine is not private'


class TestTheObjectThatIsNotMoved:
    def test_an_object_that_is_not_the_one_that_was_named_is_not_moved(self, tmp_path):
        path = _a_directory(tmp_path)
        elsewhere = _a_directory(tmp_path, 'other')

        taken = quarantine.take_the_object_at(
            path,
            _the_identity_of(elsewhere),
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert not taken.moved, taken.detail
        assert path.is_dir(), 'the object was moved'
        assert (path / 'slot-0').exists(), 'the object was touched'
        assert 'not the one this tool created' in taken.detail, taken.detail

    def test_an_object_without_an_identity_is_not_moved(self, tmp_path):
        path = _a_directory(tmp_path)

        taken = quarantine.take_the_object_at(
            path,
            None,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert not taken.moved, taken.detail
        assert path.is_dir(), 'the object was moved'
        assert 'not recorded' in taken.detail, taken.detail

    def test_an_object_that_is_not_there_is_not_moved(self, tmp_path):
        path = tmp_path / 'gone'

        taken = quarantine.take_the_object_at(
            path,
            (1, 2),
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert not taken.moved, taken.detail
        assert 'not there' in taken.detail, taken.detail

    def test_an_object_that_cannot_be_looked_at_is_not_moved(self, tmp_path, monkeypatch):
        path = _a_directory(tmp_path)
        real_lstat = os.lstat

        def unreadable(target):
            if str(target) == str(path):
                raise PermissionError(errno.EACCES, 'Permission denied')
            return real_lstat(target)

        monkeypatch.setattr(os, 'lstat', unreadable)
        taken = quarantine.take_the_object_at(
            path,
            (1, 2),
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert not taken.moved, taken.detail
        assert 'could not be looked at' in taken.detail, taken.detail

    def test_an_object_that_is_not_the_one_after_the_move_goes_back(self, tmp_path, monkeypatch):
        """THE OBJECT AT THE NEW NAME IS THE ONE THAT IS LOOKED AT.

        The name was the thing that could be taken over; the object behind it
        is what the removal has to be about. So the object at the new name is
        compared with the identity that was expected -- and one that does not
        match goes back where it was, under a link that cannot replace
        anything.
        """
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)
        real_read_identity = claims.read_identity
        seen = []

        def answering(target):
            answer = real_read_identity(target)
            seen.append(str(target))
            if len(seen) > 1:
                # THE SECOND LOOK -- the one at the new name -- answers with
                # an identity that is not the one that was expected.
                return (1, 2), False
            return answer

        monkeypatch.setattr(claims, 'read_identity', answering)
        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )

        assert not taken.moved, taken.detail
        assert path.is_dir(), 'the object was not put back'
        assert (path / 'slot-0').exists(), 'the object that went back is not the one that was there'


class TestTheRemovalOfTheQuarantined:
    def test_a_quarantined_object_is_removed(self, tmp_path):
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)
        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=_the_marker_of(path),
        )
        assert taken.moved_to is not None

        problem = quarantine.remove_the_quarantined(taken.moved_to)

        assert problem == '', problem
        assert not taken.moved_to.exists(), 'the object is still there'

    def test_an_object_that_is_already_gone_is_not_a_problem(self, tmp_path):
        assert quarantine.remove_the_quarantined(tmp_path / 'nothing') == ''


class TestTheMarkerOfTheObject:
    """THE MARKER IS THE PROOF, and the move is the first half of a removal.

    A removal of the wrong object is the thing this whole protocol exists to
    prevent, so a move is not started when the marker cannot be shown to be
    ours -- and a marker that cannot be READ is not a marker that is absent.
    """

    def test_an_object_with_a_marker_of_another_one_is_not_moved(self, tmp_path):
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)

        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker='another token',
        )

        assert not taken.moved, taken.detail
        assert path.is_dir(), 'the object was moved'
        assert 'not the one this tool created' in taken.detail, taken.detail

    def test_an_object_without_a_marker_of_ours_is_not_moved(self, tmp_path):
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)

        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=None,
        )

        assert not taken.moved, taken.detail
        assert path.is_dir(), 'the object was moved'
        assert 'no marker' in taken.detail, taken.detail

    def test_an_object_whose_marker_cannot_be_read_is_not_moved(self, tmp_path, monkeypatch):
        """A MARKER THAT CANNOT BE READ PROVES NOTHING, IN EITHER DIRECTION."""
        path = _a_directory(tmp_path)
        expected = _the_identity_of(path)
        marker = _the_marker_of(path)
        real_read_marker = claims.read_marker

        def unreadable(directory):
            if str(directory) == str(path):
                return claims.Marker(claims.MARKER_UNREADABLE)
            return real_read_marker(directory)

        monkeypatch.setattr(claims, 'read_marker', unreadable)
        taken = quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(tmp_path / 'state'),
            marker=marker,
        )

        assert not taken.moved, taken.detail
        assert path.is_dir(), 'the object was moved'
        assert 'could not be read' in taken.detail, taken.detail
