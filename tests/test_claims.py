"""The ownership proof: what a recorded fact proves about a resource."""

import errno
import os

import pytest

from agent_isolation import claims
from agent_isolation.claims import ClaimHost


def test_a_pin_is_made_from_the_open_descriptor_not_its_path(tmp_path):
    source = tmp_path / 'slot'
    source.write_text('the closed slot\n', encoding='utf-8')
    pins = tmp_path / 'pins'
    descriptor = os.open(source, os.O_RDONLY)
    try:
        expected = os.fstat(descriptor)
        moved = tmp_path / 'the-file-the-descriptor-names'
        source.rename(moved)
        source.write_text('a stranger took the path\n', encoding='utf-8')
        token = claims.pin_a_descriptor(pins, descriptor)
    finally:
        os.close(descriptor)

    pinned = pins / token
    actual = os.lstat(pinned)
    assert (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino)
    assert pinned.read_text(encoding='utf-8') == 'the closed slot\n'


class TestTheIdentityOfAProof:
    """A proof that cannot be read is no proof at all.

    The fact of a heavy directory is its MARKER and its identity: the token
    the directory carries and the device and inode it was created with. A
    journal that carries something else carries no proof -- and the verdict
    about it is UNKNOWN, not an error and not a proof.
    """

    def test_an_identity_that_is_a_pair_of_numbers_is_read(self):
        assert claims.decode_identity('7:42') == (7, 42)

    def test_a_fact_that_is_not_an_identity_is_no_identity(self):
        assert claims.decode_identity('not an identity') is None
        assert claims.decode_identity('7') is None
        assert claims.decode_identity(':42') is None
        assert claims.decode_identity('7:') is None

    def test_a_digit_that_is_not_a_number_is_no_identity(self):
        """`str.isdigit()` is wider than the numbers `int()` reads.

        A superscript two is a digit to Python and is not a number: the
        fact is not an identity, and it is never an error either -- a
        journal that carries it proves nothing, and the rollback keeps the
        resource it names.
        """
        assert '²'.isdigit(), 'the character is a digit to Python'
        assert claims.decode_identity('²:1') is None
        assert claims.decode_identity('1:²') is None

    def test_a_fact_that_cannot_be_read_is_unknown(self):
        host = ClaimHost(
            identity={'heavy-pool': (7, 42)},
            markers={'heavy-pool': claims.Marker(claims.MARKER_READ, 'token')},
        )
        assert (
            claims.check('heavy-pool', '²:1', host, agent='agent', group='agent-dev')
            == claims.UNKNOWN
        )
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.CONFIRMED
        )
        assert (
            claims.check('heavy-pool', '7:43:token', host, agent='agent', group='agent-dev')
            == claims.FOREIGN
        )


class TestTheMarkerOfAProof:
    """THE MARKER IS THE PROOF, and the identity is the check.

    The (device, inode) of an object says which object is there NOW: a
    filesystem hands an inode number out again, so the identity alone would
    tell a rollback that a stranger's file is the one this tool closed.
    """

    def _host(self, **kwargs) -> ClaimHost:
        identity = kwargs.pop('identity', {'heavy-pool': (7, 42)})
        markers = kwargs.pop('markers', {'heavy-pool': claims.Marker(claims.MARKER_READ, 'token')})
        return ClaimHost(
            identity=identity,
            markers=markers,
            **kwargs,
        )

    def test_a_record_without_a_marker_is_not_a_proof(self):
        """A JOURNAL THAT NAMES NO MARKER CANNOT PROVE ANYTHING.

        A record written before this tool kept markers says "created" and
        names a directory and its identity: a name and a number, not a
        proof. The resource is KEPT, and the operator is told.
        """
        host = self._host()
        assert (
            claims.check('heavy-pool', '7:42', host, agent='agent', group='agent-dev')
            == claims.UNKNOWN
        )

    def test_a_marker_of_another_one_is_foreign(self):
        host = self._host(markers={'heavy-pool': claims.Marker(claims.MARKER_READ, 'other')})
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.FOREIGN
        )

    def test_an_absent_marker_is_foreign(self):
        host = self._host(markers={'heavy-pool': claims.Marker(claims.MARKER_ABSENT)})
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.FOREIGN
        )

    def test_an_unreadable_marker_is_unknown(self):
        """A MARKER THAT CANNOT BE READ PROVES NOTHING, IN EITHER DIRECTION.

        It is not an absence -- the object may well be ours -- and it is not
        a confirmation. The resource is KEPT, the journal is KEPT, and the
        operator is told.
        """
        host = self._host(markers={'heavy-pool': claims.Marker(claims.MARKER_UNREADABLE)})
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.UNKNOWN
        )

    def test_a_marker_without_a_reading_of_it_is_unknown(self):
        """A CLAIM THAT WAS NOT ASKED ABOUT ITS MARKER IS UNKNOWN.

        The host that says nothing about the marker has not confirmed
        anything: a marker that was never read cannot be compared with the
        one the journal keeps.
        """
        host = ClaimHost(identity={'heavy-pool': (7, 42)})
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.UNKNOWN
        )

    def test_the_marker_and_the_identity_must_agree(self):
        """THE MARKER SAYS WHO MADE IT, THE IDENTITY SAYS WHAT IS THERE.

        A copy of the marker is not the object the marker was written into:
        so a marker of ours with an identity of another object is FOREIGN.
        """
        host = self._host(identity={'heavy-pool': (7, 43)})
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.FOREIGN
        )

    def test_an_identity_that_could_not_be_read_is_unknown(self):
        host = self._host(unreadable=frozenset({'heavy-pool'}))
        assert (
            claims.check('heavy-pool', '7:42:token', host, agent='agent', group='agent-dev')
            == claims.UNKNOWN
        )

    def test_an_interrupted_look_is_not_an_answer(self, tmp_path, monkeypatch):
        """A LOOK THAT WAS INTERRUPTED IS NOT A LOOK THAT FAILED.

        `InterruptedError` is an `OSError`, so without this branch the
        operator's Ctrl-C would be read as "could not be told" -- and the
        claim would be UNKNOWN, and the resource would be kept for a reason
        that is not the reason it was kept. So the interrupt goes on its way
        at once: an observation that was interrupted is not an answer, and
        it does not become one.
        """

        def an_interrupt(path, *args, **kwargs):
            raise InterruptedError(errno.EINTR, 'the look was interrupted')

        monkeypatch.setattr(os, 'lstat', an_interrupt)
        with pytest.raises(InterruptedError):
            claims.read_identity(tmp_path / 'heavy')
