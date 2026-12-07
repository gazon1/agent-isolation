"""The ownership proof: what a recorded fact proves about a resource."""

import errno
import os

import pytest

from agent_isolation import claims
from agent_isolation.claims import ClaimHost


class TestTheIdentityOfAProof:
    """A proof that cannot be read is no proof at all.

    The fact of a heavy directory is its identity: the device and the inode
    it carried. A journal that carries something else carries no proof --
    and the verdict about it is UNKNOWN, not an error and not a proof.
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
        host = ClaimHost(identity={'heavy-pool': (7, 42)})
        assert (
            claims.check('heavy-pool', '²:1', host, agent='agent', group='agent-dev')
            == claims.UNKNOWN
        )
        assert (
            claims.check('heavy-pool', '7:42', host, agent='agent', group='agent-dev')
            == claims.CONFIRMED
        )
        assert (
            claims.check('heavy-pool', '7:43', host, agent='agent', group='agent-dev')
            == claims.FOREIGN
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
