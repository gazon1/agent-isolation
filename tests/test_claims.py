"""The ownership proof: what a recorded fact proves about a resource."""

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
