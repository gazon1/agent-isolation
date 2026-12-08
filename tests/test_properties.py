"""Property-based tests for ACL policy and pure state/ownership/rollback invariants.

These tests exercise pure functions only: no host mutation, no subprocesses,
no filesystem access beyond pytest temp paths used by normal test fixtures.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agent_isolation.acl import (
    AclEntry,
    bits_cover,
    mask_covers,
    mask_covers_grant,
    parse_getfacl,
    unrelated_would_widen,
)
from agent_isolation.errors import AgentAccountError
from agent_isolation.rollback import RollbackFacts, plan_rollback
from agent_isolation.state import (
    GrantRecord,
    State,
    observe_member,
    record_grants,
    record_owned,
    record_passwd,
    record_removed_group,
    record_target,
)

# ---------------------------------------------------------------------------
# strategies
# ---------------------------------------------------------------------------

PERM_CHARS = st.tuples(st.booleans(), st.booleans(), st.booleans()).map(
    lambda bits: "".join(ch for ch, bit in zip("rwx", bits, strict=True) if bit).ljust(0)
)
PERM_STR = st.tuples(st.booleans(), st.booleans(), st.booleans()).map(
    lambda bits: "".join(ch if bit else "-" for ch, bit in zip("rwx", bits, strict=True))
)
QUAL = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=12)
PATH = st.from_regex(r"/[a-z][a-z0-9/_-]{0,24}", fullmatch=True)
TAG = st.sampled_from(["user", "group", "mask", "other"])
LEVEL = st.sampled_from(["created", "adopted"])
PASSWD = st.sampled_from(["P", "L", "NP"])

#: A qualifier that is nobody of this tool's own identities.
THIRD_PARTY_QUAL = QUAL.filter(lambda qualifier: qualifier != "agent")

#: The permission fields the parser accepts. Everything else is malformed.
VALID_PERMS = frozenset({"rwx", "rw-", "r-x", "r--", "-wx", "-w-", "--x", "---"})


@st.composite
def a_path_with_a_mask(draw):
    """One path's ACL: a mask, an owner, an owning group, other, and named entries.

    The effective bits of every entry under the mask are its own bits capped by
    the mask -- the kernel's rule -- so "the mask grew" and "somebody else
    gained a right" are the same question.
    """
    mask = draw(PERM_STR)
    named = draw(
        st.lists(
            st.tuples(st.sampled_from(["user", "group"]), THIRD_PARTY_QUAL, PERM_STR),
            max_size=3,
            unique_by=lambda item: (item[0], item[1]),
        )
    )
    owner = draw(PERM_STR)
    other = draw(PERM_STR)
    group_obj = draw(PERM_STR)
    agent = draw(PERM_STR)

    def capped(perms: str) -> str:
        return "".join(bit if (bit in perms and bit in mask) else "-" for bit in "rwx")

    entries = [
        AclEntry(tag="mask", qualifier="", perms=mask),
        # The owner and `other` sit OUTSIDE the mask: their bits are their own.
        AclEntry(tag="user", qualifier="", perms=owner, effective=owner),
        AclEntry(tag="other", qualifier="", perms=other, effective=other),
        # The owning group is INSIDE it.
        AclEntry(tag="group", qualifier="", perms=group_obj, effective=capped(group_obj)),
        AclEntry(tag="user", qualifier="agent", perms=agent, effective=capped(agent)),
    ]
    for tag, qualifier, perms in named:
        entries.append(AclEntry(tag=tag, qualifier=qualifier, perms=perms, effective=capped(perms)))
    return entries


@st.composite
def a_path_with_its_acl(draw, shape=None):
    """One path's ACL in any of the shapes the domain model allows.

    Three shapes, because three are allowed:

      - MASKED: a mask caps the group class, and the effective bits of an
        entry under it are its own bits capped by the mask.
      - UNMASKED: no mask at all -- a path with no named entry prints no
        mask line, and nothing caps the group class.
      - INCONSISTENT: a mask is there, but the REPORTED effective bits are
        not what that mask implies -- a stale snapshot, or a report that came
        from somewhere else. The kernel's own bits are still the entry's own
        bits capped by the mask.

    The masked shape is the one a live kernel produces; the other two are
    the ones a REPORT can carry, and the policy has to answer all three.
    """
    if shape is None:
        shape = draw(st.sampled_from(["masked", "unmasked", "inconsistent"]))
    mask = draw(PERM_STR) if shape != "unmasked" else None
    named = draw(
        st.lists(
            st.tuples(st.sampled_from(["user", "group"]), THIRD_PARTY_QUAL, PERM_STR),
            max_size=3,
            unique_by=lambda item: (item[0], item[1]),
        )
    )
    owner = draw(PERM_STR)
    other = draw(PERM_STR)
    group_obj = draw(PERM_STR)
    agent = draw(PERM_STR)

    def capped(perms: str) -> str | None:
        if mask is None:
            return None
        capped_bits = "".join(bit if (bit in perms and bit in mask) else "-" for bit in "rwx")
        # The kernel names the effective bits only when they DIFFER from the
        # entry's own; None means "the mask does not limit this entry".
        return None if capped_bits == perms else capped_bits

    def reported(perms: str) -> str | None:
        if shape == "inconsistent":
            return draw(PERM_STR)
        return capped(perms)

    entries = []
    if mask is not None:
        entries.append(AclEntry(tag="mask", qualifier="", perms=mask))
    # The owner and other sit OUTSIDE the mask: their bits are their own.
    entries.append(AclEntry(tag="user", qualifier="", perms=owner, effective=None))
    entries.append(AclEntry(tag="other", qualifier="", perms=other, effective=None))
    # The owning group is INSIDE it.
    entries.append(AclEntry(tag="group", qualifier="", perms=group_obj, effective=reported(group_obj)))
    entries.append(AclEntry(tag="user", qualifier="agent", perms=agent, effective=reported(agent)))
    for tag, qualifier, perms in named:
        entries.append(AclEntry(tag=tag, qualifier=qualifier, perms=perms, effective=reported(perms)))
    return entries


@st.composite
def acl_entries(draw, *, default: bool | None = None, max_entries: int = 6):
    n = draw(st.integers(min_value=0, max_value=max_entries))
    entries = []
    for _ in range(n):
        tag = draw(TAG)
        qualifier = "" if tag in ("mask", "other") else draw(st.one_of(st.just(""), QUAL))
        perms = draw(PERM_STR)
        eff = draw(st.one_of(st.none(), PERM_STR))
        is_default = draw(st.booleans()) if default is None else default
        entries.append(AclEntry(tag=tag, qualifier=qualifier, perms=perms, effective=eff, default=is_default))
    return entries


def _owned_dict(keys: list[str], levels: list[str]) -> dict[str, str]:
    return dict(zip(keys, levels, strict=True))


@st.composite
def states(draw):
    owned_keys = draw(
        st.lists(
            st.sampled_from(["user", "group", "own-group", "sudoers", "heavy-pool", "heavy-base"]),
            unique=True,
            max_size=4,
        )
    )
    owned_levels = draw(st.lists(LEVEL, min_size=len(owned_keys), max_size=len(owned_keys)))
    owned = _owned_dict(owned_keys, owned_levels)

    member_keys = draw(
        st.lists(
            st.tuples(QUAL, QUAL).map(lambda pair: f"{pair[0]}:{pair[1]}"),
            unique=True,
            max_size=4,
        )
    )
    member_vals = draw(st.lists(st.booleans(), min_size=len(member_keys), max_size=len(member_keys)))
    observed = dict(zip(member_keys, member_vals, strict=True))

    passwd = draw(st.one_of(st.none(), PASSWD))
    removed_groups = [
        {
            "group": draw(QUAL),
            "gid": draw(st.one_of(st.none(), st.integers(min_value=1, max_value=65535))),
            "primary": draw(st.booleans()),
        }
        for _ in range(draw(st.integers(min_value=0, max_value=3)))
    ]
    target_paths = draw(st.lists(PATH, unique=True, max_size=3))
    targets = {
        path: {
            "kind": draw(st.sampled_from(["node", "tree"])),
            "dump": draw(st.one_of(st.none(), st.from_regex(r"[a-f0-9]{8}\.acl", fullmatch=True))),
        }
        for path in target_paths
    }
    grants = [
        GrantRecord(
            path=draw(PATH),
            entity=draw(QUAL),
            etype=draw(st.sampled_from(["user", "group"])),
            recursive=draw(st.booleans()),
            default=draw(st.booleans()),
        )
        for _ in range(draw(st.integers(min_value=0, max_value=3)))
    ]
    return State(
        owned=owned,
        observed_members=observed,
        passwd=passwd,
        removed_groups=removed_groups,
        targets=targets,
        grants=grants,
    )


@st.composite
def rollback_facts(draw):
    has_record = draw(st.booleans())
    agent_exists = draw(st.booleans())
    group_exists = draw(st.booleans())
    own_group_exists = draw(st.booleans())
    names = draw(st.lists(QUAL, min_size=0, max_size=4, unique=True))
    group_gid = {name: draw(st.integers(min_value=1, max_value=65535)) for name in names}
    supp = tuple(draw(st.lists(st.sampled_from(names) if names else QUAL, max_size=3, unique=True)))
    dev_supp = tuple(draw(st.lists(st.sampled_from(names) if names else QUAL, max_size=3, unique=True)))
    targets = {draw(PATH): draw(st.booleans()) for _ in range(draw(st.integers(min_value=0, max_value=3)))}
    return RollbackFacts(
        has_record=has_record,
        agent_exists=agent_exists,
        agent_home="/home/agent",
        group_exists=group_exists,
        own_group_exists=own_group_exists,
        supplementary_groups=supp,
        dev_supplementary_groups=dev_supp,
        group_gid=group_gid,
        passwd_status=draw(st.one_of(st.none(), PASSWD)),
        target_exists=targets,
        dump_present={k: draw(st.booleans()) for k in targets},
        sudoers_path_exists=draw(st.booleans()),
        sudoers_content=draw(st.one_of(st.none(), st.just("rule"))),
        pool_paths=("/var/lib/agent-account/heavy/pool/slot-0",),
    )


# ---------------------------------------------------------------------------
# ACL properties
# ---------------------------------------------------------------------------


@given(st.lists(PERM_STR, max_size=5), st.lists(PERM_STR, max_size=5), st.booleans())
@settings(max_examples=120)
def test_bits_cover_is_monotonic_for_directory_x(grants, needs, is_dir):
    # r/w bits behave the same; X is satisfied by x only on dirs in our model.
    for g in grants:
        for n in needs:
            if bits_cover(g, n, is_dir) and "r" in n:
                assert bits_cover(g, "r", is_dir)


@given(PERM_STR, PERM_STR, st.booleans())
@settings(max_examples=120)
def test_mask_covers_only_when_mask_bits_cover(granted, needed, is_dir):
    entries = [AclEntry(tag="mask", qualifier="", perms=granted)]
    covered = mask_covers(entries, needed, is_dir=is_dir)
    assert covered == bits_cover(granted, needed, is_dir)


@given(PERM_STR, PERM_STR, st.booleans())
@settings(max_examples=120)
def test_bits_cover_never_grants_missing_bit(granted, needed, is_dir):
    for bit in "rw":
        if bit in needed and bit not in granted:
            assert not bits_cover(granted, needed, is_dir)
    if "x" in needed and "x" not in granted and not (is_dir and "X" in needed):
        assert not bits_cover(granted, needed, is_dir)


@given(a_path_with_a_mask(), st.booleans())
@settings(max_examples=150)
def test_a_grant_the_mask_already_covers_widens_nothing(entries, is_dir):
    # The grant the mask already holds: it changes nothing for anybody else,
    # because the mask is then PRESERVED (`--no-mask`) and is not
    # recalculated at all. So the policy does not refuse.
    mask = next(entry for entry in entries if entry.tag == "mask")
    needed = "".join(bit for bit in "rwx" if bit in mask.perms)
    assert mask_covers(entries, needed, is_dir)
    assert mask_covers_grant(
        entries, needed, is_dir, our_entities={"user": "agent", "group": "agent"}
    ) is True


@given(a_path_with_its_acl(), PERM_STR, st.booleans())
@settings(max_examples=150)
def test_the_refusal_is_exactly_the_widening(entries, needed, is_dir):
    # The refusal and the widening are the SAME question, asked twice: one
    # answer means the other is empty.
    covered = mask_covers(entries, needed, is_dir)
    widened = unrelated_would_widen(entries, {"user": "agent", "group": "agent"}, needed, is_dir)
    if covered:
        assert mask_covers_grant(entries, needed, is_dir, our_entities={"user": "agent", "group": "agent"}) is True
        return
    if widened:
        with pytest.raises(AgentAccountError) as failure:
            mask_covers_grant(entries, needed, is_dir, our_entities={"user": "agent", "group": "agent"})
        assert "widen permissions nobody asked about" in str(failure.value)
    else:
        assert mask_covers_grant(entries, needed, is_dir, our_entities={"user": "agent", "group": "agent"}) is False


@given(a_path_with_its_acl(), PERM_STR, st.booleans())
@settings(max_examples=150)
def test_the_widening_names_third_parties_only(entries, needed, is_dir):
    # A refusal may name only entries the agent does not own: the owner,
    # `other` and the agent itself are outside the mask or ours.
    #
    # AND THE WIDENING ONLY ADDS BITS. Both sides of the comparison are the
    # KERNEL's own bits -- the entry's own bits capped by the mask that is
    # there -- so a report that claims effective bits the mask does not
    # imply cannot make a narrowing look like a widening.
    for report in unrelated_would_widen(entries, {"user": "agent", "group": "agent"}, needed, is_dir):
        head, rest = report.split(" (", 1)
        before, after = rest.split(" -> ")
        tag, qualifier = head.rsplit(":", 2)[:2]
        assert qualifier != "agent"
        assert not (tag == "user" and qualifier == "")
        assert tag != "other"
        assert before != after
        for bit in "rwx":
            if bit in before:
                assert bit in after


@given(a_path_with_its_acl("unmasked"), PERM_STR, st.booleans())
@settings(max_examples=120)
def test_a_path_without_a_mask_widens_nothing(entries, needed, is_dir):
    # No mask: nothing caps the group class, so a mask appearing later can
    # only CAP an entry, never widen it. There is nobody to widen.
    assert mask_covers(entries, needed, is_dir) is False
    assert unrelated_would_widen(entries, {"user": "agent", "group": "agent"}, needed, is_dir) == []
    assert mask_covers_grant(entries, needed, is_dir, our_entities={"user": "agent", "group": "agent"}) is False


VALID_LINE = st.builds(
    lambda default, tag, qual, perms, eff: (
        ("default:" if default else "")
        + f"{tag}:{qual}:{perms}"
        + (f"\t#effective:{eff}" if eff is not None else "")
    ),
    st.booleans(),
    st.sampled_from(["user", "group", "mask", "other"]),
    st.one_of(st.just(""), QUAL),
    PERM_STR,
    st.one_of(st.none(), PERM_STR),
)


@given(st.lists(VALID_LINE, max_size=8))
@settings(max_examples=100)
def test_parse_getfacl_round_trips_valid_entries(lines):
    text = "\n".join(lines)
    entries = parse_getfacl(text)
    assert len(entries) == len(lines)
    for entry, line in zip(entries, lines, strict=True):
        assert str(entry) in line
        assert entry.perms and len(entry.perms) == 3


@given(st.lists(st.text(alphabet="abcdefghijklmnopqrstuvwxyz: -#\t01", max_size=30), max_size=10))
@settings(max_examples=120)
def test_parse_getfacl_malformed_lines_never_become_entries(lines):
    # Parser contract: ignore lines that do not match; never interpret them as grants.
    parsed = parse_getfacl("\n".join(lines))
    for entry in parsed:
        assert entry.tag in {"user", "group", "mask", "other"}
        assert len(entry.perms) == 3
        assert set(entry.perms) <= set("rwx-")
        if entry.effective is not None:
            assert len(entry.effective) == 3
            assert set(entry.effective) <= set("rwx-")


#: A line of getfacl output: a tag, a qualifier, and whatever the parser
#: finds in the permission field.
@st.composite
def a_line(draw):
    default = draw(st.booleans())
    tag = draw(st.sampled_from(["user", "group", "mask", "other"]))
    qualifier = draw(QUAL)
    field = draw(st.text(alphabet="rwx-abs", min_size=0, max_size=6))
    return ("default:" if default else "") + f"{tag}:{qualifier}:{field}"


@given(a_line())
@settings(max_examples=150)
def test_a_malformed_permission_field_never_becomes_an_entry(line):
    # The contract: the permission field is EITHER three permission characters
    # in the right places, or the line is not an entry at all. A malformed
    # field is never shortened to something that grants more.
    field = line.rsplit(":", 1)[-1]
    entries = parse_getfacl(line)
    if field not in VALID_PERMS:
        assert entries == [], f"a malformed field became an entry: {line!r}"
    else:
        assert len(entries) == 1
        assert entries[0].perms == field


@given(st.lists(a_line(), max_size=8))
@settings(max_examples=150)
def test_the_parser_never_invents_an_entry(lines):
    # Every entry the parser returns is an entry some line really carries.
    text = "\n".join(lines)
    entries = parse_getfacl(text)
    assert len(entries) <= len(lines)
    for entry in entries:
        assert entry.perms in VALID_PERMS
        assert f"{entry.tag}:{entry.qualifier}:{entry.perms}" in text


# ---------------------------------------------------------------------------
# State properties
# ---------------------------------------------------------------------------


@given(states(), LEVEL)
@settings(max_examples=120, suppress_health_check=[HealthCheck.too_slow])
def test_record_owned_first_write_wins_and_created_sticky(state, how):
    once = record_owned(state, "user", how)
    opposite = "adopted" if how == "created" else "created"
    twice = record_owned(once, "user", opposite)
    if "user" not in state.owned:
        assert once.owned["user"] == how
    else:
        assert once.owned["user"] == state.owned["user"] or (state.owned["user"] != "created" and how == "created")
    # "created" is sticky/authoritative; otherwise first-write-wins.
    if once.owned.get("user") == "created" or opposite == "created":
        assert twice.owned.get("user") == "created"
    else:
        assert twice.owned.get("user") == once.owned.get("user")


@given(states())
@settings(max_examples=120, suppress_health_check=[HealthCheck.too_slow])
def test_pure_state_transitions_do_not_mutate_input(state):
    before = state.model_copy(deep=True)
    _ = record_owned(state, "group", "created")
    _ = observe_member(state, "dev", "grp", True)
    _ = record_passwd(state, "L")
    _ = record_removed_group(state, "docker", 969, False)
    _ = record_target(state, "/x", "tree", "x.acl")
    _ = record_grants(state, [GrantRecord(path="/x", entity="agent", etype="user")])
    assert state == before


# ---------------------------------------------------------------------------
# Rollback planning properties
# ---------------------------------------------------------------------------


@given(states(), rollback_facts())
@settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
def test_plan_rollback_never_deletes_adopted_resources(state, facts):
    state = state.model_copy(update={
        "owned": {
            **state.owned,
            "user": "adopted",
            "group": "adopted",
            "own-group": "adopted",
            "heavy-base": "adopted",
            "heavy-pool": "adopted",
        },
    })
    facts = facts.__class__(**{**facts.__dict__, "has_record": True})
    plan = plan_rollback(
        state,
        facts,
        agent="agent",
        group="agent-dev",
        dev_name="devel",
        sudoers_path="/etc/sudoers.d/50-agent-account",
        sudoers_rule="rule",
        heavy_base="/var/lib/agent-account/heavy",
        heavy_pool="/var/lib/agent-account/heavy/pool",
        dry_run=False,
    )
    assert plan.account.remove_user is False
    assert plan.account.remove_group is False
    assert plan.account.remove_own_group is False
    # The shared directories are resources of their own: one that was
    # ADOPTED is not this tool's to take away.
    assert plan.account.remove_heavy_base is False
    assert plan.account.remove_heavy_pool is False
    assert plan.take_pool is False


@given(states(), rollback_facts())
@settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
def test_plan_rollback_is_pure(state, facts):
    before_state = state.model_copy(deep=True)
    before_facts = facts.__class__(**facts.__dict__)
    _ = plan_rollback(
        state,
        facts,
        agent="agent",
        group="agent-dev",
        dev_name="devel",
        sudoers_path="/etc/sudoers.d/50-agent-account",
        sudoers_rule="rule",
        heavy_base="/var/lib/agent-account/heavy",
        heavy_pool="/var/lib/agent-account/heavy/pool",
        dry_run=False,
    )
    assert state == before_state
    assert facts == before_facts
