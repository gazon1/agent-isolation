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
    Observation,
    Ownership,
    RetirementRecord,
    SlotRecord,
    State,
    observe_member,
    record_grants,
    record_owned,
    record_passwd,
    record_removed_group,
    record_sudoers,
    record_target,
    resolve_pending,
    unown,
)

# ---------------------------------------------------------------------------
# strategies
# ---------------------------------------------------------------------------

PERM_STR = st.tuples(st.booleans(), st.booleans(), st.booleans()).map(
    lambda bits: "".join(ch if bit else "-" for ch, bit in zip("rwx", bits, strict=True))
)
QUAL = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=12)
PATH = st.from_regex(r"/[a-z][a-z0-9/_-]{0,24}", fullmatch=True)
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


def _owned_dict(keys: list[str], levels: list[str]) -> dict[str, Ownership]:
    return {
        key: Ownership(key=key, disposition=level)
        for key, level in zip(keys, levels, strict=True)
    }


@st.composite
def states(draw):
    owned_keys = draw(
        st.lists(
            st.sampled_from(["user", "group", "own-group", "heavy-pool", "heavy-base"]),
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
    # The unfinished phase, the unfinished retirement, and the record of a
    # FINISHED rollback: the states the domain model allows, and the ones a
    # rollback has to settle before it touches the host.
    rolled_back = draw(st.booleans())
    pending: list[Ownership] = []
    retirement: RetirementRecord | None = None
    if not rolled_back:
        # A leftover record of a FINISHED rollback carries no unfinished work:
        # the rollback settled the phase and the retirement before it ended.
        # One intent per resource: the plan has one entry per key.
        for key in draw(
            st.lists(
                st.sampled_from(["user", "group", "own-group", "heavy-base", "heavy-pool"]),
                unique=True,
                max_size=2,
            )
        ):
            number = draw(st.integers(min_value=0, max_value=65535))
            if key == "user":
                pending.append(Ownership(key=key, disposition="intended", uid=number))
            elif key in ("group", "own-group"):
                pending.append(Ownership(key=key, disposition="intended", gid=number))
            else:
                # A directory carries no number: nothing says this apply made
                # it unless the phase that would have made it ran to the end.
                pending.append(Ownership(key=key, disposition="intended"))
        # An intent and a claim about the SAME resource never coexist: a
        # resource the apply still intends to create is not a resource it
        # has claimed yet. A resource that already exists is ADOPTED, and
        # an adopted resource is never an intent.
        owned = {key: level for key, level in owned.items() if key not in {r.key for r in pending}}
        if draw(st.booleans()):
            retirement = RetirementRecord(
                action=draw(st.sampled_from(["retire", "restore"])),
                slots=[
                    SlotRecord(
                        path=draw(PATH),
                        mode=draw(st.integers(min_value=0, max_value=0o777)),
                        device=draw(st.integers(min_value=1, max_value=4096)),
                        inode=draw(st.integers(min_value=1, max_value=100000)),
                    )
                    for _ in range(draw(st.integers(min_value=0, max_value=2)))
                ],
            )

    return State(
        owned=owned,
        observed_members=observed,
        passwd=passwd,
        removed_groups=removed_groups,
        targets=targets,
        grants=grants,
        pending=pending,
        retirement=retirement,
        rolled_back=rolled_back,
    )


def _an_observation(present: bool) -> Observation:
    """What a path holds: there, or not there. The third state -- unknown --
    is drawn by the tests that are about it."""
    return Observation("present", device=1, inode=2) if present else Observation("absent")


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
        target_observation={k: _an_observation(draw(st.booleans())) for k in targets},
        dump_present={k: draw(st.booleans()) for k in targets},
        sudoers_observation=_an_observation(draw(st.booleans())),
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
    # The grant the mask already holds: it changes nothing for anybody else.
    mask = next(entry for entry in entries if entry.tag == "mask")
    needed = "".join(bit for bit in "rwx" if bit in mask.perms)
    assert mask_covers(entries, needed, is_dir)
    assert unrelated_would_widen(entries, ("agent",), needed, is_dir) == []


@given(a_path_with_its_acl(), PERM_STR, st.booleans())
@settings(max_examples=150)
def test_the_refusal_is_exactly_the_widening(entries, needed, is_dir):
    # The refusal and the widening are the SAME question, asked twice: one
    # answer means the other is empty.
    covered = mask_covers(entries, needed, is_dir)
    widened = unrelated_would_widen(entries, ("agent",), needed, is_dir)
    if covered:
        assert widened == []
        assert mask_covers_grant(entries, needed, is_dir, our_entities=("agent",)) is True
        return
    if widened:
        with pytest.raises(AgentAccountError) as failure:
            mask_covers_grant(entries, needed, is_dir, our_entities=("agent",))
        assert "widen permissions nobody asked about" in str(failure.value)
    else:
        assert mask_covers_grant(entries, needed, is_dir, our_entities=("agent",)) is False


@given(a_path_with_its_acl(), PERM_STR, st.booleans())
@settings(max_examples=150)
def test_the_widening_names_third_parties_only(entries, needed, is_dir):
    # A refusal may name only entries the agent does not own: the owner,
    # `other` and the agent itself are outside the mask or ours.
    for report in unrelated_would_widen(entries, ("agent",), needed, is_dir):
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
    assert unrelated_would_widen(entries, ("agent",), needed, is_dir) == []
    assert mask_covers_grant(entries, needed, is_dir, our_entities=("agent",)) is False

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


# ---------------------------------------------------------------------------
# State properties
# ---------------------------------------------------------------------------


#: The keys a resource claim can be recorded under.
CLAIM_KEY = st.sampled_from(["user", "group", "own-group", "heavy-pool", "heavy-base"])


@given(states(), CLAIM_KEY)
@settings(max_examples=150, suppress_health_check=[HealthCheck.too_slow])
def test_a_created_record_is_sticky(state, key):
    # "created" is the strong claim: it is written whatever the state said,
    # and no later, weaker claim takes it back.
    created = record_owned(state, key, "created")
    assert created.owned[key].disposition == "created"
    assert record_owned(created, key, "adopted").owned[key].disposition == "created"
    assert record_owned(created, key, "created").owned[key].disposition == "created"


@given(states(), CLAIM_KEY)
@settings(max_examples=150, suppress_health_check=[HealthCheck.too_slow])
def test_an_adopted_record_never_overwrites_what_is_there(state, key):
    # "adopted" is the weak claim: the first record of a resource wins, and
    # an adopted claim never overwrites a claim that is already there.
    before = state.owned.get(key)
    after = record_owned(state, key, "adopted").owned.get(key)
    assert after.disposition == (before.disposition if before is not None else "adopted")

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
    _ = unown(state, "user", "adopted")
    _ = record_sudoers(state, "created", None)
    assert state == before


@given(
    states(),
    st.dictionaries(
        CLAIM_KEY,
        st.tuples(
            st.sampled_from(["present", "absent", "unknown"]),
            st.one_of(st.none(), st.integers(min_value=0, max_value=65535)),
            st.sampled_from([True, False, None]),
        ),
        max_size=4,
    ),
    st.booleans(),
)
@settings(max_examples=120, suppress_health_check=[HealthCheck.too_slow])
def test_an_intent_is_settled_by_the_number_it_reserved(state, drawn, finished):
    # THE HOST IS THE EVIDENCE. An intent is settled by what the host holds
    # now, and by nothing else: a phase that ran to the end does not say it
    # made what it was going to make, and a resource nobody could look at is
    # a resource nobody saw.
    facts = {
        key: Observation(
            presence=presence,
            uid=number,
            gid=number,
            # What the host SAYS the thing is: a resource this apply reserved
            # no number for is a directory, and only a directory can be the
            # one this apply made.
            directory=is_a_directory if presence == "present" else None,
        )
        for key, (presence, number, is_a_directory) in drawn.items()
    }
    outcome = resolve_pending(state, facts, finished=finished)
    resolved = outcome.state
    still_pending = {resource.key for resource in resolved.pending}
    # What stays unresolved is RETURNED, so the caller can decide on it.
    assert {resource.key for resource in outcome.unresolved} == still_pending
    for intent in state.pending:
        fact = facts.get(intent.key)
        if fact is None:
            # "I could not look" is not "it is not there": the intent stays.
            assert intent.key in still_pending
            assert intent.key not in resolved.owned
        elif fact.unknown:
            # "I could not CHECK" is not "it is not there" either.
            assert intent.key in still_pending
            assert intent.key not in resolved.owned
        elif fact.absent:
            # The host was observed and the resource is NOT there: it was
            # not created, so the intent is settled as NOT created and
            # nothing is claimed about it.
            assert intent.key not in still_pending
            assert intent.key not in resolved.owned
        elif intent.reserved is not None:
            if fact.number == intent.reserved:
                assert intent.key not in still_pending
                assert resolved.owned[intent.key].disposition == "created"
            else:
                # Somebody else's resource stands where ours was going to be:
                # the intent stays, nothing is claimed, the operator is told.
                assert intent.key in still_pending
                assert intent.key not in resolved.owned
        elif fact.directory is not True:
            # A directory carries no number, so the host has to SAY that it
            # is one: a path that is not a directory, and a host that did
            # not say what it is, are conflicts -- nothing is claimed, the
            # intent stays, and the operator is told.
            assert intent.key in still_pending
            assert intent.key not in resolved.owned
        else:
            # A directory that the host says is a directory: only a phase
            # that RAN TO THE END can attribute it. An interrupted phase
            # leaves it pending.
            assert (intent.key not in still_pending) is finished
            assert (intent.key in resolved.owned) == finished
    if still_pending:
        assert outcome.notes


@given(
    st.booleans(),  # the phase ran to the end
    st.booleans(),  # the fact could be looked at at all
    st.sampled_from(["present", "absent", "unknown"]),  # what the host holds NOW
    st.booleans(),  # a number was reserved for it
    st.booleans(),  # the identity on the host is the reserved one
    st.sampled_from([True, False, None]),  # what the host says it IS
)
@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
def test_only_an_observed_and_matching_resource_is_claimed(
    finished, has_fact, presence, reserved, matches, is_a_directory
):
    # EVERY COMBINATION of the questions the pending phase asks: did the
    # phase finish, could the host be looked at, what does the host hold --
    # THERE, GONE, or UNKNOWN -- did this apply reserve a number for it, and
    # is the number on the host the one it reserved.
    intent = Ownership(key="user", disposition="intended", uid=4242 if reserved else None)
    state = State(owned={}, pending=[intent], restore_required=[])
    facts = {}
    if has_fact:
        facts["user"] = Observation(
            presence=presence,
            uid=(4242 if matches else 9999) if presence == "present" else None,
            # A resource this apply reserved NO number for is a directory, and
            # only a directory can be the one this apply made -- so the host
            # has to SAY that it is one.
            directory=is_a_directory if presence == "present" and not reserved else None,
        )
    outcome = resolve_pending(state, facts, finished=finished)
    resolved = outcome.state
    claimed = intent.key in resolved.owned
    pending = intent.key in {resource.key for resource in resolved.pending}
    if not has_fact:
        assert not claimed and pending
    elif presence == "unknown":
        # UNKNOWN IS NEVER ABSENT: nobody could look, so nobody saw.
        assert not claimed and pending
    elif presence == "absent":
        assert not claimed and not pending
    elif reserved and matches:
        assert claimed and not pending
    elif reserved and not matches:
        assert not claimed and pending
    else:
        # A directory: only a phase that ran to the end can attribute it, and
        # only when the host SAYS it is a directory. A path that is not a
        # directory, and a host that did not say what it is, are conflicts:
        # nothing is claimed, the intent stays, the operator is told.
        if is_a_directory:
            assert claimed is finished
            assert pending is (not finished)
        else:
            assert not claimed and pending
    if pending:
        assert outcome.notes


# ---------------------------------------------------------------------------
# Rollback planning properties
# ---------------------------------------------------------------------------


@given(states(), rollback_facts())
@settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
def test_plan_rollback_never_deletes_adopted_resources(state, facts):
    state = state.model_copy(update={
        "owned": {**state.owned, "user": Ownership(key="user", disposition="adopted"),
                  "group": Ownership(key="group", disposition="adopted"),
                  "own-group": Ownership(key="own-group", disposition="adopted"),
                  "heavy-pool": Ownership(key="heavy-pool", disposition="adopted"),
                  "heavy-base": Ownership(key="heavy-base", disposition="adopted")},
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
    assert plan.account.remove_heavy_pool is False
    assert plan.account.remove_heavy_base is False
    assert plan.take_pool is False
    assert plan.pool_paths == ()


@given(states())
@settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
def test_plan_rollback_removes_what_this_tool_created(state):
    # The other side of the same coin: a resource this tool created IS the
    # tool's to remove, when the host still has it.
    state = state.model_copy(update={
        "owned": {"user": Ownership(key="user", disposition="created", uid=4242),
                  "group": Ownership(key="group", disposition="created", gid=4243),
                  "own-group": Ownership(key="own-group", disposition="created", gid=4244),
                  "heavy-pool": Ownership(key="heavy-pool", disposition="created",
                                          device=1, inode=101),
                  "heavy-base": Ownership(key="heavy-base", disposition="created",
                                          device=1, inode=100)},
        # An unfinished phase would make the resources UNRESOLVED, and an
        # unresolved resource is never removed.
        "pending": [],
        "linger": "no",
    })
    facts = RollbackFacts(
        has_record=True,
        agent_exists=True,
        agent_home="/home/agent",
        group_exists=True,
        own_group_exists=True,
        supplementary_groups=(),
        dev_supplementary_groups=(),
        group_gid={"agent-dev": 4243, "agent": 4244},
        agent_uid=4242,
        passwd_status="L",
        target_observation={},
        dump_present={},
        sudoers_observation=Observation("absent"),
        sudoers_content=None,
        pool_paths=("/var/lib/agent-account/heavy/pool/slot-0",),
        heavy_base=Observation("present", device=1, inode=100, directory=True),
        heavy_pool=Observation("present", device=1, inode=101, directory=True),
    )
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
    assert plan.account.remove_user is True
    assert plan.account.remove_group is True
    assert plan.account.remove_own_group is True
    assert plan.account.remove_heavy_pool is True
    assert plan.account.remove_heavy_base is True
    assert plan.take_pool is True
    assert plan.pool_paths == ("/var/lib/agent-account/heavy/pool/slot-0",)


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
