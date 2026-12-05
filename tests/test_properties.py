"""Property-based tests for ACL policy and pure state/ownership/rollback invariants.

These tests exercise pure functions only: no host mutation, no subprocesses,
no filesystem access beyond pytest temp paths used by normal test fixtures.
"""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agent_isolation.acl import AclEntry, bits_cover, mask_covers, parse_getfacl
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
        agent_uid=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=65535))),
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
        "owned": {**state.owned, "user": "adopted", "group": "adopted", "own-group": "adopted"},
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
