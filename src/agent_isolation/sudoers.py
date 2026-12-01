"""The sudoers rule: checked before anything is written, installed by hand, and
taken back when the claim for it cannot be written.

One file, one rule, one protocol. It is here, apart from the coordinator that
orders it, because its guarantees are its own:

* a file this script did not write is never replaced AND never moved — the
  file at the path is either created onto a name that is free or left exactly as
  it is;
* the rule is VALIDATED before it lands where sudo reads it, and a dry run
  asks the same questions — only the writing is left out;
* the file that lands is the file this apply wrote — by IDENTITY, read from a
  descriptor, not from a name;
* the claim for it is written only after it is in place, and the installation
  is taken back when the claim cannot be written;
* the file at the path is READ through its parent directory, without following
  a link: a symlink, a FIFO and a file that cannot be read are all refused
  before anything is opened;
* an error AFTER the link is never a refusal that installed nothing: the name
  may hold the rule, and the journal has to say so.

The dependencies are the four it needs and no more: the path of the rule, the
rule itself, the runner that asks `visudo`, and the journal that owns the
record. Everything else is the operating system's own answer.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path
from typing import Protocol

from .errors import AgentAccountError, eprint
from .runner import Runner
from .sudoers_fs import (
    FileIdentity,
    device_and_inode,
    identity_of_descriptor,
    identity_of_entry,
    link_onto_a_free_name,
    read_the_file_at,
    remove_the_file_at,
    sync_the_directory,
)


class OwnershipRecorder(Protocol):
    """The journal's ownership record, as this protocol needs it.

    Three questions, and nothing else: what was recorded for the rule before
    this apply, how the claim is written, and how it is taken back.
    """

    def previous_sudoers(self) -> tuple[str, FileIdentity | None] | None: ...

    def record_sudoers(self, ownership: str, identity: FileIdentity | None) -> None: ...

    def restore_sudoers(self, previous: tuple[str, FileIdentity | None] | None) -> None: ...


class SudoersPromoter:
    """The rule, the file it lives in, and the protocol that promotes it.

    `check` asks everything that can REFUSE the rule, before the journal holds
    anything; `install` puts it in place and records who owns it. The two are
    called by the coordinator, in that order, and the order is the guarantee:
    a refusal after the baseline was recorded would leave a sticky "created"
    for an account this apply never created — and `rollback` believes the
    record.
    """

    def __init__(
        self,
        path: Path,
        rule: str,
        runner: Runner,
        journal: OwnershipRecorder,
        *,
        dry_run: bool = False,
    ):
        self.path = path
        self.rule = rule
        self.runner = runner
        self.journal = journal
        self.dry_run = dry_run
        # What the check found at the path: the identity of the file that is
        # there, or None when there is none. The install needs it — it tells a
        # file it has to create from a file it has to leave alone.
        self._destination: FileIdentity | None = None
        # The file is there, but nobody could read it: only a dry run gets that
        # far, because the rule this tool wrote is root's alone.
        self._unverified = False
        self._checked = False

    def check(self) -> str | None:
        """Everything that can REFUSE the sudoers rule, asked BEFORE the record.

        The rule is checked here, while the journal still holds nothing: a
        refusal after the baseline was recorded would leave a sticky "created"
        for an account this apply never created — and `rollback` believes the
        record. The check writes nothing but a temporary file, which it
        removes again.

        It asks the questions the install would ask: is the destination ours
        to write in, and does the rule parse. A dry run asks them too — only
        the writing is left out, so the plan is made of the same decisions the
        apply would make.

        It returns how the file is to be recorded: `created` when this tool
        wrote it, `adopted` when it was already there, `unverifiable` when a
        dry run cannot read the file that is there, and None when there is
        nothing to record (a dry run).

        The record itself is written by `install`, and only once the file is
        in place: a claim on a file that never landed is a claim `rollback`
        would act on.
        """
        path, rule = self.path, self.rule
        try:
            entry = read_the_file_at(path)
        except PermissionError as error:
            if not self.dry_run:
                raise AgentAccountError(f"cannot read {path}: {error}") from error
            # A dry run runs without root, and the rule this tool wrote is
            # root's alone: the file is THERE, but nobody can say what is in
            # it. The status says exactly that — it is not an adoption.
            self._unverified = True
            eprint(
                f"note: {path} cannot be read without root — its content was NOT verified; "
                "run this as root to have it checked"
            )
            self._the_rule_has_to_parse(path, rule)
            self._checked = True
            return "unverifiable"
        if entry is None:
            ownership = "created"
        else:
            current, identity = entry
            if current != rule:
                raise AgentAccountError(
                    f"{path} holds content this script did not write — inspect it, then remove it by hand"
                )
            self._destination = identity
            ownership = self._how_the_file_that_is_there_is_recorded(identity)
        self._the_rule_has_to_parse(path, rule)
        self._checked = True
        if self.dry_run:
            return None
        return ownership

    def _how_the_file_that_is_there_is_recorded(self, identity: FileIdentity) -> str:
        """How the file that is already at the path is to be recorded.

        One matching line is not proof: a file that ALSO holds other
        administrators' grants would lose them. It is ours only when it is
        exactly this one rule — and then it is ADOPTION, not authorship.

        A file THIS TOOL wrote is not adopted: the journal says so, and it says
        WHICH file — the identity of the file at the path is compared with the
        identity the journal recorded. A look-alike that took the place of ours
        is somebody else's file, and it is adopted.

        A record from before this tool kept an identity says "created" and
        names no file: the claim cannot be confirmed, and a rollback that
        cannot confirm it keeps the file.
        """
        previous = self.journal.previous_sudoers()
        if previous is None:
            return "adopted"
        ownership, recorded = previous
        if ownership != "created":
            return "adopted"
        if recorded is None:
            return "created"
        return "created" if recorded == identity else "adopted"

    def _the_rule_has_to_parse(self, path: Path, rule: str) -> None:
        """The rule has to PARSE before it lands where sudo reads it.

        The question is asked about a COPY of the very bytes that would be
        installed, and the copy is gone before this method returns. A dry run
        makes the copy in the system temp dir: it runs without root, and the
        directory the rule lives in is not writable then.

        The copy is removed BY ITS IDENTITY, never by its name: the name could
        have been taken over between the write and the removal, and a file of
        somebody else is not this tool's to remove. The identity is read
        through the descriptor the copy was written through, so no name can
        point the answer at another file.

        A copy that cannot be removed is REPORTED: a file of this tool's that
        nobody knows about is a file nobody takes care of.
        """
        directory = tempfile.gettempdir() if self.dry_run else str(path.parent)
        fd, tmp_name = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=directory)
        tmp = Path(tmp_name)
        # The descriptor is kept open — a COPY of it, taken INSIDE the try, so
        # that a copy that cannot be made (no descriptor left) still leaves the
        # original one to be closed here. The copy is what the identity of the
        # file is read from: it cannot be pointed at another file.
        keep = fd
        try:
            keep = os.dup(fd)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(rule + "\n")
            if self.runner.capture("visudo", "--check", "--file", str(tmp)).rc != 0:
                raise AgentAccountError(f"{path} does not parse")
        finally:
            self._remove_the_temporary_file(tmp, keep)
            with contextlib.suppress(OSError):
                os.close(keep)

    def _remove_the_temporary_file(self, tmp: Path, keep: int) -> None:
        """The temporary file is removed BY ITS IDENTITY — never by its name.

        The identity comes from the descriptor the file was written through,
        so it names the file this call created — and the removal moves it onto
        a name of its own before it removes it. A name that was taken over in
        the meantime holds a file of somebody else: it is left alone, and the
        operator is told the exact path of it.
        """
        try:
            identity = identity_of_descriptor(keep)
        except (OSError, AgentAccountError) as error:
            eprint(
                f"note: the temporary file {tmp} could not be removed — its identity could not "
                f"be read ({error}); remove it by hand"
            )
            return
        removal = remove_the_file_at(tmp, identity)
        if not removal.gone:
            eprint(f"note: the temporary file {tmp} could not be removed — {removal.detail}")
        elif removal.detail:
            eprint(f"note: {removal.detail}")

    def install(self, ownership: str | None) -> None:
        """One rule: the DEVELOPER may re-execute /usr/bin/env AS the agent.

        The account being sandboxed is the one that must hold no sudo right of its
        own. A file this script does not own is never replaced, and the new one is
        validated BEFORE it lands where sudo reads it.

        This one resource is NOT declared in the playbook: `template` would replace
        the target without asking who wrote it, and the path is shared.

        The file at the path is either CREATED or LEFT ALONE — never replaced.
        The check says which of the two it is, and the install does exactly that:

        * the path was free: the rule is linked onto it with the link that cannot
          replace, so a file that took the path in the meantime is refused, not
          overwritten;
        * the path was taken: the file there holds exactly this rule, and it is
          left exactly as it is — checked again, by identity and by content,
          before the claim is written for it.

        The refusals were already asked by `check`, before the baseline was
        recorded, and the bytes installed here are the very bytes that were
        validated: the same rule, written the same way. So the installation has
        no refusal of its own left, and the ownership is recorded only AFTER the
        file is in place — a claim on a file that never landed is a claim
        `rollback` would act on.

        The file and the claim are ONE operation: when the claim cannot be
        persisted, the installation is taken back, so the host and the record
        always agree about the file. See `_claim_the_file_at_the_path`.
        """
        path = self.path
        if ownership is not None and ownership not in ("created", "adopted", "unverifiable"):
            raise AgentAccountError(
                f"{path} was given an ownership it does not understand: {ownership!r}"
            )
        if ownership == "unverifiable" and not self.dry_run:
            raise AgentAccountError(f"{path} could not be verified — run this again as root")
        if self.dry_run:
            self._plan_the_rule()
            return
        if not self._checked:
            raise AgentAccountError(
                f"{path} was not checked before the rule was installed — run this again"
            )
        if self._destination is None:
            self._create_the_rule_file(ownership)
        else:
            self._keep_the_rule_file(ownership)

    def _plan_the_rule(self) -> None:
        """What the rule would do — under a dry run nothing is written.

        The plan says what was CHECKED and what was NOT, because a dry run is
        not a run: the rule parses — that was asked of `visudo` — but a file
        that could not be read was NOT read, so its content and its ownership
        are unconfirmed, and a real apply needs root to say anything about it.

        So the plan never says that the preconditions are met. It says which
        of them were asked.
        """
        path, rule = self.path, self.rule
        self.runner.plan(f"note: the rule for {path} parses — it was checked with visudo")
        if self._unverified:
            self.runner.plan(
                f"note: {path} is there, but it was NOT read — its content and its ownership "
                "were NOT verified; a real apply needs root to read it"
            )
        elif self._destination is None:
            self.runner.plan(
                f"note: there is no file at {path} — the rule would be created there, onto a name "
                f"that is free, and it would replace nothing: {rule}"
            )
        else:
            self.runner.plan(
                f"note: {path} holds exactly this rule — it would be left exactly as it is"
            )

    def _create_the_rule_file(self, ownership: str | None) -> None:
        """Put the rule where sudo reads it — onto a name that is FREE.

        The link is the one that cannot replace: it lands on a name that is
        free and FAILS on a name that is taken. So a file that appeared at the
        path after the check is never replaced — it is not this script's to
        replace — and the rule is simply not installed.

        A UNIQUE temporary file, in the target's own directory (so the link is
        made on one filesystem), created with mkstemp.

        The fixed `<target>.tmp` this used to use came with
        `unlink(missing_ok=True)`, which deleted a file of that name whether or not
        this script created it — an administrator's own file, or another run's. And
        two concurrent applies shared one path, so one could rename the other's
        half-written content into place. `mkstemp` is O_EXCL in effect: the name is
        ours because the kernel just made it.

        The mode is set on the DESCRIPTOR before anything is written, so the rule is
        never readable by anyone but root, not even between write and chmod. The
        temporary name carries a dot, and sudo ignores include-dir names containing
        a dot — so the file is not read while it waits for the link.
        """
        path, rule = self.path, self.rule
        fd, tmp_name = tempfile.mkstemp(
            prefix="." + path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        tmp = Path(tmp_name)
        # Whether the NAME may hold the file this apply wrote. It is set the
        # moment the link exists — and it is never cleared: a name that holds
        # the rule is not a refusal that installed nothing, and the caller
        # must not treat it as one.
        installed = False
        # A copy of the descriptor is kept open from the very beginning, so the
        # identity of the file this apply created is always readable — even
        # when the write itself fails — and no name can point the answer at
        # another file. The copy is taken INSIDE the try, so a copy that
        # cannot be made (no descriptor left) still leaves the original one to
        # be closed in the `finally` below.
        keep = fd
        try:
            keep = os.dup(fd)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                # The mode is set on the DESCRIPTOR before anything is
                # written, so the rule is never readable by anyone but root.
                os.fchmod(handle.fileno(), 0o440)
                handle.write(rule + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            # The identity of the file this apply wrote, read from the DESCRIPTOR
            # it wrote it through: the device and the inode of that very object.
            # A name can be pointed at another file at any moment, a descriptor
            # cannot, so this pair is what the file this apply is about to
            # install IS — and what a later take-back measures it against.
            written = device_and_inode(keep)
            if written is None:
                raise AgentAccountError(
                    f"the file {tmp} was written to could not be identified — run this again"
                )
            # The link that cannot replace: nothing about the file that is
            # already at the path is touched, and a name that is taken makes
            # the link fail instead of replacing it. The link does not follow a
            # symlink, and it checks what LANDED: only the file this apply
            # wrote may stay where sudo reads it.
            try:
                outcome = link_onto_a_free_name(tmp, path, written)
            except FileExistsError:
                raise AgentAccountError(
                    f"{path} was taken by somebody else after the rule was checked — the rule "
                    "was not installed, and the file that is there was not touched; look at it "
                    "before running this again"
                ) from None
            except OSError as error:
                raise AgentAccountError(
                    f"the rule was not installed: {path} could not be written ({error})"
                ) from error
            if outcome.state == "not_created":
                # The name does not hold the file this apply wrote: nothing is
                # installed, and the note says what is where.
                raise AgentAccountError(outcome.note)
            # The link EXISTS from here on: the name is there, whether or not
            # what landed could be verified. So the temporary file is not
            # removed in the `except` below — it may be the only copy of the
            # rule that is left.
            installed = True
            if outcome.state == "created_but_unverified":
                # The name MAY hold the file this apply wrote and it could not
                # be verified. It is taken back BY ITS IDENTITY, so a file of
                # somebody else is never touched; when it cannot be taken
                # back it stays, and the operator is told exactly where it is.
                removed, detail = self._take_the_installed_file_back(path, rule, keep)
                self._remove_the_source(tmp, keep)
                if not removed:
                    raise AgentAccountError(f"{outcome.note} — {detail}")
                raise AgentAccountError(
                    f"{outcome.note} — the file this apply wrote was taken back; "
                    "look at it before running this again"
                )
            if outcome.note:
                eprint(f"note: {outcome.note}")
            # The file IS installed. The claim is a fact NOW, and it is written
            # before the directory is synced: a crash — or a failing fsync —
            # between the two leaves the file and the claim consistent, and no
            # installed file that the journal does not know about.
            if ownership is not None:
                self._claim_the_file_at_the_path(path, rule, ownership, written, True, keep)
            # The link is durable only once the DIRECTORY entry is, too. A
            # failing sync fails the apply: the file is installed and the
            # journal knows it, and the operator has to hear that the change
            # may not survive a crash.
            problem = sync_the_directory(path.parent)
            if problem:
                raise OSError(problem)
        except BaseException:
            # Only the file this call created; never a path we merely guessed.
            # BEFORE the link there is no rule in place, so the temporary file
            # is removed — by its identity, so a name that was taken over in
            # between is somebody else's file, and it is left alone. AFTER the
            # link the name may hold the file this apply wrote: that is not a
            # refusal that installed nothing, and the journal says so. A
            # temporary file that cannot be removed is REPORTED.
            if not installed:
                self._remove_the_source(tmp, keep)
            raise
        finally:
            with contextlib.suppress(OSError):
                os.close(keep)

    def _remove_the_source(self, tmp: Path, keep: int) -> None:
        """The temporary file of this apply is removed BY ITS IDENTITY.

        The identity comes from the descriptor the file was written through,
        so it names the file this apply created — and the removal moves it
        onto a name of its own before it removes it. A name that was taken
        over in the meantime holds a file of somebody else: it is left alone,
        and the operator is told the exact path of it.
        """
        try:
            identity = identity_of_descriptor(keep)
        except (OSError, AgentAccountError) as error:
            eprint(
                f"note: the temporary file {tmp} could not be removed — its identity could "
                f"not be read ({error}); remove it by hand"
            )
            return
        removal = remove_the_file_at(tmp, identity)
        if not removal.gone:
            eprint(f"note: the temporary file {tmp} could not be removed — {removal.detail}")
        elif removal.detail:
            eprint(f"note: {removal.detail}")

    def _keep_the_rule_file(self, ownership: str | None) -> None:
        """The rule is already there, and it holds exactly this rule.

        Nothing is written: the file that was checked is the file that stays.
        It is checked AGAIN before the claim is written for it — by IDENTITY
        (the file that took the path in the meantime is not this script's)
        and by CONTENT (a file that holds something else is not this
        script's either). A file that is not this script's is refused and left
        alone: it is not this script's to replace.
        """
        path, rule = self.path, self.rule
        entry = read_the_file_at(path)
        if entry is None:
            raise AgentAccountError(
                f"{path} is gone — the rule was not installed; look at it before running this again"
            )
        _current, identity = entry
        if identity != self._destination:
            raise AgentAccountError(
                f"{path} is not the file that was checked — it was taken over after the rule "
                "was checked; the rule was not installed, and the file that is there was not "
                "touched; look at it before running this again"
            )
        if ownership is not None:
            self._claim_the_file_at_the_path(
                path, rule, ownership, self._destination.which, False, None
            )

    def _the_file_at_the_path_is(self, path: Path, claimed: tuple[int, int]) -> tuple[bool, str]:
        """Whether the file at the path is the one this apply wrote — and why not.

        A name that CANNOT be looked at is not that file: "I cannot see it" and
        "it is not there" are different facts, and only the second one is a
        reason to go on. So the answer is a refusal, never a guess — and the
        reason says which of the two it is.
        """
        try:
            there = identity_of_entry(path)
        except AgentAccountError as error:
            return False, f"it could not be looked at ({error})"
        if there == claimed:
            return True, ""
        return False, "it was taken over"

    def _claim_the_file_at_the_path(
        self,
        path: Path,
        rule: str,
        ownership: str,
        claimed: tuple[int, int],
        ours: bool,
        keep: int | None,
    ) -> None:
        """The claim of the file at the path — or the installation is undone.

        The file and the claim have to agree. A file nobody owns is a file a
        `rollback` keeps, and a claim on a file that is not there is a claim
        `rollback` would act on. The claim is written AFTER the file is in
        place — a claim on a file that never landed is worse than no claim —
        so the two can only disagree for one reason: the record itself could
        not be persisted.

        EVERYTHING that can refuse after the installation is inside ONE try,
        and the try has ONE compensation. A refusal before the claim was
        written has nothing to take back in the journal; a refusal after it
        has the claim to take back. Either way the end is one of two clear
        states:

        * the file is gone and the journal says what it said before — the
          host is what it was;
        * the file is still there and the operator is told exactly where it
          is and why it could not be removed — and the journal does not claim
          it, so `rollback` does not act on a file nobody can confirm.

        `ours` says which of the two it is: a file that was there BEFORE this
        apply is not this script's to remove, whatever the record says about
        it. So nothing is taken back for it — only the claim is.

        The claim itself is checked on both sides. Before it is written, the
        file at the path is compared with the identity it must have — the
        claim says "the file at this path is this script's", and it must not
        say that about somebody else's file. And after it is written, the same
        comparison is made again: a claim that has become untrue is taken
        back, because a claim `rollback` believes is worse than no claim.
        """
        previous = self.journal.previous_sudoers()
        written = False
        try:
            is_ours, why = self._the_file_at_the_path_is(path, claimed)
            if not is_ours:
                raise self._the_claim_is_refused(
                    path, why, ours, "while the claim for it was being written"
                )
            # The identity of the file this apply WROTE, read from the descriptor
            # the rule was written through: no name can point the answer at
            # another file. It is recorded for a file this apply CREATED — a
            # file this apply only found is not this tool's file, and a
            # look-alike must never become the file the record is about.
            identity = identity_of_descriptor(keep) if ours and keep is not None else None
            self.journal.record_sudoers(ownership, identity)
            written = True
            # The claim is written, and it says that the file at this path is
            # this script's. It has to STILL be true: a claim that is not true
            # is worse than no claim, because `rollback` believes it.
            is_ours, why = self._the_file_at_the_path_is(path, claimed)
            if not is_ours:
                raise self._the_claim_is_refused(
                    path, why, ours, "after the claim for it was written"
                )
        except BaseException as error:
            left = self._undo_the_claim(path, rule, previous, written, ours, keep)
            if left is None:
                raise
            raise AgentAccountError(f"{error} — {left}") from error

    def _undo_the_claim(
        self,
        path: Path,
        rule: str,
        previous: tuple[str, FileIdentity | None] | None,
        written: bool,
        ours: bool,
        keep: int | None,
    ) -> str | None:
        """Take the claim back, and the file with it — or say what is left.

        The claim is taken back FIRST: a journal that does not claim the file
        is a state the next apply can work with, and a journal that claims a
        file nobody can confirm is a state `rollback` would act on.

        Then the file this apply installed is taken back. When it can be, the
        host is what it was. When it cannot, the file stays — and the operator
        is told exactly where it is and why it is still there.

        None when everything was undone: the refusal that led here is then the
        whole story, and it is raised as it is.
        """
        problems = []
        if written:
            try:
                self.journal.restore_sudoers(previous)
            except BaseException as failure:
                problems.append(f"the claim for {path} could not be taken back ({failure})")
        if ours and keep is not None:
            removed, detail = self._take_the_installed_file_back(path, rule, keep)
            if not removed:
                problems.append(detail)
        if not problems:
            return None
        return "; ".join(problems)

    def _take_the_installed_file_back(
        self, path: Path, rule: str, keep: int
    ) -> tuple[bool, str]:
        """Take the installed file back — when the claim for it cannot be written.

        WHAT this apply installed is decided by the DESCRIPTOR it wrote the rule
        through (`keep`), not by any name: the identity is read from that
        descriptor, so nothing that happens to the name of the file can change
        the answer. It is the WHOLE identity — device, inode, change time,
        size and digest — because a file whose mode was changed under the tool
        is a file somebody else has touched, and it is not this apply's to
        remove.

        The file at the path is MOVED onto a name of its own first — a name
        inside a directory this tool made for itself, so the move replaces
        nothing and nobody else can write there. Only there is the file looked
        at and removed: the move is atomic, so the file that is inspected is
        the file that was at the path, and the removal happens on a name nobody
        else holds.

        A file that is not this apply's is NOT removed: it is put back where it
        was, under a link of its own name, so it cannot overwrite a file that
        appeared there in the meantime.

        Returns whether the file this apply installed is gone, and what is left
        of it in words.
        """
        try:
            installed = identity_of_descriptor(keep)
        except (OSError, AgentAccountError):
            return False, (
                f"the identity of the file this apply installed could not be read "
                f"— remove {path} by hand"
            )
        # The file is moved onto a name of its own and only there it is looked
        # at: by identity — the file this apply wrote — and by content, because
        # a file that was changed under the tool keeps its inode and its name.
        removal = remove_the_file_at(path, installed, rule)
        if removal.gone:
            return True, removal.detail
        if removal.reason == "replaced":
            return False, (
                f"the file at {path} is not the one this apply installed — it was taken over; "
                f"it was not removed — look at {path} by hand"
            )
        if removal.reason in ("swapped", "changed"):
            if removal.detail:
                return False, (
                    f"the file at {path} is not what this apply wrote{removal.detail}"
                )
            return False, (
                f"the file at {path} is not what this apply wrote (it is another file, not the one "
                "this apply installed); it was put back where it was — look at it before running "
                "this again"
            )
        return False, f"the file this apply installed was not removed — {removal.detail}"

    def _the_claim_is_refused(self, path: Path, why: str, ours: bool, when: str) -> AgentAccountError:
        """The refusal of a claim that cannot be written for the file at the path.

        The file that is there is not this script's: it is left exactly as it
        is — it is not this script's to replace, and not this script's to move
        either. What happens to the installation is the compensation's work.
        """
        if ours:
            return AgentAccountError(
                f"{path} does not hold the file this apply wrote — {why} {when}"
            )
        return AgentAccountError(
            f"{path} is not the file the claim would be written for — {why} {when}"
        )
