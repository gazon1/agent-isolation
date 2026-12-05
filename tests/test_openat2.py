"""The syscall number is per ABI — and the tool says so when it does not know it.

`openat2` is not 437 on every Linux, and a number that is wrong is not a
FAILED syscall: it is another syscall, with another ABI's arguments. So the
number is looked up for the architecture the tool runs on, and an ABI this
tool has no number for is refused.
"""

import sys

import pytest

from agent_isolation import openat2
from agent_isolation.errors import AgentAccountError
from support.builders import build_launcher


class TestTheSyscallNumber:
    """Where the number comes from, and what happens without one."""

    @pytest.mark.parametrize(
        'machine',
        (
            'x86_64',
            'i386',
            'i686',
            'aarch64',
            'arm',
            'riscv32',
            'riscv64',
            'loongarch64',
            'm68k',
            'xtensa',
        ),
    )
    def test_the_generic_number_is_the_number_on_these_abis(self, machine):
        """437 is the asm-generic number, and the architectures that take
        their syscall table from there use it — as does x86, whose own table
        agrees with it."""
        assert openat2.syscall_number(machine) == 437

    def test_mips_counts_from_the_base_of_its_own_table(self):
        """MIPS does not count from zero: the o32 table starts at 4000, the
        n32 table at 6000 and the n64 table at 5000 — and `uname` says
        "mips" for the two 32-bit ABIs alike, so the ABI has to be asked for."""
        assert openat2.syscall_number('mips', 'o32') == 4437
        assert openat2.syscall_number('mips', 'n32') == 6437
        assert openat2.syscall_number('mips64') == 5437

    def test_alpha_has_a_table_of_its_own(self):
        """Alpha counts from its own table, and `openat2` is not 437 there."""
        assert openat2.syscall_number('alpha') == 547

    def test_an_abi_the_tool_does_not_know_is_refused(self):
        """Not guessed at: a wrong number is another syscall."""
        with pytest.raises(openat2.UnsupportedArchitecture):
            openat2.syscall_number('sparc64')

    def test_a_mips_abi_the_tool_cannot_name_is_refused(self):
        """The machine name is not enough on MIPS: the two 32-bit tables
        differ, so the tool says so instead of picking one."""
        with pytest.raises(openat2.UnsupportedArchitecture):
            openat2.syscall_number('mips', '')

    def test_the_number_this_host_uses_is_a_number_the_kernel_knows(self):
        """The table is not a decoration: on THIS host the number the tool
        asks the kernel with resolves a name. A number that was wrong would
        answer something else entirely."""
        assert openat2.answer(sys.executable) == 0


class TestTheRefusal:
    """What the launcher does when the host is an ABI the tool cannot check."""

    def test_a_launch_on_an_abi_without_a_number_is_refused(self, tree, monkeypatch):
        """The refusal says what is wrong: the number is per ABI, and a
        number this tool does not know is not a failed syscall — it is
        another syscall. So the launch is refused rather than made with a
        number that may be something else entirely."""
        monkeypatch.setattr(openat2.platform, 'machine', lambda: 'sparc64')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            launcher.command(('make',))
        assert 'cannot be checked on this host' in str(refusal.value), refusal.value
        assert 'sparc64' in str(refusal.value), refusal.value
