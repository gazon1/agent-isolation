"""The REAL `ansible.posix.acl` against the grants this tool declares.

The kernel test (`test_kernel_acl.py`) computes the grants with the production
code and writes them with its own `setfacl` helper — so it proves the DECLARATION
is right, but not that the module this tool actually runs does what the
declaration says. A change in the module's parameters, in the collection's
behaviour, or in the way `state: absent` is built, would leave the kernel test
green while the real `apply` stopped removing the old grant — or stopped writing
the new one.

So this test runs the module itself, with the parameters the playbook builds from
the SAME declaration: the grant dicts come out of `calculate_grants`, and the
module is called with them. Nothing here re-implements the mapping — a change to
the declaration moves the test with it.

The scenarios are the two the playbook really has: a `state: absent` that takes
back the traverse grant an EARLIER version of this tool left on the developer's
home, and a positive `rX` grant on a shared toolchain, access and default.

Without `ansible` or without the `ansible.posix` collection the test SKIPS with
the reason: the module's behaviour cannot be exercised, and a skip is not a
pass.
"""

import grp
import json
import os
import pathlib
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

import agent_isolation.acl as acl_module  # noqa: E402
import agent_isolation.config as config_module  # noqa: E402


def _collection_installed() -> bool:
    """Is the `ansible.posix` collection where ansible will look for it?"""
    if shutil.which("ansible-galaxy") is None:
        return False
    result = subprocess.run(
        ["ansible-galaxy", "collection", "list"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    return "ansible.posix" in (result.stdout + result.stderr)


def _entity_name() -> str:
    """A user name the host can resolve — the module resolves it too.

    The production default is `agent`. When the host has no such account the
    test falls back to the account that is running it: the question here is
    what the module does with a NAMED entity, not which name it is.
    """
    for name in ("agent", pwd.getpwuid(os.getuid()).pw_name):
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        return name
    return pwd.getpwuid(os.getuid()).pw_name


def _another_user() -> str:
    """A user name that is NOT the one the grant is written for.

    The unrelated entry needs an owner of its own: it stands for somebody
    else's rights, and it must not be the account the module writes for.
    """
    for name in ("nobody", "daemon", "bin"):
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        if name != _entity_name():
            return name
    return _entity_name()


def _traversable(entity: str):
    """Whether the entity walks through a directory on the host's own.

    The production question, asked of the real filesystem: the entity is
    neither the owner nor in the owning group of these directories, so the
    world's bit is what decides — and the scenarios close the world out where
    the intermediate has to carry a traverse grant of ours.
    """
    account = pwd.getpwnam(entity)
    groups = sorted(
        {grp.getgrgid(gid).gr_name for gid in os.getgrouplist(entity, account.pw_gid)}
    )

    def traversable(path):
        status = path.stat()
        facts = acl_module.PathFacts(
            path=str(path),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=grp.getgrgid(status.st_gid).gr_name,
            entries=tuple(acl_module.parse_getfacl(_getfacl(path))),
        )
        return acl_module.traverses_without_ours(facts, account.pw_uid, groups)

    return traversable


def _module_args(grant: dict[str, object]) -> str:
    """The playbook's parameters, as the module is called with them.

    `ansible.posix.acl` builds `setfacl -x <etype>:<entity>` for `state:
    absent` — the permissions are not part of a removal — and `follow: false`
    is `--physical`, so a symlink in the way is an error rather than a target
    to write through.

    The parameters go over as JSON: the ad-hoc `-a` form splits `k=v` pairs
    on WHITESPACE, so a comma-joined string arrives as one value — `path`
    would end up holding `"<path>,entity=..."`, and the module would answer
    "Path not found" about a path that does exist.

    `permissions` is present only for a grant that HAS them: the module refuses
    `permissions` together with `state: absent` ("'permissions' MUST NOT be set
    when 'state=absent'"), which is why the playbook omits them there.
    """
    state = grant.get("state", "present")
    args = {
        "path": grant["path"],
        "entity": grant["entity"],
        "etype": grant["etype"],
        "default": bool(grant.get("default")),
        "recursive": bool(grant.get("recursive")),
        "follow": False,
        "recalculate_mask": "no_mask" if grant.get("preserve_mask") else "default",
        "state": state,
    }
    if state != "absent" and grant.get("permissions"):
        args["permissions"] = grant["permissions"]
    return json.dumps(args)


def _run_module(grant: dict[str, object]) -> tuple[subprocess.CompletedProcess, dict | None]:
    """Run the real module on one declared grant, and answer with its JSON."""
    with tempfile.TemporaryDirectory(prefix="aa-ansible-tmp-") as atmp:
        env = dict(os.environ)
        env["ANSIBLE_LOCAL_TEMP"] = atmp
        env["ANSIBLE_REMOTE_TEMP"] = atmp
        env["ANSIBLE_NOCOLOR"] = "1"
        env["ANSIBLE_DEPRECATION_WARNINGS"] = "False"
        result = subprocess.run(
            [
                "ansible",
                "localhost",
                "-c",
                "local",
                "-i",
                "localhost,",
                "-m",
                "ansible.posix.acl",
                "-a",
                _module_args(grant),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
    return result, _last_json(result.stdout)


def _last_json(text: str) -> dict | None:
    """The module's own answer: the JSON object the ad-hoc call prints."""
    start = text.find("{")
    if start < 0:
        return None
    try:
        answer, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError:
        return None
    return answer if isinstance(answer, dict) else None


def _getfacl(path: pathlib.Path) -> str:
    return subprocess.run(
        ["getfacl", "--absolute-names", str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


#: The playbook the tool really runs.
PLAYBOOK = REPO_ROOT / "src" / "agent_isolation" / "ansible" / "agent-account.yml"


def _acl_task() -> dict:
    """The ACL task of the PRODUCTION playbook, as Ansible reads it.

    The task is TAKEN from the file, not re-typed here: the other tests in
    this file call the module with parameters this file builds by hand, so
    they prove what the module does — not what the playbook asks it to do.
    """
    import yaml

    plays = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))
    for play in plays:
        for task in play.get("tasks") or []:
            if "ansible.posix.acl" in task:
                return task
    raise AssertionError(f"{PLAYBOOK} declares no ACL task")


def _run_production_task(task: dict, grants: list) -> subprocess.CompletedProcess:
    """RUN the production task, over the grants the tool declares.

    The task is played exactly as the playbook plays it — same module, same
    parameters, same loop — so a `follow` that came back as `true`, a
    `recalculate_mask` that ignored `preserve_mask`, or a `state` that was
    not passed on would leave the ACLs on the disk different.
    """
    import yaml

    play = {
        "hosts": "localhost",
        "connection": "local",
        "gather_facts": False,
        "vars": {"agent_user_exists": True, "agent_acl_grants": grants},
        "tasks": [task],
    }
    with tempfile.TemporaryDirectory(prefix="aa-ansible-task-") as td:
        path = pathlib.Path(td) / "play.yml"
        path.write_text(yaml.safe_dump([play], sort_keys=False), encoding="utf-8")
        env = dict(os.environ)
        env["ANSIBLE_LOCAL_TEMP"] = td
        env["ANSIBLE_REMOTE_TEMP"] = td
        env["ANSIBLE_NOCOLOR"] = "1"
        env["ANSIBLE_DEPRECATION_WARNINGS"] = "False"
        return subprocess.run(
            ["ansible-playbook", "-i", "localhost,", "-c", "local", str(path)],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )



class AnsibleAclTest(unittest.TestCase):
    """The real module, on a host an earlier version left open."""

    def _skip_without_the_module(self) -> None:
        if shutil.which("ansible") is None:
            self.skipTest("no ansible on this host; the real module cannot be exercised")
        if not _collection_installed():
            self.skipTest("the ansible.posix collection is not installed")

    def test_the_module_removes_the_stale_grant_on_the_home(self):
        self._skip_without_the_module()

        entity = _entity_name()
        with tempfile.TemporaryDirectory(prefix="aa-ansible-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            # The stale grant: what an earlier version of this tool wrote on the
            # developer's home, access and default.
            for flag in ([], ["-d"]):
                subprocess.run(
                    ["setfacl", *flag, "-m", f"u:{entity}:--x", str(home)],
                    check=True,
                )
            before = _getfacl(home)
            self.assertIn(f"user:{entity}:--x", before, "the scenario starts from a stale grant")

            cfg = config_module.Config(
                dev_name="devel",
                dev_home=home,
                agent_user=entity,
                agent_group="agent-dev",
                shared_root=root / "shared",
            )
            grants = acl_module.calculate_grants(
                cfg,
                common_dirs={},
                covered=lambda path, needed, default: False,
                traversable=_traversable(entity),
            )
            home_grants = [
                grant
                for grant in grants
                if grant["path"] == str(home) and grant.get("state") == "absent"
            ]
            self.assertTrue(home_grants, "the declaration removes the old entry on the home")

            for grant in home_grants:
                result, answer = _run_module(grant)
                self.assertEqual(
                    0,
                    result.returncode,
                    f"the module failed: {result.stdout}\n{result.stderr}",
                )
                self.assertIsNotNone(answer, f"the module said nothing: {result.stdout}")
                self.assertTrue(
                    answer.get("changed"),
                    f"the module did not remove the entry: {result.stdout}",
                )

            after = _getfacl(home)
            self.assertNotIn(
                f"user:{entity}:",
                after,
                f"the stale grant is still on the home:\n{after}",
            )

    def test_the_module_writes_the_declared_grant_on_a_shared_toolchain(self):
        """The other half of the playbook: the grant that is WRITTEN.

        The kernel test applies the declaration with its own `setfacl` helper, so
        a change in the module's parameters — `recalculate_mask`, the recursive
        flag, the default entry — would leave it green while the real `apply`
        wrote something else. Here the module writes the declaration, and the
        ACL it leaves behind is the one the declaration promised: `rX` on the
        toolchain and its contents, and a default entry so what the agent
        creates next is the same.
        """
        self._skip_without_the_module()

        entity = _entity_name()
        with tempfile.TemporaryDirectory(prefix="aa-ansible-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            shared = root / "shared"
            toolchain = shared / "mise"
            (toolchain / "bin").mkdir(parents=True)
            tool = toolchain / "bin" / "tool"
            tool.write_text("#!/bin/sh\n", encoding="utf-8")
            tool.chmod(0o755)
            runtime = toolchain / "bin" / "tool.ini"
            runtime.write_text("[settings]\n", encoding="utf-8")
            runtime.chmod(0o644)

            cfg = config_module.Config(
                dev_name="devel",
                dev_home=home,
                agent_user=entity,
                agent_group="agent-dev",
                shared_root=shared,
                sdk_dir_spec=None,
                toolchain_specs=("mise",),
            )
            grants = acl_module.calculate_grants(
                cfg,
                common_dirs={},
                covered=lambda path, needed, default: False,
                traversable=_traversable(entity),
            )
            # Only the LEAF: the intermediate directories are the temp root's
            # ancestors, and the real module would write an ACL on them.
            leaf_grants = [grant for grant in grants if grant["path"] == str(toolchain)]
            self.assertEqual(2, len(leaf_grants), "the leaf carries an access and a default entry")

            for grant in leaf_grants:
                result, answer = _run_module(grant)
                self.assertEqual(
                    0,
                    result.returncode,
                    f"the module failed: {result.stdout}\n{result.stderr}",
                )
                self.assertIsNotNone(answer, f"the module said nothing: {result.stdout}")
                self.assertTrue(
                    answer.get("changed"),
                    f"the module did not write the entry: {result.stdout}",
                )

            after = _getfacl(toolchain)
            self.assertIn(f"user:{entity}:r-x", after, f"the grant is not on the toolchain:\n{after}")
            self.assertIn(
                f"default:user:{entity}:r-x",
                after,
                f"the default entry is not on the toolchain:\n{after}",
            )
            # The recursive grant reaches the contents: `X` is chmod's "execute
            # if it is a directory or already executable" — so the binary is
            # executable for the agent, and the plain runtime file is readable.
            self.assertIn(f"user:{entity}:r-x", _getfacl(toolchain / "bin"), "the directory is not executable")
            self.assertIn(f"user:{entity}:r-x", _getfacl(tool), "the binary is not executable")
            self.assertIn(f"user:{entity}:r--", _getfacl(runtime), "the runtime file is not readable")

    def test_the_module_writes_the_intermediate_grant_without_widening_the_mask(self):
        """The intermediate directories get `--x`, and they are written with
        `preserve_mask` — the mask must not grow, or an unrelated named entry
        gets the bits the mask used to cap.

        The kernel test translates the declaration with its OWN `setfacl`
        helper, so it cannot catch a change in the module's PARAMETERS: a
        `recalculate_mask` that came back as `default` would grow the mask and
        widen the unrelated entry, while the kernel test stayed green. Here the
        real module writes the declaration, and the ACL it leaves behind is
        the one the declaration promised.
        """
        self._skip_without_the_module()

        entity = _entity_name()
        other = _another_user()
        with tempfile.TemporaryDirectory(prefix="aa-ansible-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            shared = root / "shared"
            middle = shared / "mid"
            toolchain = middle / "toolchain"
            (toolchain / "bin").mkdir(parents=True)
            tool = toolchain / "bin" / "tool"
            tool.write_text("#!/bin/sh\n", encoding="utf-8")
            tool.chmod(0o755)
            # The unrelated entry the mask caps: `user:<other>:rwx` under
            # `mask::r-x` is effectively `r-x`, and it has to STAY that way.
            subprocess.run(
                ["setfacl", "-m", f"u:{other}:rwx", "-m", "m::r-x", "-m", "o::---", str(middle)],
                check=True,
            )
            before = _getfacl(middle)
            self.assertIn(f"user:{other}:rwx", before, "the scenario starts with the unrelated entry")
            self.assertIn("mask::r-x", before, "the scenario starts with a mask that covers `--x`")

            cfg = config_module.Config(
                dev_name="devel",
                dev_home=home,
                agent_user=entity,
                agent_group="agent-dev",
                shared_root=shared,
                sdk_dir_spec=None,
                toolchain_specs=("mid/toolchain",),
            )

            def covered(path, needed, default):
                """The production question: does the mask already cover us?"""
                entries = acl_module.parse_getfacl(_getfacl(path))
                return acl_module.mask_covers(entries, needed, path.is_dir(), default=default)

            grants = acl_module.calculate_grants(
                cfg,
                common_dirs={},
                covered=covered,
                traversable=_traversable(entity),
            )
            intermediate = [
                grant
                for grant in grants
                if grant["path"] == str(middle) and grant.get("permissions") == "--x"
            ]
            self.assertEqual(1, len(intermediate), "the intermediate directory carries one `--x` grant")
            grant = intermediate[0]
            self.assertTrue(
                grant.get("preserve_mask"),
                "the mask already covers `--x`, so the grant must not grow it",
            )

            result, answer = _run_module(grant)
            self.assertEqual(
                0,
                result.returncode,
                f"the module failed: {result.stdout}\n{result.stderr}",
            )
            self.assertIsNotNone(answer, f"the module said nothing: {result.stdout}")
            self.assertTrue(answer.get("changed"), f"the module did not write the entry: {result.stdout}")

            after = _getfacl(middle)
            self.assertIn(f"user:{entity}:--x", after, f"the traverse grant is missing:\n{after}")
            self.assertIn("mask::r-x", after, f"the mask was widened:\n{after}")
            self.assertIn(
                f"user:{other}:rwx\t#effective:r-x",
                after,
                f"the unrelated entry was widened:\n{after}",
            )


    def test_the_production_task_writes_and_removes_what_the_declaration_says(self):
        """The task the PLAYBOOK runs, on the grants the tool declares.

        The other tests here call the module with parameters this file builds
        by hand, so they prove what the module does — not what the playbook
        asks it to do. A `follow` that came back as `true`, a
        `recalculate_mask` that ignored `preserve_mask`, a `state` that was
        not passed on, or a `default`/`recursive` that were swapped would
        leave the host different while this file stayed green.

        So the task is taken from the production playbook and RUN: the stale
        grant on the home is taken back, the toolchain gets its `rX` grant
        (access and default, recursively), and the intermediate keeps the
        mask that caps an unrelated entry.
        """
        self._skip_without_the_module()

        entity = _entity_name()
        other = _another_user()
        with tempfile.TemporaryDirectory(prefix="aa-ansible-") as td:
            root = pathlib.Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            shared = root / "shared"
            middle = shared / "mid"
            toolchain = middle / "toolchain"
            (toolchain / "bin").mkdir(parents=True)
            tool = toolchain / "bin" / "tool"
            tool.write_text("#!/bin/sh\n", encoding="utf-8")
            tool.chmod(0o755)
            # The stale grant an earlier version of this tool left on the home.
            for flag in ([], ["-d"]):
                subprocess.run(
                    ["setfacl", *flag, "-m", f"u:{entity}:--x", str(home)],
                    check=True,
                )
            # The unrelated entry the mask caps.
            subprocess.run(
                ["setfacl", "-m", f"u:{other}:rwx", "-m", "m::r-x", "-m", "o::---", str(middle)],
                check=True,
            )

            cfg = config_module.Config(
                dev_name="devel",
                dev_home=home,
                agent_user=entity,
                agent_group="agent-dev",
                shared_root=shared,
                sdk_dir_spec=None,
                toolchain_specs=("mid/toolchain",),
            )

            def covered(path, needed, default):
                """The production question, answered for this scenario: the mask
                on the intermediate ALREADY covers the traverse grant."""
                return path == middle and needed == "--x" and not default

            grants = acl_module.calculate_grants(
                cfg,
                common_dirs={},
                covered=covered,
                traversable=_traversable(entity),
            )
            home_grants = [
                grant
                for grant in grants
                if grant["path"] == str(home) and grant.get("state") == "absent"
            ]
            leaf_grants = [grant for grant in grants if grant["path"] == str(toolchain)]
            mid_grants = [
                grant
                for grant in grants
                if grant["path"] == str(middle) and grant.get("permissions") == "--x"
            ]
            self.assertTrue(home_grants, "the declaration takes the old entry on the home back")
            self.assertEqual(2, len(leaf_grants), "the leaf carries an access and a default entry")
            self.assertEqual(1, len(mid_grants), "the intermediate directory carries one `--x` grant")
            self.assertTrue(
                mid_grants[0].get("preserve_mask"),
                "the mask already covers `--x`, so the grant must not grow it",
            )

            task = _acl_task()
            # `follow: false` is the one parameter the scenarios above cannot
            # observe — every declared path is already the RESOLVED one, so the
            # module would write the same ACL either way. It is what keeps a
            # symlink swapped in from being written THROUGH, so it is pinned.
            self.assertIs(
                False,
                task["ansible.posix.acl"]["follow"],
                "the task must not follow a symlink it was given",
            )

            result = _run_production_task(
                task, [*home_grants, *leaf_grants, *mid_grants]
            )
            self.assertEqual(
                0,
                result.returncode,
                f"the production task failed:\n{result.stdout}\n{result.stderr}",
            )

            after_home = _getfacl(home)
            self.assertNotIn(
                f"user:{entity}:",
                after_home,
                f"the stale grant is still on the home:\n{after_home}",
            )
            after_toolchain = _getfacl(toolchain)
            self.assertIn(
                f"user:{entity}:r-x",
                after_toolchain,
                f"the grant is not on the toolchain:\n{after_toolchain}",
            )
            self.assertIn(
                f"default:user:{entity}:r-x",
                after_toolchain,
                f"the default entry is not on the toolchain:\n{after_toolchain}",
            )
            after_middle = _getfacl(middle)
            self.assertIn(
                f"user:{entity}:--x",
                after_middle,
                f"the traverse grant is missing:\n{after_middle}",
            )
            self.assertIn("mask::r-x", after_middle, f"the mask was widened:\n{after_middle}")
            self.assertIn(
                f"user:{other}:rwx\t#effective:r-x",
                after_middle,
                f"the unrelated entry was widened:\n{after_middle}",
            )


if __name__ == "__main__":
    unittest.main()
