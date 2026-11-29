"""The REAL `ansible.posix.acl` against a stale grant on the developer's home.

The kernel test (`test_kernel_acl.py`) computes the grants with the production
code and writes them with its own `setfacl` helper — so it proves the DECLARATION
is right, but not that the module this tool actually runs does what the
declaration says. A change in the module's parameters, in the collection's
behaviour, or in the way `state: absent` is built, would leave the kernel test
green while the real `apply` stopped removing the old grant.

So this test runs the module itself, with the parameters the playbook builds from
the SAME declaration: the grant dicts come out of `calculate_grants`, and the
module is called with them. Nothing here re-implements the mapping — a change to
the declaration moves the test with it.

The scenario is the state an EARLIER version of this tool left behind: a
`user:agent:--x` grant on the developer's home, access and default. The claim
under test is that the declaration `state: absent` takes it back.

Without `ansible` or without the `ansible.posix` collection the test SKIPS with
the reason: the module's behaviour cannot be exercised, and a skip is not a
pass.
"""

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
    raise AssertionError("no user name resolves on this host")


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
    """
    return json.dumps(
        {
            "path": grant["path"],
            "entity": grant["entity"],
            "etype": grant["etype"],
            "default": bool(grant.get("default")),
            "recursive": bool(grant.get("recursive")),
            "follow": False,
            "recalculate_mask": "no_mask" if grant.get("preserve_mask") else "default",
            "state": grant.get("state", "present"),
        }
    )


class AnsibleAclTest(unittest.TestCase):
    """The real module, on a host an earlier version left open."""

    def test_the_module_removes_the_stale_grant_on_the_home(self):
        if shutil.which("ansible") is None:
            self.skipTest("no ansible on this host; the real module cannot be exercised")
        if not _collection_installed():
            self.skipTest("the ansible.posix collection is not installed")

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
            before = subprocess.run(
                ["getfacl", "--absolute-names", str(home)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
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
            )
            home_grants = [
                grant
                for grant in grants
                if grant["path"] == str(home) and grant.get("state") == "absent"
            ]
            self.assertTrue(home_grants, "the declaration removes the old entry on the home")

            with tempfile.TemporaryDirectory(prefix="aa-ansible-tmp-") as atmp:
                env = dict(os.environ)
                env["ANSIBLE_LOCAL_TEMP"] = atmp
                env["ANSIBLE_REMOTE_TEMP"] = atmp
                env["ANSIBLE_NOCOLOR"] = "1"
                env["ANSIBLE_DEPRECATION_WARNINGS"] = "False"
                for grant in home_grants:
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
                    self.assertEqual(
                        0,
                        result.returncode,
                        f"the module failed: {result.stdout}\n{result.stderr}",
                    )
                    answer = _last_json(result.stdout)
                    self.assertIsNotNone(answer, f"the module said nothing: {result.stdout}")
                    self.assertTrue(
                        answer.get("changed"),
                        f"the module did not remove the entry: {result.stdout}",
                    )

            after = subprocess.run(
                ["getfacl", "--absolute-names", str(home)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn(
                f"user:{entity}:",
                after,
                f"the stale grant is still on the home:\n{after}",
            )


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


if __name__ == "__main__":
    unittest.main()
