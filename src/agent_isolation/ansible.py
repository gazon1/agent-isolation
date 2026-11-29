"""The declarative half: one playbook, one variables file, one plan.

`check` is `--check --diff`, which is what `--dry-run` means here: Ansible makes no
change and prints the before/after of every resource it WOULD touch.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path

from .config import Config
from .errors import SELF_NAME, AgentAccountError, eprint
from .runner import Runner, trusted_tmp_parent

#: The one playbook. Its path is derived from THIS file, so it travels with the
#: installed package and is never named by the caller.
PLAYBOOK = Path(__file__).resolve().parent / "ansible" / "agent-account.yml"


class Ansible:
    """The declarative half: one playbook, one variables file, one plan.

    `check` is `--check --diff`, which is what `--dry-run` means here: Ansible
    makes no change and prints the before/after of every resource it WOULD touch.
    """

    def __init__(self, cfg: Config, runner: Runner):
        self.cfg = cfg
        self.runner = runner
        #: Generated configs, removed once the playbook has returned.
        self._configs: list[Path] = []
        #: Generated temp dirs, removed once the playbook has returned.
        self._tempdirs: list[Path] = []

    def _trusted_tempdir(self) -> Path:
        tempdir = Path(tempfile.mkdtemp(prefix="agent-account-ansible-", dir=trusted_tmp_parent()))
        os.chmod(tempdir, 0o700)
        self._tempdirs.append(tempdir)
        return tempdir

    def _environment(self) -> dict[str, str]:
        """The environment the privileged playbook runs in: built, not inherited.

        Measured: with an `ansible.cfg` in the current directory setting
        `library = ./plugins`, `ansible-playbook` loaded a module from it and ran
        that module's code. The cwd is inherited by `subprocess.run`, and Ansible's
        config search includes `ANSIBLE_CONFIG`, `./ansible.cfg`, `~/.ansible.cfg`
        and `/etc/ansible/ansible.cfg` — two of those can be the caller's.

        The caller's environment is already sanitized by Runner; we still drop any
        ANSIBLE_* keys, then set only the variables this installation owns. Temp
        dirs are created by us with safe permissions and removed in run().
        """
        env = {k: v for k, v in self.runner.env.items() if not k.startswith("ANSIBLE_")}
        # NOT LC_ALL=C, which every other subprocess here wants: Ansible refuses to
        # start without a UTF-8 locale ("Detected None"). The playbook parses no
        # localized tool output, so the one setting cannot make it misread anything.
        env.pop("LC_ALL", None)
        env["LANG"] = env.get("LANG") if (env.get("LANG") or "").upper().endswith(("UTF-8", "UTF8")) else "C.UTF-8"
        env["LC_ALL"] = env["LANG"]
        tempdir = self._trusted_tempdir()
        env["ANSIBLE_LOCAL_TEMP"] = str(tempdir)
        env["ANSIBLE_REMOTE_TEMP"] = str(tempdir)
        env["TMPDIR"] = str(tempdir)
        env["ANSIBLE_CONFIG"] = str(self._config_file(tempdir))
        if self.cfg.ansible_collections_path:
            env["ANSIBLE_COLLECTIONS_PATH"] = self.cfg.ansible_collections_path
        return env

    def _config_file(self, tempdir: Path) -> Path:
        """A root-only `ansible.cfg` holding the installation's plugin paths.

        Written inside the trusted temp directory so the directory entry cannot be
        replaced through an inherited/caller-controlled TMPDIR.
        """
        fd, name = tempfile.mkstemp(prefix="ansible-", suffix=".cfg", dir=tempdir)
        path = Path(name)
        self._configs.append(path)
        collections = self.cfg.ansible_collections_path
        lines = [
            "[defaults]",
            # No library or plugin path is derived from anything but the install.
            "action_warnings = False",
            f"collections_path = {collections}" if collections else "",
            # Ansible must not read a config from the caller's HOME either.
            "remote_tmp = $HOME/.ansible/tmp",
        ]
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(line for line in lines if line) + "\n")
        return path

    def run(self, variables: Mapping[str, object], check: bool = False) -> None:
        argv = [
            str(self.cfg.ansible_playbook),
            str(PLAYBOOK),
            "-i",
            "localhost,",
        ]
        if check:
            argv += ["--check", "--diff"]
        vars_path: str | None = None
        result: subprocess.CompletedProcess[bytes] | None = None
        run_error: BaseException | None = None
        try:
            env = self._environment()
            tempdir = Path(env["ANSIBLE_LOCAL_TEMP"])
            with tempfile.NamedTemporaryFile(
                "w", prefix="vars-", suffix=".json", delete=False, encoding="utf-8", dir=tempdir
            ) as handle:
                vars_path = handle.name
                json.dump(variables, handle, indent=2, sort_keys=True)
            os.chmod(vars_path, 0o600)
            argv += ["-e", f"@{vars_path}"]
            # `cwd` is explicit: Ansible's config search includes `./ansible.cfg`,
            # so inheriting the caller's directory is itself the vulnerability.
            result = subprocess.run(argv, env=env, cwd=env["ANSIBLE_LOCAL_TEMP"], check=False)
        except BaseException as error:
            run_error = error
        finally:
            cleanup_errors: list[str] = []
            if vars_path is not None:
                try:
                    os.unlink(vars_path)
                except OSError as error:
                    cleanup_errors.append(f"{vars_path}: {error}")
            for path in self._configs:
                try:
                    os.unlink(path)
                except OSError as error:
                    cleanup_errors.append(f"{path}: {error}")
            self._configs.clear()
            for path in self._tempdirs:
                try:
                    shutil.rmtree(path)
                except OSError as error:
                    cleanup_errors.append(f"{path}: {error}")
            self._tempdirs.clear()
        if run_error is not None:
            if cleanup_errors:
                eprint(f"{SELF_NAME}: warning: could not remove temporary files: {'; '.join(cleanup_errors)}")
            raise run_error
        if cleanup_errors:
            eprint(f"{SELF_NAME}: warning: could not remove temporary files: {'; '.join(cleanup_errors)}")
        if result is not None and result.returncode != 0:
            raise AgentAccountError(f"the playbook failed ({result.returncode}): {' '.join(shlex.quote(a) for a in argv)}")
