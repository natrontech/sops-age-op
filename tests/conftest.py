"""End-to-end harness: the real CLI, real sops and age, and a fake 1Password CLI.

Every external command the CLI starts goes through a spy that records its
argv and whether an age secret key is present in its environment, so each
test also proves the private key never leaves through either channel.
"""

import functools
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "sops_age_op.py"
SECRET_MARKER = "AGE-SECRET-KEY-"

SPY = """#!{python}
import json, os, sys
real = {real!r}
with open(os.environ["SPY_LOG"], "a") as log:
    log.write(json.dumps({{
        "tool": {name!r},
        "argv": sys.argv[1:],
        "secret_in_env": any({marker!r} in v for v in os.environ.values()),
    }}) + "\\n")
os.execv(real, [real] + sys.argv[1:])
"""

# Implements the subset of `op` the CLI uses, against a JSON file. Anything
# else fails loudly, so a new or changed `op` invocation cannot pass silently.
FAKE_OP = r"""#!{python}
import json, os, sys

store_path = os.environ["FAKE_OP_STORE"]
with open(store_path) as f:
    store = json.load(f)

def fail(msg):
    print(f"[ERROR] {{msg}}", file=sys.stderr)
    sys.exit(1)

args = sys.argv[1:]
with open(os.environ["SPY_LOG"], "a") as log:
    log.write(json.dumps({{
        "tool": "op",
        "argv": args,
        "secret_in_env": any({marker!r} in v for v in os.environ.values()),
    }}) + "\n")

if args[:1] == ["read"] and len(args) == 2:
    parts = args[1].removeprefix("op://").split("/")
    if len(parts) not in (3, 4):
        fail(f"invalid secret reference {{args[1]}}")
    item = store.get(f"{{parts[0]}}/{{parts[1]}}")
    value = item and item["fields"].get("/".join(parts[2:]))
    if value is None:
        fail(f"could not read secret {{args[1]}}")
    print(value)
elif args[:2] == ["item", "list"] and len(args) == 4 and "--format=json" in args and any(
    a.startswith("--vault=") for a in args
):
    vault = next(a.split("=", 1)[1] for a in args if a.startswith("--vault="))
    titles = [k.split("/", 1)[1] for k in store if k.split("/", 1)[0] == vault]
    print(json.dumps([{{"id": t, "title": t}} for t in titles]))
elif args[:2] == ["item", "create"] and len(args) == 4 and args[3] == "-" and args[2].startswith("--vault="):
    vault = args[2].split("=", 1)[1]
    item = json.load(sys.stdin)
    # Real op: "Password item requires ps value".
    if item["category"] == "PASSWORD" and not any(
        f.get("purpose") == "PASSWORD" and f.get("value") for f in item["fields"]
    ):
        fail("Couldn't validate the item: Password item requires ps value")
    fields = {{}}
    for fld in item["fields"]:
        section = fld.get("section", {{}}).get("id")
        fields[(f"{{section}}/" if section else "") + fld["label"]] = fld["value"]
    store[f"{{vault}}/{{item['title']}}"] = {{
        "category": item["category"],
        "tags": item.get("tags", []),
        "fields": fields,
    }}
    with open(store_path, "w") as f:
        json.dump(store, f)
    print(f"ID: {{item['title']}}")
else:
    fail(f"fake op: unsupported invocation {{args}}")
"""


def _write_exe(path, content):
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class Sandbox:
    def __init__(self, tmp_path, real_sops, real_keygen):
        self.tmp = tmp_path
        self.real_sops = real_sops
        self.real_keygen = real_keygen
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.work = tmp_path / "work"
        self.work.mkdir()
        self.store_path = tmp_path / "op-store.json"
        self.store_path.write_text("{}")
        self.log_path = tmp_path / "spy.jsonl"
        self.log_path.touch()

        py = sys.executable
        _write_exe(self.bin / "op", FAKE_OP.format(python=py, marker=SECRET_MARKER))
        for name, real in (("sops", real_sops), ("age-keygen", real_keygen)):
            _write_exe(
                self.bin / name,
                SPY.format(python=py, real=real, name=name, marker=SECRET_MARKER),
            )

        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("SOPS_", "OP_")) and k not in ("XDG_CONFIG_HOME",)
        }
        # A HOME of its own keeps sops away from the developer's default age
        # key file, so a decrypt can only succeed with the key the CLI passed.
        env.update(
            HOME=str(self.home),
            XDG_CONFIG_HOME=str(self.home / ".config"),
            PATH=f"{self.bin}{os.pathsep}{env.get('PATH', '')}",
            FAKE_OP_STORE=str(self.store_path),
            SPY_LOG=str(self.log_path),
        )
        self.env = env

    @functools.cached_property
    def sops_version(self):
        out = subprocess.run(
            [self.real_sops, "--version"],
            capture_output=True,
            text=True,
            check=False,
            env={**self.env, "SOPS_DISABLE_VERSION_CHECK": "1"},
        ).stdout
        m = re.search(r"sops (\d+)\.(\d+)\.(\d+)", out)
        assert m, f"cannot parse sops version from {out!r}"
        return tuple(int(x) for x in m.groups())

    # --- fake 1Password -------------------------------------------------
    def store(self):
        return json.loads(self.store_path.read_text())

    def put_item(self, vault, title, value, field="password"):
        store = self.store()
        store[f"{vault}/{title}"] = {"category": "PASSWORD", "tags": [], "fields": {field: value}}
        self.store_path.write_text(json.dumps(store))

    # --- age and sops, called directly (not through the spies) -----------
    def keygen(self, *args):
        return subprocess.run(
            [self.real_keygen, *args], capture_output=True, text=True, check=True, env=self.env
        )

    def new_key(self, pq=False):
        """Return (age-keygen file content, public key, secret key).

        Classic by default; most tests are about key handling, not key type.
        """
        if pq:
            out = self.keygen("-pq").stdout
        else:
            try:
                out = self.keygen("-pq=false").stdout
            except subprocess.CalledProcessError:
                out = self.keygen().stdout
        sk = next(line for line in out.splitlines() if line.startswith(SECRET_MARKER))
        pk = self.public_key(sk)
        return out, pk, sk

    def public_key(self, sk):
        return subprocess.run(
            [self.real_keygen, "-y"], input=sk + "\n", capture_output=True, text=True, check=True
        ).stdout.strip()

    def sops(self, *args, sk=None, check=True):
        env = dict(self.env)
        if sk:
            env["SOPS_AGE_KEY"] = sk
        return subprocess.run(
            [self.real_sops, *args], capture_output=True, env=env, check=check, cwd=self.work
        )

    def encrypt_file(self, path, pk):
        self.sops("encrypt", "--age", pk, "--in-place", str(path))

    def decrypts_with(self, path, sk):
        res = self.sops("decrypt", str(path), sk=sk, check=False)
        return res.stdout if res.returncode == 0 else None

    # --- the CLI under test ---------------------------------------------
    def cli(self, *args, input=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            check=False,
            capture_output=True,
            text=True,
            env=self.env,
            cwd=self.work,
            input=input,
        )

    def spy_log(self):
        return [json.loads(line) for line in self.log_path.read_text().splitlines()]

    def assert_no_secret_leaks(self):
        for entry in self.spy_log():
            assert not entry["secret_in_env"], f"age secret key in environment of {entry}"
            assert not any(SECRET_MARKER in a for a in entry["argv"]), (
                f"age secret key on command line of {entry['tool']}"
            )


@pytest.fixture
def sandbox(tmp_path):
    real_sops = shutil.which("sops")
    real_keygen = shutil.which("age-keygen")
    if not (real_sops and real_keygen):
        msg = "sops and age-keygen must be installed for the end-to-end tests"
        # CI sets this so a broken tool install fails the job instead of
        # turning every test into a silent skip.
        if os.environ.get("SOPS_AGE_OP_REQUIRE_E2E"):
            pytest.fail(msg)
        pytest.skip(msg)
    sb = Sandbox(tmp_path, real_sops, real_keygen)
    yield sb
    sb.assert_no_secret_leaks()
