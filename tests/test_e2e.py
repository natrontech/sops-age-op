import os
import re
import subprocess
import sys

import pytest

import sops_age_op

# Already in the layout sops writes back (4-space indent), so a round trip is
# byte-identical.
PLAIN_YAML = b"data:\n    password: hunter2\n"


# --- key path parsing (no external tools) --------------------------------


@pytest.mark.parametrize(
    ("keypath", "expected"),
    [
        ("op://v/t", ("v", "t", None, "password")),
        ("op://v/t/field", ("v", "t", None, "field")),
        ("op://v/t/sec/field", ("v", "t", "sec", "field")),
    ],
)
def test_parse_keypath(keypath, expected):
    assert sops_age_op.parse_keypath(keypath) == expected


@pytest.mark.parametrize("keypath", ["v/t", "op://v", "op://v/", "https://v/t"])
def test_parse_keypath_rejects(keypath):
    with pytest.raises(ValueError, match="op://vault/title"):
        sops_age_op.parse_keypath(keypath)


# --- create ----------------------------------------------------------------


def _require_pq(sandbox, sops=True):
    """Skip unless post-quantum keys can be generated and, with `sops`, used."""
    help_text = subprocess.run(
        [sandbox.real_keygen, "--help"], capture_output=True, text=True, check=False
    )
    if "-pq" not in help_text.stdout + help_text.stderr:
        pytest.skip("age-keygen without post-quantum support (age < 1.3)")
    if sops and sandbox.sops_version < (3, 12, 0):
        pytest.skip("sops < 3.12 cannot use post-quantum recipients")


def test_create_stores_key_without_exposing_it(sandbox):
    _require_pq(sandbox, sops=False)
    res = sandbox.cli("create", "-k", "op://Vault/my-key", "-t", "sops, test")
    assert res.returncode == 0, res.stderr

    item = sandbox.store()["Vault/my-key"]
    assert item["category"] == "PASSWORD"
    assert item["tags"] == ["sops", "test"]
    value = item["fields"]["password"]
    # Post-quantum by default.
    (sk,) = re.findall(r"AGE-SECRET-KEY-PQ-1[0-9A-Z]+", value)
    assert f"Public key: {sandbox.public_key(sk)}" in res.stdout
    assert "Public key: age1pq1" in res.stdout
    assert sk not in res.stdout + res.stderr


def test_pq_key_roundtrip(sandbox):
    _require_pq(sandbox)
    assert sandbox.cli("create", "-k", "op://Vault/my-key").returncode == 0
    # Also proves the larger post-quantum identity fits through the pipe.
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    assert sandbox.cli("encrypt", "-k", "op://Vault/my-key", str(target)).returncode == 0
    assert b"age1pq1" in target.read_bytes()
    assert sandbox.cli("decrypt", "-k", "op://Vault/my-key", str(target)).returncode == 0
    assert target.read_bytes() == PLAIN_YAML


def test_create_classic(sandbox):
    res = sandbox.cli("create", "--classic", "-k", "op://Vault/classic-key")
    assert res.returncode == 0, res.stderr
    value = sandbox.store()["Vault/classic-key"]["fields"]["password"]
    assert re.search(r"AGE-SECRET-KEY-1[0-9A-Z]+", value)
    assert "AGE-SECRET-KEY-PQ-" not in value
    assert "Public key: age1pq1" not in res.stdout
    assert "classic X25519 age key" in res.stderr


@pytest.mark.parametrize("keypath", ["op://Vault/k/age/identity", "op://Vault/k/key"])
def test_create_only_into_password_field(sandbox, keypath):
    res = sandbox.cli("create", "-k", keypath)
    assert res.returncode == 1
    assert "op://Vault/k instead of" in res.stderr
    assert sandbox.store() == {}


def test_read_from_section_field(sandbox):
    # Keys created outside this tool may live in any field.
    content, _, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content, field="age/identity")
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    assert sandbox.cli("encrypt", "-k", "op://Vault/k/age/identity", str(target)).returncode == 0
    assert sandbox.cli("decrypt", "-k", "op://Vault/k/age/identity", str(target)).returncode == 0
    assert target.read_bytes() == PLAIN_YAML


def test_create_refuses_to_overwrite(sandbox):
    sandbox.put_item("Vault", "my-key", "existing")
    res = sandbox.cli("create", "-k", "op://Vault/my-key")
    assert res.returncode == 1
    assert "already exists" in res.stderr
    assert sandbox.store()["Vault/my-key"]["fields"]["password"] == "existing"


# --- encrypt / decrypt -------------------------------------------------------


@pytest.mark.parametrize("keypath", ["op://Vault/k", "op://Vault/k/password"])
def test_encrypt_decrypt_roundtrip(sandbox, keypath):
    content, pk, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "secret.yaml"
    target.write_bytes(PLAIN_YAML)

    res = sandbox.cli("encrypt", "-k", keypath, str(target))
    assert res.returncode == 0, res.stderr
    assert b"hunter2" not in target.read_bytes()
    assert pk.encode() in target.read_bytes()

    res = sandbox.cli("decrypt", "-k", keypath, str(target))
    assert res.returncode == 0, res.stderr
    assert target.read_bytes() == PLAIN_YAML

    sops_calls = [e for e in sandbox.spy_log() if e["tool"] == "sops"]
    assert len(sops_calls) == 2


def test_decrypt_to_stdout(sandbox):
    content, pk, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(target, pk)
    before = target.read_bytes()

    res = sandbox.cli("decrypt", "--stdout", "-k", "op://Vault/k", str(target))
    assert res.returncode == 0, res.stderr
    # Only the plaintext on stdout (the classic-key warning goes to stderr),
    # and the file stays encrypted.
    assert res.stdout.encode() == PLAIN_YAML
    assert "Warning" in res.stderr
    assert target.read_bytes() == before


# --- classic-key warning --------------------------------------------------------


@pytest.mark.parametrize("command", ["encrypt", "decrypt"])
def test_classic_key_warns(sandbox, command):
    content, pk, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    if command == "decrypt":
        sandbox.encrypt_file(target, pk)
    res = sandbox.cli(command, "-k", "op://Vault/k", str(target))
    assert res.returncode == 0, res.stderr
    assert "op://Vault/k is a classic X25519 age key" in res.stderr


@pytest.mark.parametrize(
    ("extra_args", "env_value"),
    [(["--no-pq-warning"], None), ([], "1"), ([], "true")],
)
def test_classic_key_warning_can_be_disabled(sandbox, extra_args, env_value):
    content, _, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    if env_value:
        sandbox.env["SOPS_AGE_OP_NO_PQ_WARNING"] = env_value
    res = sandbox.cli("encrypt", *extra_args, "-k", "op://Vault/k", str(target))
    assert res.returncode == 0, res.stderr
    assert "Warning" not in res.stderr


def test_warning_env_zero_keeps_warning(sandbox):
    content, _, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.env["SOPS_AGE_OP_NO_PQ_WARNING"] = "0"
    res = sandbox.cli("encrypt", "-k", "op://Vault/k", str(target))
    assert "Warning" in res.stderr


def test_pq_key_does_not_warn(sandbox):
    _require_pq(sandbox)
    content, _, _ = sandbox.new_key(pq=True)
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    assert "Warning" not in sandbox.cli("encrypt", "-k", "op://Vault/k", str(target)).stderr
    assert "Warning" not in sandbox.cli("decrypt", "-k", "op://Vault/k", str(target)).stderr


def test_rotate_warns_only_about_the_new_key(sandbox):
    _require_pq(sandbox)
    classic, classic_pk, _ = sandbox.new_key()
    pq, _, _ = sandbox.new_key(pq=True)
    sandbox.put_item("Vault", "classic", classic)
    sandbox.put_item("Vault", "pq", pq)
    secrets = sandbox.work / "secrets"
    secrets.mkdir()
    (secrets / "a.yaml").write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(secrets / "a.yaml", classic_pk)

    to_pq = sandbox.cli(
        "rotate", "-o", "op://Vault/classic", "-n", "op://Vault/pq", "-p", str(secrets)
    )
    assert to_pq.returncode == 0, to_pq.stderr
    assert "Warning" not in to_pq.stderr

    to_classic = sandbox.cli(
        "rotate", "-o", "op://Vault/pq", "-n", "op://Vault/classic", "-p", str(secrets)
    )
    assert to_classic.returncode == 0, to_classic.stderr
    assert "op://Vault/classic is a classic X25519 age key" in to_classic.stderr


K8S_SECRET = b"apiVersion: v1\nkind: Secret\ndata:\n    password: hunter2\n"


def _sops_config(sandbox, recipient):
    # Named .sops.yml on purpose: sops only auto-discovers .sops.yaml, so this
    # also proves the file reached sops through --sops-config.
    config = sandbox.work / "conf" / ".sops.yml"
    config.parent.mkdir(exist_ok=True)
    config.write_text(
        "creation_rules:\n"
        "  - path_regex: .*\\.yaml$\n"
        "    encrypted_regex: ^(data|stringData)$\n"
        f"    age: {recipient}\n"
    )
    return config


def test_encrypt_with_sops_config(sandbox):
    content, pk, _ = sandbox.new_key()
    _, config_pk, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "secret.yaml"
    target.write_bytes(K8S_SECRET)
    config = _sops_config(sandbox, config_pk)

    res = sandbox.cli("encrypt", "--sops-config", str(config), "-k", "op://Vault/k", str(target))
    assert res.returncode == 0, res.stderr
    out = target.read_bytes()
    # encrypted_regex from the config applies; the 1Password key, not the
    # config's recipient, is the one the file is encrypted to.
    assert b"kind: Secret" in out
    assert b"hunter2" not in out
    assert pk.encode() in out
    assert config_pk.encode() not in out


def test_rotate_with_sops_config(sandbox):
    old_content, old_pk, _ = sandbox.new_key()
    new_content, new_pk, new_sk = sandbox.new_key()
    sandbox.put_item("Vault", "old", old_content)
    sandbox.put_item("Vault", "new", new_content)
    secrets = sandbox.work / "secrets"
    secrets.mkdir()
    target = secrets / "secret.yaml"
    target.write_bytes(K8S_SECRET)
    sandbox.encrypt_file(target, old_pk)
    config = _sops_config(sandbox, old_pk)

    res = sandbox.cli(
        "rotate",
        "--sops-config",
        str(config),
        "-o",
        "op://Vault/old",
        "-n",
        "op://Vault/new",
        "-p",
        str(secrets),
    )
    assert res.returncode == 0, res.stderr
    out = target.read_bytes()
    assert b"kind: Secret" in out
    assert new_pk.encode() in out
    assert old_pk.encode() not in out
    assert b"hunter2" in sandbox.decrypts_with(target, new_sk)


def test_legacy_item_format(sandbox):
    # Items created by earlier versions stored age-keygen's stdout followed by
    # its stderr line "Public key: age1...".
    content, pk, _ = sandbox.new_key()
    sandbox.put_item("Vault", "k", f"{content.strip()}\nPublic key: {pk}")
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    assert sandbox.cli("encrypt", "-k", "op://Vault/k", str(target)).returncode == 0
    assert sandbox.cli("decrypt", "-k", "op://Vault/k", str(target)).returncode == 0
    assert target.read_bytes() == PLAIN_YAML


def test_bare_secret_key_item(sandbox):
    _, _, sk = sandbox.new_key()
    sandbox.put_item("Vault", "k", sk)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    assert sandbox.cli("encrypt", "-k", "op://Vault/k", str(target)).returncode == 0
    assert sandbox.cli("decrypt", "-k", "op://Vault/k", str(target)).returncode == 0


@pytest.mark.parametrize("pq", [False, True])
def test_decrypt_works_without_age_keygen(sandbox, pq):
    if pq:
        _require_pq(sandbox)
    content, pk, _ = sandbox.new_key(pq=pq)
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(target, pk)
    (sandbox.bin / "age-keygen").unlink()
    sandbox.env["PATH"] = str(sandbox.bin)

    res = sandbox.cli("decrypt", "-k", "op://Vault/k", str(target))
    assert res.returncode == 0, res.stderr
    assert target.read_bytes() == PLAIN_YAML
    assert ("classic X25519 age key" in res.stderr) is not pq


def test_pq_key_with_old_age_keygen(sandbox):
    _require_pq(sandbox, sops=False)
    content, _, _ = sandbox.new_key(pq=True)
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    # Stands in for age < 1.3, which rejects post-quantum identities.
    (sandbox.bin / "age-keygen").write_text("#!/bin/sh\necho 'malformed secret key' >&2\nexit 1\n")
    res = sandbox.cli("encrypt", "-k", "op://Vault/k", str(target))
    assert res.returncode == 1
    assert "post-quantum keys need age 1.3 or newer" in res.stderr
    assert target.read_bytes() == PLAIN_YAML


def test_decrypt_ignores_inherited_age_key(sandbox):
    content, pk, _ = sandbox.new_key()
    _, _, other_sk = sandbox.new_key()
    sandbox.put_item("Vault", "k", content)
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(target, pk)
    # The spies would flag this, so it is checked through a plain env var
    # whose name sops would read.
    sandbox.env["SOPS_AGE_KEY"] = other_sk.replace("AGE-SECRET-KEY-", "x")
    res = sandbox.cli("decrypt", "-k", "op://Vault/k", str(target))
    del sandbox.env["SOPS_AGE_KEY"]
    assert res.returncode == 0, res.stderr


def test_malformed_item_is_not_echoed(sandbox):
    sandbox.put_item("Vault", "k", "TOPSECRET-not-an-age-key")
    target = sandbox.work / "s.yaml"
    target.write_bytes(PLAIN_YAML)
    res = sandbox.cli("encrypt", "-k", "op://Vault/k", str(target))
    assert res.returncode == 1
    assert "found 0" in res.stderr
    assert "TOPSECRET" not in res.stdout + res.stderr


def test_invalid_keypath(sandbox):
    res = sandbox.cli("decrypt", "-k", "vault/title", "x.yaml")
    assert res.returncode == 1
    assert "op://vault/title" in res.stderr


# --- rotate ------------------------------------------------------------------


def _rotate_tree(sandbox, old_pk, other_pk):
    secrets = sandbox.work / "secrets"
    (secrets / "nested").mkdir(parents=True)
    (secrets / ".git").mkdir()
    files = {
        "app.yaml": PLAIN_YAML,
        "nested/db.json": b'{"password": "hunter2"}\n',
        "nested/app.env": b"PASSWORD=hunter2\n",
        "blob.txt": b"hunter2 as binary\n",
    }
    for name, data in files.items():
        (secrets / name).write_bytes(data)
        sandbox.encrypt_file(secrets / name, old_pk)
    # Not rotated: another recipient, a plain file that only names the key,
    # anything under .git, and a symlink that could point outside the tree.
    (secrets / "other.yaml").write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(secrets / "other.yaml", other_pk)
    (secrets / ".sops.yaml").write_text(f"creation_rules:\n  - age: {old_pk}\n")
    (secrets / ".git" / "old.yaml").write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(secrets / ".git" / "old.yaml", old_pk)
    outside = sandbox.work / "outside.yaml"
    outside.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(outside, old_pk)
    os.symlink(outside, secrets / "link.yaml")
    return secrets, files, outside


def test_rotate(sandbox):
    old_content, old_pk, old_sk = sandbox.new_key()
    new_content, _, new_sk = sandbox.new_key()
    _, other_pk, _ = sandbox.new_key()
    sandbox.put_item("Vault", "old", old_content)
    sandbox.put_item("Vault", "new", new_content)
    secrets, files, outside = _rotate_tree(sandbox, old_pk, other_pk)
    untouched = {
        p: p.read_bytes()
        for p in (secrets / "other.yaml", secrets / ".sops.yaml", secrets / ".git" / "old.yaml")
    }
    outside_before = outside.read_bytes()
    # sops normalises JSON and dotenv layout, so compare with its own output.
    expected = {name: sandbox.decrypts_with(secrets / name, old_sk) for name in files}

    res = sandbox.cli("rotate", "-o", "op://Vault/old", "-n", "op://Vault/new", "-p", str(secrets))
    assert res.returncode == 0, res.stderr
    assert f"Rotated {len(files)} file(s)" in res.stdout

    for name in files:
        path = secrets / name
        assert expected[name] and b"hunter2" in expected[name], name
        assert old_pk.encode() not in path.read_bytes(), name
        assert sandbox.decrypts_with(path, old_sk) is None, name
        assert sandbox.decrypts_with(path, new_sk) == expected[name], name
    for path, before in untouched.items():
        assert path.read_bytes() == before, path
    assert (secrets / "link.yaml").is_symlink()
    assert outside.read_bytes() == outside_before
    assert not list(secrets.rglob(".sops-age-op-*"))


def _rotate_setup(sandbox):
    """Put an old and a new key in 1Password; return the old public key and a secrets dir."""
    old_content, old_pk, _ = sandbox.new_key()
    new_content, _, _ = sandbox.new_key()
    sandbox.put_item("Vault", "old", old_content)
    sandbox.put_item("Vault", "new", new_content)
    secrets = sandbox.work / "secrets"
    secrets.mkdir()
    return old_pk, secrets


def _rotate(sandbox, path):
    return sandbox.cli("rotate", "-o", "op://Vault/old", "-n", "op://Vault/new", "-p", str(path))


@pytest.mark.parametrize(
    ("source", "content", "hidden"),
    [
        ("a.yaml", PLAIN_YAML, "secrets.yaml.enc"),
        ("a.yaml", PLAIN_YAML, "noext"),
        ("a.yaml", PLAIN_YAML, "b.json"),
        # sops filestatus fails on the names above, but for this one it exits 0
        # and answers "not encrypted".
        ("a.env", b"PASSWORD=hunter2\n", "b.ini"),
    ],
)
def test_rotate_fails_on_hidden_format(sandbox, source, content, hidden):
    old_pk, secrets = _rotate_setup(sandbox)
    (secrets / source).write_bytes(content)
    sandbox.encrypt_file(secrets / source, old_pk)
    before = (secrets / source).read_bytes()
    (secrets / hidden).write_bytes(before)

    res = _rotate(sandbox, secrets)
    assert res.returncode == 1
    assert f"Not rotated: {secrets / hidden}: it looks encrypted with the old key" in res.stderr
    assert "Keep the old key" in res.stderr
    assert (secrets / hidden).read_bytes() == before
    # The other file is rotated all the same, and only that one is counted.
    assert "Rotated 1 file(s)" in res.stdout
    assert old_pk.encode() not in (secrets / source).read_bytes()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
@pytest.mark.parametrize("locked", ["sub/a.yaml", "sub"])
def test_rotate_fails_on_unreadable_path(sandbox, locked):
    old_pk, secrets = _rotate_setup(sandbox)
    (secrets / "sub").mkdir()
    (secrets / "sub" / "a.yaml").write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(secrets / "sub" / "a.yaml", old_pk)
    mode = (secrets / locked).stat().st_mode
    (secrets / locked).chmod(0)
    try:
        res = _rotate(sandbox, secrets)
    finally:
        (secrets / locked).chmod(mode)
    assert res.returncode == 1
    assert f"Not rotated: {secrets / locked}: " in res.stderr


def test_rotate_continues_after_a_bad_file(sandbox):
    old_pk, secrets = _rotate_setup(sandbox)
    for name in ("a.yaml", "b.yaml"):
        (secrets / name).write_bytes(PLAIN_YAML)
        sandbox.encrypt_file(secrets / name, old_pk)
    corrupt = (secrets / "a.yaml").read_bytes().replace(b",data:", b",data:AAAA", 1)
    (secrets / "a.yaml").write_bytes(corrupt)

    res = _rotate(sandbox, secrets)
    assert res.returncode == 1
    assert f"Not rotated: {secrets / 'a.yaml'}: sops failed" in res.stderr
    assert (secrets / "a.yaml").read_bytes() == corrupt
    assert "Rotated 1 file(s)" in res.stdout
    assert old_pk.encode() not in (secrets / "b.yaml").read_bytes()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write everywhere")
def test_rotate_in_readonly_directory(sandbox):
    old_pk, secrets = _rotate_setup(sandbox)
    target = secrets / "a.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(target, old_pk)
    before = target.read_bytes()
    secrets.chmod(0o555)
    try:
        res = _rotate(sandbox, secrets)
    finally:
        secrets.chmod(0o755)
    assert res.returncode == 1
    assert "Traceback" not in res.stderr
    assert f"Not rotated: {target}: cannot replace it" in res.stderr
    assert target.read_bytes() == before


def test_rotate_keeps_mode_and_owner(sandbox):
    old_pk, secrets = _rotate_setup(sandbox)
    target = secrets / "a.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(target, old_pk)
    target.chmod(0o640)
    if os.geteuid() == 0:  # only root can give a file away
        os.chown(target, 12345, 12345)
    before = target.stat()
    assert _rotate(sandbox, secrets).returncode == 0
    after = target.stat()
    assert old_pk.encode() not in target.read_bytes()
    assert (after.st_mode, after.st_uid, after.st_gid) == (
        before.st_mode,
        before.st_uid,
        before.st_gid,
    )


def test_rotate_fails_on_missing_directory(sandbox):
    _, secrets = _rotate_setup(sandbox)
    res = _rotate(sandbox, secrets / "typo")
    assert res.returncode == 1
    assert f"Not rotated: {secrets / 'typo'}: " in res.stderr


def test_rotate_names_plain_files_with_the_old_key(sandbox):
    old_pk, secrets = _rotate_setup(sandbox)
    config = secrets / ".sops.yaml"
    config.write_text(f"creation_rules:\n  - age: {old_pk}\n")
    res = _rotate(sandbox, secrets)
    assert res.returncode == 0, res.stderr
    assert f"Note: {config} is not encrypted but names the old public key" in res.stderr


def test_rotate_failure_leaves_no_plaintext(sandbox):
    old_content, old_pk, old_sk = sandbox.new_key()
    new_content, _, _ = sandbox.new_key()
    sandbox.put_item("Vault", "old", old_content)
    sandbox.put_item("Vault", "new", new_content)
    secrets = sandbox.work / "secrets"
    secrets.mkdir()
    target = secrets / "app.yaml"
    target.write_bytes(PLAIN_YAML)
    sandbox.encrypt_file(target, old_pk)
    before = target.read_bytes()
    bad_config = sandbox.work / "bad.sops.yaml"
    bad_config.write_text("creation_rules: [this is: not valid\n")

    res = sandbox.cli(
        "rotate",
        "-o",
        "op://Vault/old/password",
        "-n",
        "op://Vault/new/password",
        "-p",
        str(secrets),
        "--sops-config",
        str(bad_config),
    )
    assert res.returncode != 0
    # Fails on the config, not on how the CLI calls sops.
    assert "flag provided but not defined" not in res.stderr
    # The decrypt succeeded and the encrypt failed: before, this left the
    # secret in plaintext on disk.
    assert target.read_bytes() == before
    assert b"hunter2" not in target.read_bytes()
    assert sandbox.decrypts_with(target, old_sk) == PLAIN_YAML
    assert not list(secrets.rglob(".sops-age-op-*"))


def test_rotate_refuses_same_key(sandbox):
    content, _, _ = sandbox.new_key()
    sandbox.put_item("Vault", "a", content)
    sandbox.put_item("Vault", "b", content)
    res = sandbox.cli("rotate", "-o", "op://Vault/a", "-n", "op://Vault/b", "-p", str(sandbox.work))
    assert res.returncode == 1
    assert "same age key" in res.stderr


def test_missing_tool(sandbox):
    sandbox.env["PATH"] = str(sandbox.bin.parent / "empty")
    res = subprocess.run(
        [sys.executable, sops_age_op.__file__, "decrypt", "-k", "op://v/t", "x.yaml"],
        check=False,
        capture_output=True,
        text=True,
        env=sandbox.env,
    )
    assert res.returncode == 1
    assert "op" in res.stderr
    assert "Traceback" not in res.stderr
