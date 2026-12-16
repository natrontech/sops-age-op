#!/usr/bin/env python3
"""SOPS encryption and decryption with an age key stored in 1Password.

The private key only ever travels over stdin, stdout and an inherited pipe:
it is never placed on a command line (visible to every local user through
`ps`), in an environment variable, in an error message, or on disk.
"""

import argparse
import contextlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

# Classic X25519 and post-quantum hybrid (age >= 1.3) identities.
AGE_SECRET_KEY_RE = re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+")
KEYPATH_RE = re.compile(r"^op://([^/]+)/([^/]+)(?:/(.+))?$")
DEFAULT_FIELD = "password"
PQ_SECRET_KEY_PREFIX = "AGE-SECRET-KEY-PQ-"
# Start of every value sops encrypts, in every format.
SOPS_VALUE_MARKER = b"ENC[AES256_GCM,"
NO_PQ_WARNING_ENV = "SOPS_AGE_OP_NO_PQ_WARNING"


def run(cmd, input=None, capture_output=True, check=True, env=None, pass_fds=(), text=True):
    result = subprocess.run(
        cmd,
        input=input,
        capture_output=capture_output,
        text=text,
        check=check,
        env=env,
        pass_fds=pass_fds,
    )
    if not capture_output:
        return None
    return result.stdout.strip() if text else result.stdout


def error_output(e):
    stderr = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else e.stderr
    return (stderr or "").strip()


def parse_keypath(keypath):
    """Split op://vault/title[/section]/field; the field defaults to `password`."""
    m = KEYPATH_RE.match(keypath)
    if not m:
        raise ValueError(
            f"Invalid key path '{keypath}': must be of the form 'op://vault/title[/section]/field'"
        )
    vault, title, rest = m.group(1), m.group(2), m.group(3) or DEFAULT_FIELD
    section, _, field = rest.rpartition("/")
    return vault, title, section or None, field


def normalize_keypath(keypath):
    vault, title, section, field = parse_keypath(keypath)
    return f"op://{vault}/{title}/" + (f"{section}/" if section else "") + field


def op_read(keypath):
    return run(["op", "read", normalize_keypath(keypath)])


def op_item_exists(vault, title):
    # `op item list` returns metadata only. `op item get` would pull the
    # existing item, concealed values included in its JSON form, into this
    # process. Errors (not signed in, unknown vault) propagate instead of
    # being mistaken for "does not exist".
    items = json.loads(run(["op", "item", "list", f"--vault={vault}", "--format=json"]) or "[]")
    return any(item.get("title") == title for item in items)


def op_item_create(vault, title, value, tags=None):
    # The item goes to `op` as JSON on stdin. An assignment argument
    # (`password=...`) would put the private key on the command line, where
    # `ps` shows it to every user on the machine and the CalledProcessError
    # handler below would print it.
    item = {
        "title": title,
        "category": "PASSWORD",
        "fields": [
            {
                "id": "password",
                "type": "CONCEALED",
                "purpose": "PASSWORD",
                "label": "password",
                "value": value,
            }
        ],
    }
    if tags:
        item["tags"] = [t.strip() for t in tags.split(",") if t.strip()]
    run(["op", "item", "create", f"--vault={vault}", "-"], input=json.dumps(item))


def age_keygen(classic=False):
    """Return a new identity in age-keygen's file format (comments + secret key)."""
    if classic:
        try:
            return run(["age-keygen", "-pq=false"])
        except subprocess.CalledProcessError as e:
            if "-pq" not in (e.stderr or ""):
                raise
            # age < 1.3 has no -pq flag and only generates classic keys.
            return run(["age-keygen"])
    # Post-quantum hybrid (ML-KEM-768 + X25519). `-pq` is explicit because
    # age 1.3 still defaults to classic keys; 1.4 made post-quantum the default.
    try:
        key = run(["age-keygen", "-pq"])
    except subprocess.CalledProcessError as e:
        if "-pq" not in (e.stderr or ""):
            raise
        key = ""
    if not key.split() or not key.split()[-1].startswith(PQ_SECRET_KEY_PREFIX):
        raise RuntimeError(
            "Post-quantum keys need age-keygen 1.3 or newer; upgrade age or pass --classic"
        )
    return key


def age_public_key(sk):
    # Derived rather than read from the "# public key:" comment, so it always
    # matches the secret key and items holding only the bare key work too.
    try:
        return run(["age-keygen", "-y"], input=f"{sk}\n")
    except subprocess.CalledProcessError as e:
        if not sk.startswith(PQ_SECRET_KEY_PREFIX):
            raise
        raise RuntimeError(
            "age-keygen cannot derive the public key; post-quantum keys need age 1.3 or newer"
        ) from e


def parse_secret_key(value):
    """Return the age secret key in a 1Password field value.

    Never includes the value in an error: it is the private key.
    """
    keys = AGE_SECRET_KEY_RE.findall(value or "")
    if len(keys) != 1:
        raise ValueError(
            f"Expected exactly one age secret key in the 1Password field, found {len(keys)}"
        )
    return keys[0]


def read_secret_key(keypath):
    return parse_secret_key(op_read(keypath))


def pq_warning_disabled(flag=False):
    return flag or os.environ.get(NO_PQ_WARNING_ENV, "").lower() not in ("", "0", "false", "no")


def warn_if_classic(sk, keypath, enabled=True):
    """Warn on stderr when `sk` is a classic X25519 key.

    stderr only, so `decrypt --stdout` output stays clean.
    """
    if not enabled or sk.startswith(PQ_SECRET_KEY_PREFIX):
        return
    print(
        f"Warning: {keypath} is a classic X25519 age key, which is not safe against a future "
        "quantum computer. Create a post-quantum key with `create` and move your files to it "
        f"with `rotate`. Silence this with --no-pq-warning or {NO_PQ_WARNING_ENV}=1.",
        file=sys.stderr,
    )


def create_key(keypath, tags=None, classic=False, pq_warning=True):
    vault, title, section, field = parse_keypath(keypath)
    # 1Password rejects a Password item whose password field is empty, so the
    # key always goes there. encrypt, decrypt and rotate read any field.
    if section or field != DEFAULT_FIELD:
        raise ValueError(
            f"create stores the key in the item's password field: use op://{vault}/{title} "
            f"instead of '{keypath}'"
        )
    if op_item_exists(vault, title):
        print(
            f"Key vault:{vault} title:{title} already exists - will not overwrite", file=sys.stderr
        )
        sys.exit(1)
    newkey = age_keygen(classic)
    sk = parse_secret_key(newkey)
    pubkey = age_public_key(sk)
    op_item_create(vault, title, newkey, tags)
    print(f"Created vault:{vault}, title:{title}")
    print(f"Public key: {pubkey}")
    warn_if_classic(sk, keypath, pq_warning)


@contextlib.contextmanager
def age_key_env(sk):
    """Yield (env, pass_fds) that hand `sk` to sops through an inherited pipe.

    SOPS_AGE_KEY would be copied into every process sops starts (credential
    helpers of other key sources, SOPS_AGE_KEY_CMD) and stay readable in
    /proc/<pid>/environ or `ps -E` for the whole run. The pipe is read once
    by sops and is empty afterwards, and nothing touches disk.

    The key is far below PIPE_BUF, so the write completes before sops starts
    and closing the write end gives sops a clean EOF.
    """
    read_fd, write_fd = os.pipe()
    try:
        try:
            os.write(write_fd, f"{sk}\n".encode())
        finally:
            os.close(write_fd)
        env = os.environ.copy()
        # Only the 1Password key is used: an inherited key must not be tried
        # alongside it.
        env.pop("SOPS_AGE_KEY", None)
        env["SOPS_AGE_KEY_FILE"] = f"/dev/fd/{read_fd}"
        yield env, (read_fd,)
    finally:
        os.close(read_fd)


def sops_encrypt_cmd(pk, sops_config=None):
    # --config is a global sops option: after the subcommand, sops rejects it.
    # The --age recipient takes precedence over any recipient in the config;
    # the rest of the matching creation rule (encrypted_regex, ...) applies.
    cmd = ["sops"]
    if sops_config and sops_config.strip():
        cmd += ["--config", sops_config]
    return cmd + ["encrypt", "--age", pk]


def sops_encrypt(file_path, pk, sops_config=None):
    run(sops_encrypt_cmd(pk, sops_config) + ["--in-place", file_path], capture_output=False)


def sops_decrypt(file_path, sk, to_stdout=False):
    # With to_stdout, sops writes straight to the inherited stdout, so the
    # plaintext never passes through this process and the file is untouched.
    target = [file_path] if to_stdout else ["--in-place", file_path]
    with age_key_env(sk) as (env, pass_fds):
        run(
            ["sops", "decrypt", *target],
            capture_output=False,
            env=env,
            pass_fds=pass_fds,
        )


def atomic_write(path, data):
    """Replace `path` with `data` so a crash leaves either the old or the new file."""
    st = os.stat(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".sops-age-op-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # The replacement is a new file. Run as root, it would otherwise lock the
        # owner out of a 0600 file. Others may not be allowed to set the owner.
        with contextlib.suppress(PermissionError):
            os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def rotate_file(file_path, old_sk, new_pk, sops_config=None):
    # Plaintext stays in memory: decrypt to stdout, encrypt from stdin, and
    # only the new ciphertext is written. The old decrypt-in-place then
    # encrypt-in-place left the secret on disk in plaintext whenever the
    # encrypt step failed or was interrupted.
    with age_key_env(old_sk) as (env, pass_fds):
        plaintext = run(["sops", "decrypt", file_path], env=env, pass_fds=pass_fds, text=False)
    ciphertext = run(
        sops_encrypt_cmd(new_pk, sops_config) + ["--filename-override", file_path],
        input=plaintext,
        text=False,
    )
    atomic_write(file_path, ciphertext)


def sops_filestatus_encrypted(file_path):
    out = run(["sops", "filestatus", file_path], check=False)
    try:
        return json.loads(out).get("encrypted") is True
    except (json.JSONDecodeError, AttributeError):
        return False


def needs_rotation(file_path, pubkey):
    """Tell whether `file_path` is a sops file encrypted to `pubkey`.

    Raises RuntimeError when that cannot be ruled out but the file cannot be
    rotated either: skipping it silently would let someone revoke the old key
    while the file still depends on it.
    """
    # sops stores every recipient verbatim, whatever the format (YAML, JSON,
    # dotenv, INI, binary), so a byte search is a cheap pre-filter.
    try:
        with open(file_path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise RuntimeError(f"cannot read it ({e.strerror})") from e
    if pubkey.encode() not in data:
        return False
    if sops_filestatus_encrypted(file_path):
        return True
    # filestatus picks the format from the file name. With a misleading name
    # it fails, or even answers "not encrypted" (dotenv content in an .ini
    # file), so its "no" only counts when the content has no sops value.
    # Every sops file has at least one: its MAC.
    if SOPS_VALUE_MARKER in data:
        raise RuntimeError(
            "it looks encrypted with the old key, but sops cannot read it under this name; "
            "give it the extension of its format (such as .yaml) and rotate again"
        )
    print(
        f"Note: {file_path} is not encrypted but names the old public key; update it by hand "
        "if it should name the new one",
        file=sys.stderr,
    )
    return False


def rotate_secrets(path, old_keypath, new_keypath, sops_config=None, pq_warning=True):
    old_sk = read_secret_key(old_keypath)
    new_sk = read_secret_key(new_keypath)
    if old_sk == new_sk:
        raise ValueError("Old and new key paths hold the same age key")
    old_pk, new_pk = age_public_key(old_sk), age_public_key(new_sk)
    # Only the target matters: rotating away from a classic key is the fix.
    warn_if_classic(new_sk, new_keypath, pq_warning)
    rotated = 0
    not_rotated = 0

    def report(what, reason):
        nonlocal not_rotated
        not_rotated += 1
        print(f"Not rotated: {what}: {reason}", file=sys.stderr)

    # Without onerror, os.walk skips unreadable and missing directories.
    walk = os.walk(path, onerror=lambda e: report(e.filename, e.strerror))
    for root, dirs, files in walk:
        dirs[:] = [d for d in dirs if d != ".git"]
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            # A symlink may point outside `path`, and the atomic replace would
            # turn it into a regular file.
            if os.path.islink(fpath) or not os.path.isfile(fpath):
                continue
            try:
                if not needs_rotation(fpath, old_pk):
                    continue
            except RuntimeError as e:
                report(fpath, e)
                continue
            print(f"Rotating secret in {fpath}")
            # Each file is replaced atomically and on its own, so one bad file
            # does not have to keep the others on the old key.
            try:
                rotate_file(fpath, old_sk, new_pk, sops_config)
            except subprocess.CalledProcessError as e:
                report(fpath, f"sops failed with exit code {e.returncode}: {error_output(e)}")
            except OSError as e:
                report(fpath, f"cannot replace it ({e.strerror})")
            else:
                rotated += 1
    print(f"Rotated {rotated} file(s)")
    if not_rotated:
        raise RuntimeError(
            f"{not_rotated} path(s) not rotated, see above. Keep the old key until they are."
        )


def main():
    parser = argparse.ArgumentParser(description="SOPS encryption with age and 1Password")
    subparsers = parser.add_subparsers(dest="command")

    # Accepted after every subcommand, where users put the rest of the options.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--no-pq-warning",
        action="store_true",
        help=f"Do not warn about classic (non post-quantum) keys; same as {NO_PQ_WARNING_ENV}=1",
    )

    parser_create = subparsers.add_parser(
        "create", parents=[common], help="Create a new age key in 1Password"
    )
    parser_create.add_argument("-k", "--keypath", required=True)
    parser_create.add_argument("-t", "--tags", default=None, help="Comma-separated tags")
    parser_create.add_argument(
        "--classic",
        action="store_true",
        help="Generate a classic X25519 key instead of a post-quantum hybrid one, for consumers "
        "running sops older than 3.12",
    )

    parser_encrypt = subparsers.add_parser("encrypt", parents=[common], help="Encrypt a file")
    parser_encrypt.add_argument("-k", "--keypath", required=True)
    parser_encrypt.add_argument("file")
    parser_encrypt.add_argument(
        "--sops-config", default=None, help="Path to .sops.yaml config file"
    )

    parser_decrypt = subparsers.add_parser(
        "decrypt", parents=[common], help="Decrypt a file in place, or to stdout"
    )
    parser_decrypt.add_argument("-k", "--keypath", required=True)
    parser_decrypt.add_argument(
        "--stdout",
        action="store_true",
        help="Write the plaintext to stdout and leave the file encrypted",
    )
    parser_decrypt.add_argument("file")

    parser_rotate = subparsers.add_parser(
        "rotate", parents=[common], help="Rotate secrets to a new age key"
    )
    parser_rotate.add_argument("-o", "--old-keypath", required=True)
    parser_rotate.add_argument("-n", "--new-keypath", required=True)
    parser_rotate.add_argument(
        "-p", "--path", required=True, help="Directory to search for sops-encrypted files"
    )
    parser_rotate.add_argument("--sops-config", default=None, help="Path to .sops.yaml config file")

    args = parser.parse_args()
    pq_warning = not pq_warning_disabled(getattr(args, "no_pq_warning", False))

    try:
        if args.command == "create":
            create_key(args.keypath, args.tags, args.classic, pq_warning)
        elif args.command == "encrypt":
            sk = read_secret_key(args.keypath)
            pk = age_public_key(sk)
            warn_if_classic(sk, args.keypath, pq_warning)
            sops_encrypt(args.file, pk, args.sops_config)
        elif args.command == "decrypt":
            # No public key here, so decrypt works without age-keygen.
            sk = read_secret_key(args.keypath)
            warn_if_classic(sk, args.keypath, pq_warning)
            sops_decrypt(args.file, sk, args.stdout)
        elif args.command == "rotate":
            rotate_secrets(
                args.path, args.old_keypath, args.new_keypath, args.sops_config, pq_warning
            )
        else:
            parser.print_help()
            sys.exit(1)
    except (ValueError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        # Mostly FileNotFoundError: op, sops or age-keygen is not on PATH.
        print(f"Error: {e.strerror}: {e.filename}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        # No command line here carries the private key; it only ever goes
        # over stdin or a pipe.
        print(f"External command failed: {' '.join(e.cmd)}", file=sys.stderr)
        if stderr := error_output(e):
            print(f"Error output: {stderr}", file=sys.stderr)
        sys.exit(e.returncode or 1)


if __name__ == "__main__":
    main()
