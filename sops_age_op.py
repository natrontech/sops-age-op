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
import subprocess
import sys
import tempfile

# Classic X25519 and post-quantum hybrid (age >= 1.3) identities.
AGE_SECRET_KEY_RE = re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+")
KEYPATH_RE = re.compile(r"^op://([^/]+)/([^/]+)(?:/(.+))?$")
DEFAULT_FIELD = "password"
PQ_RECIPIENT_PREFIX = "age1pq1"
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
    if not key.split() or not key.split()[-1].startswith("AGE-SECRET-KEY-PQ-"):
        raise RuntimeError(
            "Post-quantum keys need age-keygen 1.3 or newer; upgrade age or pass --classic"
        )
    return key


def age_public_key(sk):
    # Derived rather than read from the "# public key:" comment, so it always
    # matches the secret key and items holding only the bare key work too.
    return run(["age-keygen", "-y"], input=f"{sk}\n")


def parse_age_key(value):
    """Return (public key, secret key) from a 1Password field value.

    Never includes the value in an error: it is the private key.
    """
    keys = AGE_SECRET_KEY_RE.findall(value or "")
    if len(keys) != 1:
        raise ValueError(
            f"Expected exactly one age secret key in the 1Password field, found {len(keys)}"
        )
    sk = keys[0]
    return age_public_key(sk), sk


def get_age_keys_from_1password(keypath):
    return parse_age_key(op_read(keypath))


def pq_warning_disabled(flag=False):
    return flag or os.environ.get(NO_PQ_WARNING_ENV, "").lower() not in ("", "0", "false", "no")


def warn_if_classic(pk, keypath, enabled=True):
    """Warn on stderr when `pk` is a classic X25519 recipient.

    stderr only, so `decrypt --stdout` output stays clean.
    """
    if not enabled or pk.startswith(PQ_RECIPIENT_PREFIX):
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
    pubkey, _ = parse_age_key(newkey)
    op_item_create(vault, title, newkey, tags)
    print(f"Created vault:{vault}, title:{title}")
    print(f"Public key: {pubkey}")
    warn_if_classic(pubkey, keypath, pq_warning)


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
    mode = os.stat(path).st_mode & 0o7777
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".sops-age-op-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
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


def is_sops_encrypted_with_pubkey(file_path, pubkey):
    # sops stores every recipient verbatim, whatever the format (YAML, JSON,
    # dotenv, INI, binary), so a byte search is a cheap pre-filter; filestatus
    # then rules out plain files that merely mention the key, like .sops.yaml.
    try:
        with open(file_path, "rb") as f:
            if pubkey.encode() not in f.read():
                return False
    # rotate walks arbitrary directories, so unreadable files are expected here
    # and simply are not sops-encrypted with this key.
    except OSError:
        return False
    return sops_filestatus_encrypted(file_path)


def rotate_secrets(path, old_keypath, new_keypath, sops_config=None, pq_warning=True):
    old_pk, old_sk = get_age_keys_from_1password(old_keypath)
    new_pk, _ = get_age_keys_from_1password(new_keypath)
    if old_pk == new_pk:
        raise ValueError("Old and new key paths hold the same age key")
    # Only the target matters: rotating away from a classic key is the fix.
    warn_if_classic(new_pk, new_keypath, pq_warning)
    rotated = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d != ".git"]
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            # A symlink may point outside `path`, and the atomic replace would
            # turn it into a regular file.
            if os.path.islink(fpath) or not os.path.isfile(fpath):
                continue
            if is_sops_encrypted_with_pubkey(fpath, old_pk):
                print(f"Rotating secret in {fpath}")
                rotate_file(fpath, old_sk, new_pk, sops_config)
                rotated += 1
    print(f"Rotated {rotated} file(s)")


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
            pk, _ = get_age_keys_from_1password(args.keypath)
            warn_if_classic(pk, args.keypath, pq_warning)
            sops_encrypt(args.file, pk, args.sops_config)
        elif args.command == "decrypt":
            pk, sk = get_age_keys_from_1password(args.keypath)
            warn_if_classic(pk, args.keypath, pq_warning)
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
    except FileNotFoundError as e:
        # Raised by subprocess when op, sops or age-keygen is not on PATH.
        print(f"Error: {e.strerror}: {e.filename}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        # No command line here carries the private key; it only ever goes
        # over stdin or a pipe.
        print(f"External command failed: {' '.join(e.cmd)}", file=sys.stderr)
        stderr = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else e.stderr
        if stderr:
            print(f"Error output: {stderr.strip()}", file=sys.stderr)
        sys.exit(e.returncode or 1)


if __name__ == "__main__":
    main()
