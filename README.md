# sops-age-op

Encrypt and decrypt files with [SOPS](https://github.com/getsops/sops) using an
[age](https://age-encryption.org) key that lives in 1Password. The key is read
from 1Password for each run and never written to your disk.

> [!WARNING]
> `encrypt` and `decrypt` work in place: they overwrite the file you pass.
> Use `decrypt --stdout` to read a secret without writing it to disk.

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Key paths](#key-paths)
- [Key types](#key-types)
- [How the private key is handled](#how-the-private-key-is-handled)
- [Development](#development)

## Requirements

- Python 3.11+
- [1Password CLI (`op`)](https://developer.1password.com/docs/cli/get-started), signed in
- [sops](https://github.com/getsops/sops) 3.10+ (3.12+ to use post-quantum keys, see [Key types](#key-types))
- [age](https://age-encryption.org) (`age-keygen`) for every command except `decrypt`: 1.3+ for
  post-quantum keys, which `create` generates unless you pass `--classic`; any version for classic keys

## Quick start

```bash
eval $(op signin)

# Generate a key and store it in 1Password; prints the public key
python3 sops_age_op.py create -k op://Private/my-sops-key

python3 sops_age_op.py encrypt -k op://Private/my-sops-key secrets.yaml
python3 sops_age_op.py decrypt -k op://Private/my-sops-key secrets.yaml

# Or print the plaintext and leave the file encrypted
python3 sops_age_op.py decrypt --stdout -k op://Private/my-sops-key secrets.yaml
```

## Commands

Run `python3 sops_age_op.py <command> --help` for the full option list. Every
command also accepts `--no-pq-warning`, see [Key types](#key-types).

### `create`: generate a key in 1Password

```bash
python3 sops_age_op.py create -k KEY_PATH [-t TAGS] [--classic]
```

| Option | Description |
|---|---|
| `-k`, `--keypath` | `op://vault/title`: the item to create, which must not exist yet. The key goes into its `password` field. |
| `-t`, `--tags` | Comma-separated 1Password tags. |
| `--classic` | Generate a classic X25519 key instead of a post-quantum one. |

The item is created with the `Password` category, and the public key is printed.

### `encrypt`: encrypt a file in place

```bash
python3 sops_age_op.py encrypt -k KEY_PATH [--sops-config PATH] FILE
```

`--sops-config` points sops at a `.sops.yaml`, for example for `encrypted_regex`
in `creation_rules`. Without it, sops looks for `.sops.yaml` from the current
directory upwards.

### `decrypt`: decrypt a file in place or to stdout

```bash
python3 sops_age_op.py decrypt -k KEY_PATH [--stdout] FILE
```

With `--stdout`, the plaintext goes to standard output and the file stays
encrypted. sops writes it directly, so it never passes through this script.
Warnings go to standard error, so piping the output stays safe:

```bash
python3 sops_age_op.py decrypt --stdout -k KEY_PATH secrets.yaml | yq .data.password
```

### `rotate`: re-encrypt a directory to a new key

```bash
python3 sops_age_op.py rotate -o OLD_KEY_PATH -n NEW_KEY_PATH -p DIR [--sops-config PATH]
```

- Re-encrypts every file under `DIR` that is encrypted with the old key, in any
  format sops supports (YAML, JSON, dotenv, INI, binary).
- Skips symlinks and `.git` directories.
- Makes the new key the file's only recipient. Settings such as
  `encrypted_regex` come from your sops config, not from the old file.
- Exits with an error if it cannot read or rotate a path, or if a file looks
  encrypted with the old key but its name hides its format (`secrets.yaml.enc`,
  no extension). It lists those paths and still rotates the rest. Keep the old
  key until `rotate` exits without an error.
- Names unencrypted files that contain the old public key, such as a
  `.sops.yaml`, so you can update them by hand.
- Keeps the plaintext in memory and replaces each file atomically. If
  re-encryption fails, the file keeps its old ciphertext.

## Key paths

| Form | Field used |
|---|---|
| `op://vault/title` | `password` |
| `op://vault/title/field` | `field` |
| `op://vault/title/section/field` | `field` in `section` |

`create` only writes to the `password` field, because 1Password rejects a
Password item without one. `encrypt`, `decrypt` and `rotate` read any field.

The field may hold the `age-keygen` output, with or without its comment lines,
or just the `AGE-SECRET-KEY-...` line, but only one key. The public key is always derived from the
secret key, never read from the comments.

## Key types

`create` generates a **post-quantum hybrid key** (ML-KEM-768 + X25519) by
default: `AGE-SECRET-KEY-PQ-1...`, with an `age1pq1...` recipient of about 2 kB.
It protects today's ciphertext against a future quantum computer.

Every tool that decrypts the files needs sops 3.12 or newer, the first release
built with age 1.3; this was tested with sops 3.12.1 and 3.13.3. Before switching a
repository, check every place that decrypts its files, including CI jobs and
deployment tools that bundle their own sops. Otherwise create the key with
`--classic`.

`encrypt`, `decrypt` and `rotate` work with both key types. With a classic key
they print a warning on standard error that suggests moving to a post-quantum
key (`create`, then `rotate`); `rotate` warns only when the *new* key is
classic. To silence it, pass `--no-pq-warning`, or set
`SOPS_AGE_OP_NO_PQ_WARNING=1`, for example while consumers still need classic
keys.

## How the private key is handled

The private key never appears on a command line (where `ps` shows it to every
local user), in an environment variable, in an error message or on disk:

- `create` hands the new item to `op item create` as JSON on stdin.
- `decrypt` and `rotate` pass the key to sops through an inherited pipe
  (`SOPS_AGE_KEY_FILE=/dev/fd/N`) instead of `SOPS_AGE_KEY`, so nothing sops
  starts inherits it. A `SOPS_AGE_KEY` or `SOPS_AGE_KEY_FILE` in your
  environment is ignored: only the 1Password key is used.
- `rotate` decrypts to memory and writes only the re-encrypted file.

`decrypt` writes plaintext into the file by design.

## Development

Needs [uv](https://docs.astral.sh/uv/), plus sops and age for the end-to-end
tests. CI runs them twice: the oldest supported Python with the oldest supported
sops, and the newest of both.

```bash
uv sync --extra dev
uv run pre-commit install
uv run pytest
```

The end-to-end tests run the CLI against real sops and age with a fake `op`
that keeps its items in a JSON file. They also fail if any external command
receives the private key on its command line or in its environment. They do
not talk to 1Password, so a change to how `op` is called needs a manual check
against a real vault.

Every dev tool's version comes from `uv.lock`, and the pre-commit hooks run them
through `uv run`, so the hooks and CI always use the same versions.
