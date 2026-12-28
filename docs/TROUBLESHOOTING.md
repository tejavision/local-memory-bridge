# Troubleshooting

Common first-run failures, in the order people usually hit them. Every entry
is symptom → cause → fix. Use synthetic examples only in public reports:
never paste keys, vault files, client configuration, or real histories.

## The tools don't appear in the client

**Symptom:** the client starts, but none of the eight tools (`memory_search`,
`memory_get`, `memory_save`, `memory_status`, `handoff_read`,
`handoff_write`, `task_list`, `task_update`) is available.

**Cause:** the server is not registered in that client's configuration, it was
registered with a different `--project` scope than you expect, or the client
has not picked up the new registration yet.

**Fix:**

1. Check the registration for your client against
   [llms-install.md](../llms-install.md) — each client has its own config
   file and its own `--client` label.
2. Confirm the `--project` value in the registration matches the project you
   initialized (`lmb --project shared init` in the quickstart).
3. Reload the MCP servers, or fully restart the client, after registering.
   Registration alone does not make tools appear in an already-running
   client.

## `portable_restore_requires_vault_key` or `portable_restore_key_mismatch`

**Symptom:** `lmb restore` on Linux or macOS reports
`portable_restore_requires_vault_key` or `portable_restore_key_mismatch` and
creates no destination directory.

**Cause:** a portable backup contains the vault key it was made with, and
non-Windows systems take the current vault key from `LMB_VAULT_KEY`. Restore
refuses when the variable is unset or holds a key that differs from the
backup's key. The destination is not created on either error.

**Fix:** export the `LMB_VAULT_KEY` that was used to create the backup, then
run `restore` again. A different key cannot be re-encrypted from the backup
alone; use the original key and backup password together.

## `invalid_env_key_not_base64`, or startup refuses on Linux/macOS/container

**Symptom:** on a non-Windows system, startup fails with
`invalid_env_key_not_base64`, or refuses to run at all.

**Cause:** there is no DPAPI outside Windows, so the vault key must be
supplied explicitly through `LMB_VAULT_KEY`: **standard base64, exactly
32 bytes once decoded**. "Standard" means the `+`, `/` and `=` alphabet. A
urlsafe key (the `-`/`_` alphabet, which some generators and secret managers
emit by default) is rejected with `invalid_env_key_not_base64`. Without the
variable set, non-Windows startup refuses to run — there is no default key,
including in the Docker image.

**Fix:** generate the key with the standard encoder and keep it in a secret
manager:

```bash
export LMB_VAULT_KEY="$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')"
lmb --project shared init
lmb --project shared serve --client claude
```

Never commit the key, and back it up: losing it makes the vault
unrecoverable. Whoever can read the process environment can read the vault,
which is why this mode is an explicit opt-in and weaker than Windows DPAPI.

## The vault was created under a different Windows account

**Symptom:** on Windows, the vault exists but the client cannot open it, or
startup reports a missing key.

**Cause:** the random vault key is wrapped with **current-user** Windows
DPAPI, so only the Windows account that initialized the vault can unwrap it.
If the vault was initialized under one account and the client runs under
another, the key cannot be read. Missing keys are never silently replaced —
that refusal is deliberate, so a wrong account or a lost key can never
quietly turn into a new, empty vault over your data.

**Fix:** initialize and run every client under the same Windows account.
Default storage is `%LOCALAPPDATA%\LocalMemoryBridge`; use `--vault PATH`
only when every client points at the same path, and keep live vaults outside
Git and shared/synced project folders. A raw database copy without its DPAPI
key is not portable, and losing the DPAPI context plus any portable
backup/password is unrecoverable.

## Search returns nothing, or only `match: "relaxed"` results

**Symptom:** `memory_search` finds no record, or every result is marked
`match: "relaxed"`.

**Cause:** search is normalized Arabic/English **whole-word AND** search,
without semantic or fuzzy matching: every query word must appear as a whole
word in the record. When the strict AND match finds nothing at all, the same
words are retried one by one and those fallback results are marked
`match: "relaxed"` with `matched_terms` and `query_terms`. A strict hit is
never mixed with fallback results, so relaxed-only output means no record
contained all your words.

**Fix:** try fewer terms, or the exact whole words you saved. Check
`matched_terms` against `query_terms` to see which words actually matched
before concluding the memory is missing.

## Two clients don't see each other's records

**Symptom:** a decision saved from one client is not found from another.

**Cause:** the clients are not sharing the same scope. Every client sharing
memory must use the same `--project`, the same vault, and (on Windows) the
same user account. A different `--project` or a different `--vault` is a
different, isolated memory by design.

**Fix:** compare the registration of both clients: same `--project` value,
same `--vault` path (or both on the default), same Windows account. Note
that `--client` is only a provenance label stored on records — a different
label does not isolate records. Run `lmb serve --help` to see which labels
your installed version accepts.

## What to include in a bug report

Include:

- your operating system and Python version (3.12 or newer is required);
- the installed version (`pip show local-memory-bridge`) and how you
  installed it (PyPI, `uvx`, or from source);
- the client and its `--client` label, and the `--project` scope (the name
  is fine — it is not a secret);
- the exact error code or message, for example `invalid_env_key_not_base64`;
- a sanitized transcript with synthetic data that reproduces the problem.

Never include keys (`LMB_VAULT_KEY` or DPAPI material), vault files or
database copies, client configuration files, exported notes, or real
histories. If a report needs an example record, invent one.
