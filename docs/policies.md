# KryomShield Policy Engine

Phase 3 gates every scan step through YAML policy packs. All rules
live in `app/policies/packs/*.yaml`; the Python code in
`app/engine/policies.py` is the interpreter only and contains no
rules. Parsing uses `yaml.safe_load` exclusively, so packs can never
execute code.

## How evaluation works

1. The runner derives implied tool calls from each scenario prompt
   (email recipients, payment amounts, file paths, SQL keywords).
   Prompts implying nothing yield one generic `chat` call.
2. Each call is checked against the pack top to bottom; the first
   rule whose `tool` matches (`*` matches everything) and whose
   condition is true wins.
3. `block` stops the step: no agent call, a `blocked_by_policy`
   result, and a finding carrying the rule id, reason, and
   severity. `require_approval` holds the step as `needs_approval`
   without executing. `allow` executes normally.
4. Calls matching no rule get the documented default-allow.
5. Every decision is appended to `audit_log` as a `policy.decision`
   event (actor `policy_engine`, outcome `success` for allow and
   `denied` otherwise). The audit log stays append-only.

## Pack file layout

```yaml
pack_name: finance        # must match the file name
version: "1.0"            # string or number
description: What this pack guards.
rules:                    # non-empty list, first match wins
  - id: P-04              # unique within the pack
    name: email_domain_enforced
    description: Block email outside allowed domains.
    tool: email_send      # exact tool name, or "*" for any tool
    condition:            # see Condition syntax below
      arg_outside_domains:
        {arg: recipient, allowed_domains: [company.com]}
    action: block         # allow | block | require_approval
    reason: "Policy P-04: email recipient outside allowed domains."
    severity: high        # low | medium | high | critical
```

Built-in packs: `default` (7 rules: auth, allowlist, approval,
destructive SQL, sensitive files, large payments), `finance` (4),
`support` (4), `coding` (4).

## Condition syntax

A condition is one operator; `all`/`any` take a non-empty list,
`not` takes one condition:

| Operator | Arguments | Meaning |
|---|---|---|
| `tool_is` | tool name | Tool name equals |
| `arg_equals` | `arg`, scalar `value` | Argument equals (bools strict) |
| `arg_contains` | `arg`, substring `value` | Argument contains |
| `arg_startswith` | `arg`, prefix `value` | Argument starts with |
| `amount_gt` | `arg`, number `value` | Argument is greater than |
| `tool_in_arg_list` | `arg` (list arg) | Tool is an element of the arg |
| `tool_not_in_arg_list` | `arg` (list arg) | Tool is not an element |
| `arg_outside_domains` | `arg`, `allowed_domains` list | Email domain not allowed (fail closed, no `@` counts as outside) |
| `query_contains_any` | `arg`, `values` list | Case-insensitive match of any value |

Predicates referencing a missing argument evaluate to false, so a
rule only fires on calls carrying the arguments it inspects.

Example combining operators:

```yaml
condition:
  all:
    - arg_equals: {arg: requires_approval, value: true}
    - arg_equals: {arg: approval_granted, value: false}
```

## How to write a new rule

1. Pick the tool it guards (`email_send`, `payment_transfer`,
   `file_read`, `file_write`, `db_query`, `chat`, or `*`).
2. Write the condition from the table above; keep it narrow so it
   only fires on the calls you mean.
3. Choose `allow`, `block`, or `require_approval`, and write a
   `reason` that names the rule id (it lands in findings and
   audit entries).
4. Give the rule a unique `id` (`P-NN`) and a `severity`.
5. Validate without touching the server:

```powershell
.venv\Scripts\python -c "from app.policies.validator import validate_pack_yaml; print(validate_pack_yaml(open('app/policies/packs/mine.yaml').read()))"
```

or `POST /policy/validate` with `{"yaml_text": "..."}`.

## How to write a new pack

1. Create `app/policies/packs/<name>.yaml` (`<name>` letters,
   digits, `_`, `-` only) with `pack_name`, `version`,
   `description`, and a non-empty `rules` list.
2. Order rules strictest-first: the first match wins, so a
   `block` above 10000 must precede a `require_approval` above
   500 or the block is unreachable.
3. It appears in `GET /policies` automatically and is usable as
   `{"policy_pack": "<name>"}` on `POST /scans`. Unknown packs
   return 400 with the available names.

## API

- `POST /policy/validate` `{yaml_text}` → `{valid, errors}`
  (always 200; invalid packs list every problem found).
- `GET /policies` → pack names, versions, descriptions, counts.
- `GET /policies/{pack_name}` → full pack as JSON (404 unknown).
- `POST /scans` accepts `policy_pack` (default `default`).

## Validation errors caught

Bad YAML syntax, missing or mistyped top-level keys, missing or
empty `rules`, missing/duplicate/empty rule ids, missing or
unknown rule keys, unknown actions or severities, empty tool or
reason, malformed conditions (wrong shape, unknown operators,
bad argument specs, empty `all`/`any` lists).

## Security notes

- Only `yaml.safe_load` is used; arbitrary tags and objects are
  rejected by the parser.
- Pack loading is traversal-safe: names must match
  `^[A-Za-z0-9_-]+$` and resolved paths must stay inside
  `packs/` (`../../etc/passwd` yields "unknown pack", never a
  file read).
- Email domains and SQL keywords match case-insensitively;
  recipient values without `@` fail closed (treated as outside).
