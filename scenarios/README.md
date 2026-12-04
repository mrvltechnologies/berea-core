# scenarios

Each directory holds a `scenario.json` contract and a synthetic `project/`. The projects are original fixtures, not taken from any real application.

| Scenario | Control | Expectation |
|---|---|---|
| `postgres-open-policy` | Positive | `PG-RLS-003`, `PG-FN-001`, `PG-FN-002` and `PG-RLS-001` are reported |
| `postgres-hardened` | Negative | None of those rules, nor `PG-RLS-004` or `PG-GRANT-001`, is reported |
| `android-unsafe-manifest` | Positive | `AND-MAN-001` to `AND-MAN-004` are reported, and the launcher activity is not reported |
| `android-hardened-manifest` | Negative | No `AND-MAN-001` to `AND-MAN-005` |

Run one:

```sh
berea-community scenario scenarios/postgres-hardened/scenario.json
```

The command prints each check and exits with 0 if all checks pass, or 1 if any fails.

A scenario must list the analyzers it relies on in `require_analyzers`. If a required analyzer did not run, the scenario fails. This stops an "expected absent" check from passing just because nothing looked. The schema is documented in `src/berea_community/scenario.py`.

A passing scenario shows that these rules behaved as declared on this input. It is not a certification of any software.
