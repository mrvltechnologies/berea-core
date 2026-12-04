# examples

The [scenarios](../scenarios/) directory holds credential-free sample projects. Here is how to scan one of them, after installing from the repository root (see the main README):

```sh
berea-community scan scenarios/postgres-open-policy/project --fail-on moderate
```

The text output lists each analyzer's status and four findings, then the command exits with code 1:

```
Berea Core 0.1.0a1 scan (working-tree)
  postgres-policy   ran (4 findings)
  swift-source      ran (0 findings)
  android-manifest  ran (0 findings)
  ios-config        unavailable - no Info.plist, entitlements file or XcodeGen spec in the selected scope
  next-headers      unavailable - no next.config file in the selected scope
Findings: 4 {'moderate': 2, 'strong': 2}
  [strong] PG-RLS-003 db/migrations/001_notes.sql:11 - Policy notes_insert_any on public.notes allows INSERT with an always-true predicate
  [strong] PG-FN-001 db/migrations/001_notes.sql:16 - SECURITY DEFINER function public.purge_notes does not pin search_path
  [moderate] PG-FN-002 db/migrations/001_notes.sql:16 - SECURITY DEFINER function public.purge_notes has no declared EXECUTE revocation for anon, public
  [moderate] PG-RLS-001 db/migrations/001_notes.sql:21 - Table public.audit_log has no row level security enabled in the declared schema
Security conclusion: not established. Findings are observations to verify.
```

Scanning `scenarios/postgres-hardened/project` with the same options reports no findings and exits with code 0.

To keep the full evidence report, add `--json-out report.json`. For code-scanning tools that accept SARIF, add `--sarif-out report.sarif`.
