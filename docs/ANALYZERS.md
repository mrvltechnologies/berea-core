# Analyzer reference

For 0.2.0, `doctor` reports applicable file shapes and missing prerequisites. Scan coverage distinguishes measured inputs, empty runs and partial results. The optional `offline-osv` analyzer accepts a local OSV JSON snapshot. See [coverage and advisory limits](COMMUNITY_0_2.md).

Every finding carries a `confidence` (`weak`, `moderate` or `strong`) and `security_conclusion: "not-established"`. The confidence says how directly the pattern indicates the defect class. It is not a severity score. Every analyzer also lists its own limitations in the scan report.

## Built-in analyzers

### postgres-policy

Replays `*.sql` files in path order, one directory at a time, and models the declared end state: tables, row level security, policies, grants and `SECURITY DEFINER` functions. Also reads `supabase/config.toml`.

| Rule | Reports |
|---|---|
| `PG-RLS-001` | A `public` table has no row level security, in a schema that uses row level security |
| `PG-RLS-002` | Row level security is enabled but no policy is declared (deny-all for non-owners) |
| `PG-RLS-003` | A write policy has an always-true predicate |
| `PG-RLS-004` | A read policy lets `anon`/`public` read every row |
| `PG-GRANT-001` | A write privilege is granted to `anon` or `public` |
| `PG-FN-001` | A `SECURITY DEFINER` function does not pin `search_path` |
| `PG-FN-002` | A `SECURITY DEFINER` function has no declared `EXECUTE` revocation for `anon`/`public` |
| `SUPA-FN-001` | A Supabase Edge Function disables platform JWT verification |
| `SUPA-FN-002` | A Supabase Edge Function has no explicit `verify_jwt` setting |

### android-manifest

Review of AndroidManifest.xml and network security configuration.

| Rule | Reports |
|---|---|
| `AND-MAN-001` | Application is marked debuggable |
| `AND-MAN-002` | Application data backup is allowed |
| `AND-MAN-003` | Cleartext network traffic is allowed for the whole application |
| `AND-MAN-004` | Component is exported without requiring a permission |
| `AND-MAN-005` | Component has an intent filter but does not declare android:exported |
| `AND-MAN-006` | Exported content provider grants URI permissions |
| `AND-NSC-001` | Network security configuration permits cleartext traffic |
| `AND-NSC-002` | Network security configuration trusts user-installed certificates |

### ios-config

Review of Apple entitlements, Info.plist transport exceptions and XcodeGen specs.

| Rule | Reports |
|---|---|
| `IOS-ATS-001` | App Transport Security is disabled for all connections |
| `IOS-ATS-002` | App Transport Security is disabled for web views or media |
| `IOS-ATS-003` | A domain is allowed to load over cleartext HTTP |
| `IOS-ATS-004` | A domain exception lowers the TLS version or forward secrecy |
| `IOS-ATS-005` | Local-network connections are exempt from App Transport Security |
| `IOS-ENT-001` | get-task-allow is set, so a debugger can attach to the app |
| `IOS-ENT-002` | Keychain or application identifier uses a wildcard |
| `IOS-ENT-003` | Associated domain uses developer or managed mode |
| `IOS-ENT-004` | App Sandbox is switched off |
| `IOS-ENT-005` | Hardened Runtime protection is relaxed |
| `IOS-ENT-006` | Temporary sandbox exception entitlement is requested |
| `IOS-ENT-007` | Default file protection is NSFileProtectionNone |
| `IOS-PLIST-001` | The app's Documents directory is exposed to the Files app and Finder |
| `IOS-PLIST-002` | Custom URL schemes are registered |
| `IOS-PLIST-003` | A secret-like key holds a literal value in Info.plist |

### swift-source

Line-pattern rules over `*.swift` files, skipping comments. They have no AST, types or control flow.

| Rule | Reports | Confidence |
|---|---|---|
| `BEREA-SWIFT-STOREKIT-001` | StoreKit payload is read without verification (unsafePayloadValue) | strong |
| `BEREA-SWIFT-STOREKIT-002` | An unverified StoreKit result appears to be accepted | moderate |
| `BEREA-SWIFT-STORAGE-001` | A credential-like value is written to UserDefaults instead of the Keychain | moderate |
| `BEREA-SWIFT-TLS-001` | Server trust is accepted without evaluation | moderate |
| `BEREA-SWIFT-TLS-002` | A cleartext http:// endpoint is embedded | weak |
| `BEREA-SWIFT-SECRET-001` | A secret-shaped literal is embedded in source | strong |
| `BEREA-SWIFT-SECRET-002` | A Supabase service-role style JWT literal is embedded in source | strong |
| `BEREA-SWIFT-SECRET-003` | A credential-named constant is assigned a long literal | weak |
| `BEREA-SWIFT-ERROR-001` | A thrown error is converted into an empty result (failure becomes indistinguishable from nothing found) | weak |
| `BEREA-SWIFT-ERROR-002` | An error is caught and discarded | weak |
| `BEREA-SWIFT-AUTH-001` | A bearer token is captured once in a stored constant (it will not follow session refresh) | weak |
| `BEREA-SWIFT-WEBVIEW-001` | A web view enables JavaScript bridges or file access from untrusted content | weak |
| `BEREA-SWIFT-CRYPTO-001` | A broken hash is used (MD5/SHA-1) | weak |

### next-headers

Text search of the places a Next.js app normally declares response headers. Nothing is imported or executed.

| Rule | Reports |
|---|---|
| `NEXT-HDR-001` | Security response headers are not declared |
| `NEXT-HDR-002` | Content-Security-Policy allows `unsafe-eval` or `unsafe-inline` |

## Optional third-party analyzers

These run only with `--external-tools`, and only when the program is on `PATH`. A missing program is reported as `unavailable`. Their rule identifiers are the tools' own.

| Analyzer | Program | Reads | Extra opt-in |
|---|---|---|---|
| `shellcheck` | shellcheck | shell scripts (by suffix or shebang) | |
| `yamllint` | yamllint | YAML files except GitHub workflows | |
| `ruff` | ruff | Python (rules F63, F7, F82, B), run with `--isolated` | |
| `pyright` | pyright | Python type checking | |
| `actionlint` | actionlint | `.github/workflows/*` | |
| `pip-audit` | pip-audit | fully pinned `requirements*.txt` / `constraints*.txt` with no pip options | `--allow-network` |
| `npm-audit` | npm | directories with `package-lock.json`, run with `--package-lock-only --ignore-scripts` and the public npm registry | `--allow-network` |
