# Wazuu

Wazuu is a small command-line auditor for checking object-level authorization
issues (IDOR/BOLA) on APIs you are authorized to test. It compares a known
object owner's access with access from a separate test account.

Wazuu is intentionally scoped: it only sends `GET` requests for IDs provided
by you, to one exact origin you explicitly allow. It does not discover or
enumerate identifiers, crawl an API, alter data, or save response bodies.
Each run is limited to 100 cases; requests are sequential and delayed by
default. Redirects are not followed.

## Requirements

- Python 3.10 or newer
- Two distinct bearer tokens for accounts you control: the object owner and a
  separate test account

## Install

```sh
python -m pip install .
```

Or run directly from a checkout:

```sh
python -m wazuu --help
```

## Prepare known test cases

Create `cases.json` with IDs from a system and test accounts you control:

```json
[
  {
    "id": "object-owned-by-account-a",
    "owner_token_env": "WAZUU_OWNER_A_TOKEN"
  },
  {
    "id": "object-owned-by-account-b",
    "owner_token_env": "WAZUU_OWNER_B_TOKEN",
    "test_token_env": "WAZUU_TEST_B_TOKEN"
  }
]
```

`test_token_env` is optional when `--test-token-env` supplies one shared test
account. Use it to select a different controlled test account for each object.
Put tokens in environment variables rather than command-line arguments:

```sh
export WAZUU_TEST_TOKEN='token-for-a-separate-test-account'
export WAZUU_OWNER_A_TOKEN='owner-a-token'
export WAZUU_OWNER_B_TOKEN='owner-b-token'
export WAZUU_TEST_B_TOKEN='token-for-a-separate-test-account-b'
```

## Run an audit

The endpoint must be a read-only `GET` route with exactly one `{id}` marker.
The marker can identify a path segment or an existing query parameter
(e.g. a user/account ID or a file/download ID). The origin must match exactly,
including scheme and port:

```sh
python -m wazuu audit \
  --url-template 'https://app.example.test/account?userId={id}' \
  --allow-origin 'https://app.example.test' \
  --cases cases.json \
  --test-token-env WAZUU_TEST_TOKEN \
  --delay 1 \
  --i-have-authorization \
  --output report.json
```

For an API using a custom key header instead of bearer auth:

```sh
python -m wazuu audit \
  --url-template 'https://api.example.test/v1/items/{id}' \
  --allow-origin 'https://api.example.test' \
  --cases cases.json \
  --auth-header X-API-Key \
  --auth-prefix '' \
  --i-have-authorization
```

Preview the exact origin, request budget and required environment variable
names without reading credentials or sending requests:

```sh
python -m wazuu audit \
  --url-template 'https://api.example.test/v1/items/{id}' \
  --allow-origin 'https://api.example.test' \
  --cases cases.json \
  --dry-run \
  --i-have-authorization
```

Exit status is `0` when no candidate was found, `1` when at least one
possible IDOR is reported, and `2` for invalid input or request errors.

## Audit statique du code source

Wazuu peut aussi analyser localement les handlers `route.ts` du Next.js App
Router, sans identifiant ni trafic réseau. Il cherche les écarts entre handlers
qui touchent le même modèle Prisma, service ou ressource nommée dans la route
(profils utilisateurs, comptes, fichiers, téléchargements), puis compare les
signaux d’autorisation visibles dans leurs requêtes ou appels de garde :

```sh
wazuu source-audit ./src \
  --min-confidence medium \
  --fail-on high \
  --format sarif \
  --output source-audit.sarif
```

Un finding confirmé comme faux positif peut être supprimé directement au-dessus
du handler avec une justification obligatoire :

```ts
// wazuu:ignore-next-line -- Cette lecture est publique par conception.
export async function GET() {
  // ...
}
```

Les éléments supprimés restent listés dans `suppressed_findings` avec leur
raison; ils ne sont pas inclus parmi les findings SARIF actifs.

Le scanner ignore `node_modules`, les répertoires de build et les tests. Il
reconnaît les handlers Next.js exportés `GET`, `HEAD`, `POST`, `PUT`, `PATCH`
et `DELETE`, les paramètres de route entre crochets, les appels de requête
Prisma courants, les méthodes de services courantes et quelques noms explicites
de vérification d’accès. Les
résultats sont des pistes heuristiques, jamais une preuve : un helper, un
middleware ou une convention de propriété non reconnu peut produire un faux
positif ou masquer une lacune. Vérifie chaque finding à la main. Le support
NestJS, Express et les autres frameworks n’est pas inclus.

## Interpret results

- `possible_idor`: the owner received 2xx and the separate test account also
  received 2xx, with any configured response markers satisfied. Review the
  finding manually; a 2xx alone is not conclusive proof.
- `access_denied`: the owner received 2xx and the test account received 401,
  403, or 404, or its response matched `--denied-text`.
- `inconclusive`: results did not establish either outcome (for example, the
  owner could not access the object, or the test returned a redirect/server
  error).

Reports contain only case numbers, HTTP status codes, and marker-match
booleans; object IDs, tokens, marker strings, and response bodies are never
written to the report. Treat reports and target configuration as
security-sensitive nonetheless.

Use `--format sarif --output report.sarif` for a SARIF 2.1.0 report containing
only possible IDOR candidates and minimal status-code evidence. The default
JSON report also includes denied and inconclusive cases.

## Reduce false positives with response markers

Some APIs return HTTP 200 for both successful reads and authorization errors.
Add literal markers to distinguish those responses:

```sh
python -m wazuu audit \
  --url-template 'https://api.example.test/v1/items/{id}' \
  --allow-origin 'https://api.example.test' \
  --cases cases.json \
  --success-text '"itemId"' \
  --denied-text 'access denied' \
  --i-have-authorization
```

When either marker is configured, Wazuu inspects at most 64 KiB of textual
response content in memory. It never writes or reports response bodies or the
marker strings. If a marker cannot be confirmed because the response is
unsupported or truncated, the result is `inconclusive` rather than a guess.
Matching is literal and case-insensitive; regular expressions are
intentionally not evaluated.

Only test systems and accounts for which you have explicit permission.

The result model takes inspiration from [AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix),
[Autorize](https://github.com/Quitten/Autorize), and
[AuthMatrix-Reloaded](https://github.com/JoyGhoshs/AuthMatrix-Reloaded),
particularly their multi-identity comparisons, configurable response-based
checks, and explicit uncertain verdicts. The local source-audit mode takes
inspiration from [idorbite](https://github.com/zuhairhalawa/idorbite)'s
sibling-handler gap heuristic; it is independently implemented in Python and
does not embed or execute third-party source. Wazuu keeps network requests
explicitly enumerated and read-only.

## Run tests

```sh
python -m unittest discover -s tests -v
```
