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
    "owner_token_env": "WAZUU_OWNER_B_TOKEN"
  }
]
```

Put tokens in environment variables rather than command-line arguments:

```sh
export WAZUU_TEST_TOKEN='token-for-a-separate-test-account'
export WAZUU_OWNER_A_TOKEN='owner-a-token'
export WAZUU_OWNER_B_TOKEN='owner-b-token'
```

## Run an audit

The endpoint must be a read-only `GET` route with exactly one `{id}` marker.
The origin must match exactly, including scheme and port:

```sh
python -m wazuu audit \
  --url-template 'https://api.example.test/v1/items/{id}' \
  --allow-origin 'https://api.example.test' \
  --cases cases.json \
  --test-token-env WAZUU_TEST_TOKEN \
  --delay 1 \
  --i-have-authorization \
  --output report.json
```

Exit status is `0` when no candidate was found, `1` when at least one
possible IDOR is reported, and `2` for invalid input or request errors.

## Interpret results

- `possible_idor`: the owner received 2xx and the separate test account also
  received 2xx. Review the finding manually; the tool does not read or retain
  response bodies, and a 2xx alone is not conclusive proof.
- `access_denied`: the owner received 2xx and the test account received 401,
  403, or 404.
- `inconclusive`: results did not establish either outcome (for example, the
  owner could not access the object, or the test returned a redirect/server
  error).

Reports contain only case numbers and HTTP status codes; object IDs and tokens
are not written to the report. Treat reports and target configuration as
security-sensitive nonetheless.

Only test systems and accounts for which you have explicit permission.

## Run tests

```sh
python -m unittest discover -s tests -v
```
