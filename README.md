# Vulnerability Scanner — JWT + IDOR

Two focused testers in one tool:

1. **JWT analyzer** — decodes a token, checks it for common weaknesses
   offline, and (optionally) actively tests forged tokens against a live
   endpoint you're authorized to test.
2. **IDOR tester** — given two or more authenticated sessions and a list of
   endpoints/IDs, cross-tests every session against every ID and flags cases
   where a session can reach an object it shouldn't own.

Both tested against a deliberately vulnerable local Flask harness during
development — see "How this was verified" below.

## JWT analyzer

### Offline checks (always run, no network needed)
- `alg: none` in the header (if the server honors this, signature
  verification can be bypassed by stripping the signature entirely)
- Missing `exp` claim
- **Weak HMAC secret brute force** — tries the token's signature against a
  built-in wordlist of ~35 common JWT secrets (`wordlists/common_jwt_secrets.txt`,
  bring your own with `--wordlist`)
- Sensitive-looking keys in the payload (JWT payloads are base64, not
  encrypted — anyone who can read the token can read these)

### Active checks (only with `--test-url`, on a target you're authorized to test)
- **`alg: none` acceptance** — forges an unsigned token with the same
  payload and sends it to your endpoint; compares the response against an
  unauthenticated baseline to confirm whether it was actually accepted
- **RS256→HS256 algorithm confusion** (`--public-key server_public.pem`) —
  signs a forged token with HS256 using the server's own RSA public key as
  the HMAC secret. This works because some JWT libraries use the same
  function to verify both algorithms and the public key isn't meant to be
  secret — but if the server doesn't pin the expected algorithm, this
  becomes a full auth bypass.

```bash
# Offline only
python main.py jwt --token "eyJhbGci..."
python main.py jwt --token-file token.txt

# Offline + active alg:none test
python main.py jwt --token "eyJhbGci..." --test-url https://api.example.com/me

# + algorithm confusion test
python main.py jwt --token "eyJhbGci..." --test-url https://api.example.com/me --public-key server_public.pem

# Custom wordlist, custom header name, verbose
python main.py --verbose jwt --token "eyJhbGci..." --wordlist my_wordlist.txt --test-header X-Auth-Token
```

## IDOR tester

Define your sessions (authenticated identities + what they own) and targets
(URL templates + the full ID range to test) in a YAML config — copy
`config.example.yaml` to `config.yaml` and fill in real values.

The tool then requests every `(target, id)` combination using every
session's credentials and flags:
- **Critical** — a session successfully accessed an object declared as
  belonging to a *different* session (confirmed cross-user IDOR)
- **Medium** — a session successfully accessed an object with no declared
  owner (possible enumeration — verify manually)
- **Low** — same status code across sessions for the same ID, but different
  response content (could be expected personalization, could be a subtler
  leak — flagged for manual review)

```bash
python main.py idor --config config.yaml
python main.py idor --config config.yaml --delay 0.5   # be gentler on the target
```

**Import note:** `modules/burp_import.py` has stubs for pulling targets
from a Burp Suite or ZAP export instead of hand-writing YAML — not
implemented yet, but the config shape it needs to produce is documented
there so it's a clean extension point later.

## Running in GitHub Codespaces

```bash
pip install -r requirements.txt   # happens automatically via postCreateCommand
python main.py jwt --token "..."
python main.py idor --config config.yaml
```

## Output

Same pattern as the other tools in this series:
- `data/<label>/<timestamp>.json` — full structured result
- `reports/<label>_<timestamp>.md` and `.pdf` — human-readable reports
- `logs/<jwt|idor>.log` — run log

## How this was verified

Built a deliberately vulnerable local Flask app during development with:
- A JWT verifier that accepts `alg: none` and uses a weak secret (`supersecret`)
- A profile endpoint that checks "is this a valid token" but not "does this
  token's owner actually own this specific object ID"

Confirmed:
- Offline brute force correctly recovered the weak secret from the built-in wordlist
- Active test correctly got a 401 baseline, then a 200 with the forged
  `alg: none` token — confirmed exploitable, not just theoretical
- IDOR tester correctly flagged all 4 cross-session accesses as critical
  when userA's token was used against userB's object IDs and vice versa

## Scope and legality

Only point the active JWT tests and the IDOR tester at targets you're
authorized to test — your own infrastructure, or a program where you're an
approved researcher (e.g. your HackerOne scope). The offline JWT analysis
(decode, brute force against a token you already have) doesn't touch a live
target and carries no such restriction, but what you *do* with a cracked
secret is subject to the same authorization requirement as everything else
in this series.
