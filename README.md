# bitrix-cli

CLI for the Bitrix24 REST API. Currently only authorization is implemented — the `auth` command group.

## Installation

```bash
uv sync --group dev
```

## Quick start

The first login uses the application's client_id / client_secret (a browser will open):

```bash
bitrix-cli auth login -i local.xxxxx -s <secret> -d example.bitrix24.ru
```

If there is no browser (server, WSL, CI), pass the cookie of an authorized portal session —
the CLI will then walk `/oauth/authorize/` itself and pick up `code` from the redirect:

```bash
bitrix-cli auth login -i local.xxxxx -s <secret> -d example.bitrix24.ru --ask-cookie
```

`--ask-cookie` prompts for the value in the terminal (input hidden); the non-interactive
equivalent is `--cookie 'PHPSESSID=…; BITRIX_SM_LOGIN=…'` or the `BITRIX_COOKIE` variable. Grab the
header from DevTools → Network → any request to the portal → Request Headers → `Cookie`. The cookie
is not stored in the profile: it lives for hours and goes stale before the token does.

After that the token is refreshed without a browser:

```bash
bitrix-cli auth refresh                 # uses the saved profile
bitrix-cli auth get                     # returns a live token from cache, or refreshes it
```

Pull the token into a variable:

```bash
TOKEN=$(bitrix-cli auth get --field access_token)
eval "$(bitrix-cli auth get -f env)"
```

## Commands

| Command | What it does |
|---|---|
| `auth get` | Live token from the profile → refresh via refresh_token → full authorization |
| `auth login` | `authorization_code` scenario only: browser or `--cookie` |
| `auth refresh` | `refresh_token` scenario only |
| `auth show` | Saved profile (secrets masked, `--reveal` shows them in full) |
| `auth logout` | Delete the profile |
| `auth profiles` | List profiles |

Parameter sources, in priority order: **flag → environment variable
(`BITRIX_CLIENT_ID`, `BITRIX_CLIENT_SECRET`, `BITRIX_REFRESH_TOKEN`, `BITRIX_DOMAIN`,
`BITRIX_COOKIE`, …) → saved profile**.

Multiple portals — via `--profile`:

```bash
bitrix-cli auth login -p staging -i local.yyy -s <secret> -d staging.bitrix24.ru
bitrix-cli auth get -p staging
```

## Output

`--format json` (default), `env`, `plain`, `table`; `--field <name>` prints a single value.
The result always goes to **stdout**, progress and errors to **stderr**, so the output can be
safely substituted into `$(...)`.

## Exit codes

`0` success · `2` missing parameters · `3` OAuth error · `4` network ·
`5` profile/storage · `6` callback timeout or denial in the browser.

## Storage

`~/.bitrix-cli/credentials.json` (overridden by `BITRIX_CLI_HOME`), permissions `0600`,
atomic write. Bitrix issues a **new** refresh_token on every refresh — the CLI overwrites it
in the profile, and the old one becomes invalid.

## Tests

```bash
uv run pytest
```

Full spec: [docs/spec-auth.md](docs/spec-auth.md).
