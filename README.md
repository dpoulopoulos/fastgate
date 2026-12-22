# fastgate

User authentication for FastAPI backends, built on OpenID Connect (OIDC).

fastgate aims to give Python what [better-auth](https://www.better-auth.com/)
gives JavaScript: a small library that adds sign-in to your app without a
separate auth service.

> [!WARNING]
> fastgate is in early development. It has no features yet, and the API will
> change.

## Goals

- Sign in with any OIDC provider (Google, Microsoft, Keycloak, and others).
- Plug into FastAPI with a few lines of code.
- Safe defaults, full type hints.

## Development

fastgate uses [uv](https://docs.astral.sh/uv/) and supports Python 3.11 and
newer.

```bash
git clone git@github.com:dpoulopoulos/fastgate.git
cd fastgate
uv sync
```
