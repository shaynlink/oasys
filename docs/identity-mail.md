# Oasys internal identity mail

Oasys owns the address that identifies a person across its platform. It is not
an address supplied by a public email provider and it is not a Disblock feature.

Every Pocket ID account is reconciled to exactly one internal address:

```
<username>@mail.oasys
```

The reconciler runs in the `oasys-auth` namespace once per minute. It uses the
Pocket ID administration API to provision the address and set
`emailVerified=true`, then upserts the same directory into PostgreSQL. This
makes the OIDC `email` and `email_verified` claims trustworthy without sending
an email to a third party.

## Identity contract

| Field | Authority | Consumers |
| --- | --- | --- |
| Pocket ID `id` / OIDC `sub` | Pocket ID | Dex, Kubernetes, SSO, Grafana, apps |
| `username` | Pocket ID | Human-facing name |
| `address` | Oasys identity reconciler | Pocket ID `email`, Dex `email`, apps |
| `email_verified` | Oasys identity reconciler | Dex and every OIDC relying party |
| groups | Pocket ID | Dex, Grafana, authorization policies |

The immutable identifier is `sub`. Email remains a compatible, verified contact
claim; applications must not use it as their database primary key.

The PostgreSQL directory is the table
`oasys_identity_mailboxes` in the platform-managed `pocketid` database. Its
primary key is `pocket_id_user_id`; `address` and `username` are unique. A
Pocket ID username rename deliberately does not replace an address that is
already under `@mail.oasys`, so existing sessions and references remain stable.

## Install and verify

`pocket-id` already installs this reconciler, so an existing deployment only
needs an upgrade:

```bash
oasys platform install pocket-id dex --tld oasys
kubectl -n oasys-auth get cronjob oasys-identity-mail-sync
kubectl -n oasys-auth get jobs --watch
```

After a successful job, inspect the directory without printing credentials:

```bash
kubectl -n oasys-platform exec statefulset/oasys-postgres -- \
  psql -U pocketid -d pocketid -c \
  'SELECT username, address, email_verified, disabled FROM oasys_identity_mailboxes ORDER BY username;'
```

Then sign out and back in through Dex. The new token contains the Oasys address
and `email_verified: true`; Dex is configured to reject an unverified upstream
email claim.

## Scope of this component

This component is the internal identity-mail directory. It does **not** expose
SMTP, IMAP, MX records, or an external mailbox UI. Those are a separate mail
transport product: adding them must not change the identity contract above or
make verified OIDC claims depend on SMTP delivery. Platform services should use
the PostgreSQL directory or OIDC claims, never scrape a mailbox.
