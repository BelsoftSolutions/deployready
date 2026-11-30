# `deployready policy init`: a draft policy from routes and the data model

```bash
deployready policy init [path] [--print] [--force]
```

Drafts `active.policy` in `.deployready.json` for the active authorization matrix (see AUTHZ.md). The output stays marked `"draft": true`; DeployReady refuses to test a draft until you review it and set `"draft": false`. An existing `active.policy` is never replaced without `--force`. `--print` shows the draft without writing.

## What it reads

- Routes: from the normal code scan (names, admin segments, public-catalog names).
- Data model, to find ownership columns (`user_id`, `owner_id`, `created_by`, `author_id` for users; `tenant_id`, `org_id`, `organization_id` for tenants; camelCase works too):
  - Prisma `schema.prisma` (`@map` / `@@map` respected)
  - Drizzle table definitions (`pgTable`, `mysqlTable`, `sqliteTable`)
  - SQL migrations (Supabase, Prisma, plain), replayed in order, so later `ALTER TABLE` statements count
  - SQLAlchemy models (`__tablename__`)
- For each route, the route file is searched for the tables it touches: `prisma.note.findMany`, `db.select().from(notes)`, `supabase.from('notes')`, `Note.query`, raw `FROM notes`.

## What it drafts

| Situation | Draft entry |
|---|---|
| route touches a table with a user owner column | user: `own` (own rows only), admin: `manage`, anonymous: `none` |
| route touches a table with only a tenant column | user: `manage` inside the tenant, tenant scoped |
| path has an `admin` / `internal` segment | admin routes require role admin |
| nothing found in the data model | the route-name guess, confidence `low` |

Every resource carries `confidence` (`high`: direct use in code; `medium`: name or admin-segment match; `low`: guess) and a one-line `evidence`, for example `src/notes.ts:2 uses table Note, which has owner column userId (prisma/schema.prisma:2): each user only their own rows`. The policy also gets `_summary` and a `_dataModel` list of the tables with an owner column.

## Output

```text
✓ Wrote a DRAFT policy (4 resource(s), 1 route(s) excluded) to .deployready.json.
Summary: 12 routes, 9 need login, 3 admin, 5 tables with an owner column.
```

The summary counts discovered routes, routes where anonymous access is `none`, routes under admin resources, and tables with an ownership column. It is a starting point: review each level, fill in identities, then set `"draft": false`.
