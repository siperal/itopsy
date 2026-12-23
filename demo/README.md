# Public demo

A static copy of the Itopsy UI with sample data, for <https://demo.itopsy.com>. It needs a web server and nothing else: no Node.js, Keycloak, Memgraph, hub or Ollama.

```sh
(cd ui && npm ci)                                              # once, and after dependency changes
node demo/build.mjs                                            # writes demo/dist/
demo/deploy.sh user@siperal.com:/var/www/demo.itopsy.com      # builds, then copies with rsync
```

To update the demo, run `deploy.sh` again. It ships whatever is in your working tree, so check out the commit you want to show. Put `DEMO_TARGET=user@siperal.com:/var/www/demo.itopsy.com` into `demo/deploy.env` (not committed) to leave out the argument.

## First deployment

1. Point the DNS record of `demo.itopsy.com` to the server and get a certificate for it.
2. Create `/var/www/demo.itopsy.com`, owned by the user that deploys.
3. Install [server/apache.conf](server/apache.conf) as a virtual host (paths and commands are at its top).
4. Run `deploy.sh`. It refuses a directory that is neither empty nor an earlier demo, because it deletes old files there.

## How it works

`build.mjs` copies `ui/` to `demo/.build/`, lays the files in `overlay/` over it and runs a Next.js static export. `ui/` itself is only read and knows nothing about the demo.

The app's own API route handlers run in the visitor's browser: `overlay/demo/router.ts` catches requests to `/api/` and calls them. Only the modules below them are replaced:

| Overlay file | Stands in for |
| --- | --- |
| `lib/db.ts` | Memgraph: loads the graphs in `ui/mock/` as static files |
| `lib/hub.ts`, `demo/hub-data.ts` | The hub: sample agents, jobs, tools, tickets and snapshots; refuses every change |
| `lib/auth/guard.ts` | Keycloak: everyone is "Demo User" |
| `lib/i18n/server.ts`, `client.tsx` | Language choice, made in the browser |
| `app/api/ai`, `app/api/status` | The assistant (no model) and the health checks |

## When the UI changes

New pages, texts, finding rules, sample data in `ui/mock/` and most API routes appear in the demo with the next build. The build type-checks the overlay against the app, so it fails when a replaced module gets a new export. Two things need a manual addition:

- a new hub endpoint that the UI reads: add sample data to `overlay/demo/hub-data.ts` and list it in `overlay/lib/hub.ts`;
- a new module that needs a server: replace it in `overlay/`, or remove it in step 2 of `build.mjs`.

Everything in `demo/dist/` is public. Keep real data out of `ui/mock/`.
