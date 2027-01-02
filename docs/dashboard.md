# Dashboard: the activity of several machines in one place

BoomStack writes what it decides to a log on the machine where it runs. The dashboard collects these
logs from the machines that you choose and shows AI calls and package checks together: what was
guarded, rerouted, warned about or blocked, by which app, for which service, and how much AI was used.

The website shows it with example data, on the page `dashboard-demo.html`.

It is optional. Nothing is sent until you run `boomstack dashboard send`, and a server that is slow
or down never holds up a scan, an install or an AI call.

```
machine: scan, install, ai serve → audit log → boomstack dashboard send
                                                      │ a key for each machine
                                                      ▼
                         server (Node.js) → MongoDB → page after a login
```

## Start the server

You need Docker with Compose. From the top folder of the repository:

```bash
docker compose -f dashboard/compose.yaml up -d --build
docker compose -f dashboard/compose.yaml exec server node src/admin.ts add-user asha
docker compose -f dashboard/compose.yaml exec server node src/admin.ts add-machine laptop-asha
```

The last two commands print a password and a key. Each is shown only once, because the database
holds only a hash of it. Run the same command again for a new one.

Open <http://127.0.0.1:8390> and log in.

## Send events from a machine

```bash
export BOOMSTACK_DASHBOARD_KEY=...        # the key that add-machine printed
boomstack dashboard send --server http://127.0.0.1:8390            # what is new, once
boomstack dashboard send --server http://127.0.0.1:8390 --follow   # and then whatever comes
```

The command remembers how far it got. With `--follow` it waits while the server is away and goes on
when it is back. Sending an event twice does not count it twice.

An app can say its name in the `X-Boomstack-App` header of its calls to the gateway; otherwise the
gateway takes it from the `User-Agent`. It is only what the app says about itself.

## What is sent, and what is not

| Sent | Not sent |
|---|---|
| Time, decision and its reason, AI service, name of the app | Prompts and answers |
| Which kinds of sensitive data were found, and how many | The values that were found |
| Size of the call, number of tokens that the service reports | Keys of AI services |
| Package, version, risk score, signs, what stopped an install | Paths, commands and error texts of the machine |
| Totals of a checked network log | Hosts and users in that log |

Prompts, answers and found values are not in the log on the machine either. The server keeps only the
fields that it knows and drops everything else.

## Use it for more than one computer

The server listens only on its own machine. To let others reach it, put a web server with https in
front of it, such as Caddy or nginx, and start it with `BOOMSTACK_HTTPS=1`, so the login cookie is
sent only over https. `boomstack dashboard send` refuses an address without https unless it is this
machine.

Everyone who can log in sees all machines. There are no roles.

| Setting | Default | Meaning |
|---|---|---|
| `DASHBOARD_PORT` | `8390` | Port on this machine (Compose only) |
| `BOOMSTACK_HTTPS` | `0` | `1` if people open the dashboard over https |
| `BOOMSTACK_KEEP_DAYS` | `365` | Days until an event is deleted |

| Command after `node src/admin.ts` | Purpose |
|---|---|
| `add-user NAME`, `remove-user NAME` | Who may log in |
| `add-machine NAME`, `remove-machine NAME` | Which machines may send; events that were sent stay |
| `list` | Users, and machines with the time they last sent something |

`docker compose -f dashboard/compose.yaml down` stops the dashboard and keeps the events. With `-v`
it deletes them too.

## Limits

- Counts cover what machines sent. A machine that does not send is not on the page, and somebody
  who controls a machine can hold events back or send made-up ones under the name of that machine.
- An AI in the browser does not pass through the gateway. It shows up only in network logs checked
  with [`boomstack ai audit`](shadow-ai.md#find-use-that-bypasses-the-gateway).
- Tokens are counted only when the AI service reports them.
- If `BOOMSTACK_KEEP_DAYS` is lowered, the new limit applies to events that are already there too.

## Work on it

The server is in `dashboard/` and needs Node.js 24 or newer; the page is in `web/src/pages/dashboard/`.
`Dashboard.tsx` there is also what the website shows, so a change to it changes both.

```bash
docker run --rm -d --name boomstack-mongo -p 127.0.0.1:27017:27017 mongo:8.0.40
cd web && npm ci && npm run build:dashboard && cd ..
cd dashboard && npm ci && npm start
```

`npm run check` checks the types and `TEST_MONGODB_URL=mongodb://127.0.0.1:27017 npm test` runs the
server's tests, each in a database of its own. In `web/`, `npm run e2e:dashboard` tests the page in a browser.
