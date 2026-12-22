# d2-gateway

A standalone Rust account and lobby server for private Diablo II realms.
Run one gateway and one or more `d2-server` game hosts. Use a local redb
file for one gateway or share accounts and characters through PostgreSQL.

The gateway handles account registration and login (BNCS), character selection,
game lists, creation and join requests (MCP). Once admitted, the player connects
directly to the selected game host (D2GS). The gateway and game hosts exchange
registrations, join grants, events and character saves through a shared store.

## Start a local realm

Build the gateway with Rust and Cargo. The following example uses the
default `1.14d` profile. Only the game host needs the installation for this
profile. The gateway rejects `--server-exe` and `--data-dir` for 1.14d.

```sh
cargo build --locked --release
./target/release/d2-gateway --database realm.redb
```

Leave this running. In another terminal, launch a compatible game host with
a licensed legacy installation. The example uses the store built into the
gateway. The host needs `--write-saves` to commit gameplay progress.

```sh
d2-server serve-realm --data-dir "/path/to/Diablo II" --store 127.0.0.1:6380 \
  --listen 127.0.0.1:4000 --gsid 1 --game-id 1 --game-count 100 \
  --game-slots 4 --seats 8 --live-world --write-saves --exit-on-input-end
```

For a **3.4 realm**, start the gateway with a separate database, a compatible
`d2-server` executable for character services and the installed 3.4 game data.
Both paths are required. Keep personal saves out of the data directory.

```sh
./target/release/d2-gateway --database realm34.redb --profile 3.4 \
  --server-exe /path/to/d2-server --data-dir "/path/to/Diablo II Resurrected"
```

Use the same executable and data directory for the game host. In the host
command above, use `serve-realm --d2r` for 3.4 or `serve-realm --d2r --shared-stash`
for shared stash support with a compatible host. Keep `--write-saves` on the
host to persist gameplay progress in the realm store.

Connect a compatible client to `127.0.0.1:6112`, register a local account, select
the **Local** realm, and create a character. The default MCP port is 6113.
The game host above allows four games at a time and allocates 100 game IDs
over its lifetime. Give additional hosts distinct server IDs and disjoint
game ID ranges. Run `d2-gateway --help` for listener and advertisement options.

Stop the game hosts **before** the gateway. Let players leave and allow the
hosts to finish saving. Back up the closed database before upgrading.
Always use the same database path when restarting.

## Choose a store

Each store is bound to one realm profile. Use a separate redb file or
PostgreSQL database for each profile. All gateways sharing a database must
use the same profile. A profile mismatch prevents startup.

Live sessions, game lists, pending grants, host heartbeats and message
queues stay in gateway memory.
Accounts, credential verifiers, character ownership, serialized saves,
revision numbers and realm sale records survive a restart.

* For one gateway, use `--database realm.redb`. The process holds the file lock
  while it runs. The first run after upgrading removes obsolete session data.
* For shared accounts and characters, point every gateway at the same dedicated
  PostgreSQL database. Use a database role allowed to create the table in
  the public schema on first use. Each gateway keeps its own game hosts and
  lobby. A realm name labels a lobby, so changing it does not isolate saves.

```sh
d2-gateway --realm Europe --postgres --db-host db.internal --db-port 5432 \
  --db-user gateway --db-name gateway --db-password-file /run/secrets/db-password
```

The password file is optional. Only its path appears in the command line.
The PostgreSQL driver uses a persistent connection without TLS. Use a trusted
private network or an encrypted tunnel. Session locks require a dedicated
connection. Avoid transaction-pooling proxies.

For container settings, see the [Docker Compose guide](docker/README.md).
The entrypoint translates environment variables into the same CLI arguments.
The gateway itself reads settings from its command line.

Both backends provide a **loopback-only** endpoint on
`127.0.0.1:6380`. Change it with `--store-bind IP:PORT` and update the
game host's `--store` address accordingly. This endpoint implements the
subset of RESP2 used by the realm. Known transactions run as Rust operations.
Unknown script bodies are rejected. Adding or changing a game-host transaction
requires a corresponding gateway update.

Realm saves live in the selected store. Do not supply personal character or
stash files. Switching stores creates a separate realm unless the target
already contains one. For each changed save, both
the previous revision and the previous bytes must still match. The embedded
database commits durable changes before acknowledging them. Host heartbeats,
queues, game lists and lobby sessions are temporary.

## Session ownership

One account can have one login at a time. The account connection and the
realm connection share that login. Changing the case of the account name
does not create another session. Closing the account connection while the
realm connection is open keeps the login reserved.

The gateway also checks pending joins and active players. An account or
character already committed to one game cannot enter a second one. Closing
both lobby connections during direct play does not release the reservation.
After the game host reports departure and the lobby connections close, a
fresh login can succeed. A duplicate login gets a temporary refusal.

PostgreSQL gateways also reserve the canonical account with a session
advisory lock, including during handoff and direct play. A database outage
can release that lock while a game host still has a player. The gateway stops
accepting store operations on persistence failure. Stop affected game hosts
before restarting or admitting players elsewhere. There is no automatic
failover for live games.

## Community hosts

With `--link-bind`, players can host game nodes from the launcher. A node is tied to the Battle.net identity
and realm account that enrolled it and stays enrolled until an operator revokes it. There is no expiry. Its
heartbeat and the 30-second seat leases still detect a node that is gone.

These commands work while the gateway is running. The gateway executes them itself over `admin.sock` in
`--link-journal-dir`, so run them with the options it was started with (`--postgres`, `--db-*`,
`--link-journal-dir`, `--link-journal-mirror`). It accepts its own user and root, which could become that user
anyway, and refuses everyone else whatever the file's mode is. Prefer the gateway's user: without a running gateway
the commands work offline and write the journal files themselves. The socket exists on Linux only. Elsewhere, stop
the gateway first.

```sh
d2-gateway hosting revoke --account NAME --note "why"   # or --id NODE
d2-gateway hosting restore --account NAME               # or --id NODE
d2-gateway hosting list
d2-gateway node revoke --id NODE
```

* `hosting revoke --account` is about the **player**. The named account stays barred whatever happens to its
  Battle.net binding, and so does the identity it is bound to and any identity it binds later. Every other account is
  barred while it is bound to a barred identity. The nodes of those identities are revoked, also when the link only
  shows at a later logon. An account that support unbinds from a barred identity is free for its next owner.
* `hosting revoke --id` bars the identity that enrolled the node, and no account by name. A node's account name
  alone never links two players. The command reports a node that another identity enrolled under the named account.
* `node revoke` is about **one node**, official or community. The identity that enrolled a community node cannot
  enroll again either, but its realm account is not barred.
* `hosting restore` lifts exactly one block, the one made for the same `--account` or `--id` (`hosting list` shows
  them). If only other blocks bar that host, it changes nothing, fails and prints the commands that lift them. With no
  block at all it lifts a plain `node revoke`. The old link, session and certificate stay dead until the host enrolls
  again by starting to host.

Both revocations close the node's link at once, end its seats and take its games off the lobby. Players on it are
disconnected and keep their last committed save. Nothing the node sends later is accepted. The seats are free for
another node immediately, or after the startup window (at most two minutes) if the gateway has only just started.
Every command is recorded in the authority journal and survives a restore.

**Rolling back** to a gateway from before this change: it replays enrollments made since, with an expiry at the end
of the year 9999. It cannot read a journal that contains a `hosting` command, and it knows no blocks, so after the
first `hosting revoke` or `hosting restore` do not roll back without a database and journal backup from before it.

## Scope and trust

- Use only a trusted machine and private network. The internal store endpoint
  trusts local processes. Keep it private. Protect the database and backups
  like passwords. The legacy verifier is sufficient to construct login proofs.
  Use unique test credentials. Never enter official account credentials or keys.
- The gateway accepts the project's keyless 1.14d login flow. Stock retail
  sign-in is unverified. A client can request saved Act information through
  the optional versioned `CharacterActs` message after listing characters.
  Clients that omit it receive only the standard roster.
- No game assets or character files are included.

## Tests

```sh
cargo test --locked
```

Use disposable test stores and a compatible host for each profile. The
following examples each run one restart test.

**1.14d** uses the legacy installation.

```sh
D2_SERVER_BIN=/path/to/d2-server D2_SERVER_TEST_DATA="/path/to/Diablo II" \
  cargo test --locked --test realm -- --ignored --exact \
  gateway_preserves_owned_character_and_inventory_across_restart
```

**3.4** uses installed build 95032 data. The shared stash test requires a
host with `--d2r` and `--shared-stash` support.

```sh
D2_SERVER_34_BIN=/path/to/d2-server D2_SERVER_34_TEST_DATA="/path/to/Diablo II Resurrected" \
  cargo test --locked --test realm -- --ignored --exact \
  native34_stash::gateway_native34_shared_stash_after_restart
```

**PostgreSQL** checks require a fresh disposable instance on loopback.
Allow the `postgres` user test-only access to the `postgres` database with
`CREATEDB`. These checks write accounts and saves and create temporary
databases. The command below runs the binary and lobby tests.

```sh
D2_GATEWAY_TEST_PG_PORT=15432 \
  cargo test --locked --bin d2-gateway --test lobby -- --ignored --test-threads=1
```

## Licence

[AGPL-3.0-or-later](LICENSE). See [NOTICE.md](NOTICE.md) for attribution.
