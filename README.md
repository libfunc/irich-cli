# i.rich CLI

`irich` runs Research SQL, works with versioned Datasets, and requests wallet history from the i.rich service. It uses the [public Research HTTP contract](contracts/README.md).

## Long Tail · Wallet Position Liquidity

[Run the demo wallet](https://i.rich/b/starter-wallet-liquidity/H5tzTVDig8TLqFwgrV6PF9pzXhCrR4NkVYWnqXQuWis8) · [Try another address](https://i.rich/b/starter-wallet-liquidity) · [Research guide](https://docs.i.rich/research/) · [Agent skills](https://github.com/libfunc/irich-skills)

Which holding is large relative to the market it trades in? The Wallet Position Liquidity board compares each position in a public Solana wallet with the last 24 hours of volume in the pools observed for that token.

### Try it in a minute

1. Open the demo above. The board runs with a public address. You can also paste a different Solana address and choose **Run board**. No account, wallet connection or API key is required.
2. Expand **Ranked Positions Table**. Sort by **Position / 24h pool volume** and check **Coverage**. Compare that order with **Position value**.
3. Select a token to change the linked candlestick chart. Expand it to inspect the top pool’s daily price and volume. **Copy board link** lets a teammate run the comparison again. Live results can change.

![The demo wallet on the i.rich board with its priced value and coverage](docs/long-tail/wallet.jpg)

### One wallet, two different comparisons

On 15 December 2026 at 23:23 UTC, the demo wallet had seven priced positions. Here are the two largest, using the data shown in the recording.

| Token | Holding | Observed 24h volume | Holding / volume |
| --- | ---: | ---: | ---: |
| RENDER | $278.67 | $229,472.17 | 0.1214% |
| Fartcoin | $235.92 | $647,632.87 | 0.0364% |

The RENDER holding was about **18% larger** in dollars. Relative to observed daily volume, it was **3.3 times as large**. That makes RENDER worth a closer look even though neither position reached 1% of the sampled volume. This comparison cannot estimate slippage or show how much the wallet actually traded.

![Ranked positions with a selected token and its linked pool](docs/long-tail/positions.jpg)

### How CoinGecko API is used

The hosted service reads Solana token pools from the [CoinGecko Onchain API](https://docs.coingecko.com/reference/top-pools-contract-address). For each mint it sums reported 24-hour USD volume across the first page of pools in the provider’s default ranking. The percentage is 100 times the USD value of the holding divided by that sum. Missing volume on a selected pool leaves the complete total unavailable. A missing or zero denominator never produces a zero ratio.

The first page is a sample, so it can miss activity elsewhere. Selecting a row opens a different view of the data. [Pool OHLCV](https://docs.coingecko.com/reference/pool-ohlcv-contract-address) shows closed daily candles and trading volume for one linked pool. Gaps indicate missing observations.

![Daily candles and volume for the selected Fartcoin pool](docs/long-tail/pool.jpg)

Market data by [CoinGecko](https://www.coingecko.com/en/api) / [GeckoTerminal](https://www.geckoterminal.com/). Solana account reads via Helius.

### How Solana is used

i.rich reads native SOL and directly held SPL Token and Token-2022 balances on Solana mainnet. It groups token accounts by mint, values the quantities and matches each mint to Solana pools. The public board reads an address without asking for a signature. It covers direct holdings and does not claim to value every DeFi position.

### What we built from 1 December 2026

i.rich started as a wallet explorer. The Long Tail entry is a new analytics workflow built in December. We added wallet liquidity analysis, interactive Boards with linked pool charts, SQL Research, versioned Datasets and the CLI and agent bridge. This public repository contains the Rust client and wire contracts. The web app and API run at [i.rich](https://i.rich/). The server handles provider credentials.

### Run the public client

Install Rust 1.89 or later and Cargo. For authenticated commands, use a browser and your operating system’s credential store. The optional [environment example](.env.example) documents the profile directory override. The defaults work without an environment file.

```sh
git clone https://github.com/libfunc/irich-cli.git
cd irich-cli
cargo install --locked --path .
irich --help
irich login
irich catalog schema wallet_liquidity --json
```

The schema command describes the fields and units available to the authorized client. Use the public board above to reproduce the visual comparison. Research results can be restricted by the source’s access policy.

## Installation and connection

Install from this checkout with Rust and Cargo.

```sh
cargo install --locked --path /path/to/irich-cli
irich login
irich whoami --json
```

Login opens the i.rich consent screen in a browser. Select the permissions needed by your workflow. Query execution uses `queries.read` and `queries.run`, saved definitions use `queries.write`, Datasets use `datasets.read` and `datasets.write`, and backfills use `history.backfill`. Sensitive data has a separate `datasets.sensitive` permission. The service checks every request against the current grant and the source's rights.

The CLI uses a temporary IPv4 loopback callback and PKCE S256. Use `login --no-browser` to open the printed URL in a browser on the same machine. Credentials live in macOS Keychain, Windows Credential Manager or a Secret Service on compatible Linux desktop sessions. The CLI reports an error if that store is unavailable or locked. It refreshes the active connection automatically. `irich logout` revokes the connection and removes its local credential. The CLI connection appears separately in i.rich Connected agents.

The default origin is `https://i.rich`. A case-sensitive profile name selects an independent session and an optional saved origin. Only the origin is written to the profile file. Use `--origin` to override it for one invocation.

```sh
irich --profile staging --origin https://research.example.org profile set
irich --profile staging profile show --json
irich --profile staging login
irich --profile staging logout
```

Configuration uses the OS user configuration directory under `irich/`. `IRICH_CONFIG_DIR` selects an alternate directory for profile metadata and session lock files. For local HTTPS with a private test CA, pass `--ca-cert /path/to/ca.pem` on each network command. HTTP origins are accepted on literal loopback IP addresses.

## Research

```sh
irich catalog list --json
irich catalog schema wallet_positions --json
irich catalog schema wallet_clusters --kind dataset --version 3 --json
irich query validate --file sectors.sql
irich query run --file sectors.sql --params inputs.json --json
irich query run profitable_wallets --output wallets.parquet
```

Use a returned opaque ID or a single exact library title for saved queries and Datasets. `query list` and `dataset list` accept the previous page's `next_cursor` as `--cursor`. `query versions` and `dataset versions` take the previous `next_before` as `--before`.

`--spec` takes a full `QuerySpec` JSON file as defined by the [contract](contracts/schemas/QuerySpec.json). Use it to describe named sources, parameters and result metadata. `--file` takes UTF-8 SQL and supplies a minimal definition. `query create --file … --title …` creates a saved query, `query update ID --spec …` replaces its definition and `query get ID --version N` retrieves an available version. `query fork`, `query restore` and `query affected` operate on saved queries. The server decides which definition fields your connection may read.

`--params` takes an object of tagged parameter values such as `{"minimum":{"type":"decimal","value":"1.50"}}`. Integer and fixed-point decimal cells keep their exact string representation in JSON. A normal run waits and displays its first result page. `query run … --detach` returns the run ID immediately. Use `query status RUN_ID --wait`, `query rows RUN_ID --cursor CURSOR`, `query cancel RUN_ID` or `query export RUN_ID --output result.csv`. When polling stops at `--timeout` or on interruption, use the returned ID to check or cancel server work. Review `status`, `issue` and `coverage` for partial work.

Without effective export rights, the service can return a repeatable model-permitted preview of up to 100 rows. A restricted result may offer metadata only. `--json` preserves the server's preview flags and rows. Later pages and files require `research.export` and source permission for local export. No file is committed on refusal or an interrupted transfer. Use `--overwrite` when you want to replace an existing destination after a successful transfer. CSV, JSONL and Parquet formats are inferred from the extension or selected with `--format`.

## Datasets

```sh
irich query materialize RUN_ID --name wallet_clusters --json
irich dataset refresh wallet_clusters --json
irich dataset get wallet_clusters --version 3 --json
irich dataset versions wallet_clusters --json
irich dataset preview wallet_clusters --version 3 --json
irich dataset download wallet_clusters --version 3 --column wallet --column label --output labels.csv
```

Materialization creates a private Dataset directly from a run. A Dataset tied to a saved definition can be refreshable. `dataset preview --cursor` requires the exact `--version` from the first page. Omit `--column` to let the server choose the currently exportable columns. `dataset copy`, `dataset pin`, `dataset restore` and `dataset affected` expose those version operations subject to your current permissions.

```sh
irich dataset upload clusters.parquet --name wallet_clusters --schema columns.json --yes --json
irich dataset update wallet_clusters replacement.parquet --yes --json
irich dataset append wallet_clusters daily.parquet --yes --json
irich dataset upsert wallet_clusters corrections.parquet --yes --json
```

The four commands stream the input for inspection before attempting to create a version. At the confirmation prompt, the terminal shows the chosen schema and a sample converted using that schema. The preview stays in the terminal when stdout or stderr is redirected. For noninteractive use, pass `--yes` to approve the import explicitly, or use `dataset inspect FILE --json` and `dataset commit --file command.json --yes`. The separate commit takes a complete [ImportCommand](contracts/schemas/ImportCommand.json), including the returned upload ID and an operation ID. Reuse that operation ID only for the same command.

A new Dataset can use the inferred schema or take a `DataSchema` JSON file with `--schema`. Declare the key in the schema before using upsert. Update, append and upsert use the current schema unless you provide `--schema`. The service requires browser confirmation for incompatible replacements. `--provenance` accepts author-supplied source and methodology, including references to i.rich exports. Import i.rich CSV exports with `--irich-csv`. For other CSV input, empty fields represent NULL by default. Use `--csv-preserve-empty` for empty strings or set the null marker with `--csv-null`.

## History

```sh
irich history coverage --wallet ADDRESS --start 2026-11-01 --end 2026-11-07 --json
irich history start --wallet ADDRESS --start 2026-11-01 --end 2026-11-07 --yes --json
irich history status JOB_ID --wait --json
irich history cancel JOB_ID --json
```

Coverage checks do not schedule work. Backfills need explicit consent and run on the server. Repeat `--wallet` to include additional addresses. Review the resulting coverage before rerunning the query.

## Connected Agents

Pair one origin and CLI profile at a time. Open the printed i.rich page on either device, enter the short code, then confirm the account in your CLI terminal.

```sh
irich --profile research bridge pair --label "Research workstation"
irich --profile research bridge agent add research --harness codex \
  --workspace /path/to/research --codex-home /path/to/private-codex-home
irich --profile research bridge run
irich --profile research bridge status
```

Pairing uses a separate device credential in the OS keyring. On Linux `bridge pair --storage file` explicitly selects an owner-only file under the selected CLI configuration directory. Use it for a dedicated user when the Secret Service is unavailable. A non-interactive pairing invocation requires the exact approving account ID through `--account`. `--origin` and `--profile` select distinct credentials, agent configurations and local histories. Custom service certificates can be supplied with `--ca-cert`.

The device makes one outbound WSS connection. Agents authenticate directly with Codex or Claude Code in their selected local configurations. On reconnect the bridge checks the original session and reports the durable outcome of commands it has already received. For an unknown outcome, check the original terminal before sending a new request.

Install startup only when you want the user service to start independently of your terminal.

```sh
irich --profile research bridge service install
irich --profile research bridge service status
irich --profile research bridge service disable
```

The status reports the LaunchAgent or systemd user unit path. On macOS use the signed-in user's graphical login session. On a Linux VPS, the system needs an available user systemd manager. Continued service after logout depends on the host's user manager and login settings. The Linux unit stops only the relay process, so a restart can reconnect to detached session workers and terminals. Use `bridge stop SESSION_ID` to stop a managed session explicitly. Check the unit with `journalctl --user -u UNIT` on Linux or the reported label with `launchctl print gui/$(id -u)/LABEL` on macOS. The service inherits the selected explicit origin, profile, configuration directory and optional CA location.

Revoke the device in **Account → Devices & agents** to end its server authorization. Use `bridge unpair` after stopping `bridge run` and disabling any installed startup service to remove its local credential. Local sessions can still be opened in their original terminals as allowed by each harness.

### Tools and files

Managed Codex installs app-server tools on a single identified thread. The bridge checks the native source, the local worker process and the active turn before forwarding a call. Existing Codex sources keep their original tool inventory. An existing source without verified native i.rich tools can still carry the attributed conversation, and tool work stays in its terminal. Claude Code uses its approved native channel and a grant scoped to the attached conversation. Local terminal requests use the chat's server tools when attributable to that dialogue, with website tab actions reserved for the selected website turn.

The **i.rich only** profile is available for a new managed Codex conversation using the verified Codex 0.177.4 and `gpt-5.4` combination in a dedicated private Codex profile. Configure the pair locally with `--profile-mode irich-only --model gpt-5.4`. The bridge checks the effective tool configuration, isolated working directory, read-only sandbox, disabled network access and empty external MCP inventory before the conversation becomes ready. The model receives i.rich tools plus the built-in ability to ask the owner a question in the original terminal and to finish its reply. This profile excludes local shell, file, plugin and unrelated MCP tools. Claude Code's i.rich only profile is unavailable. In Claude Code 2.1.331 the strict MCP option excludes an installed plugin's MCP server. The explicit raw MCP configuration can keep the tool inventory restricted, while standard Channels requires an approved plugin.

Use **Share tab** in i.rich to bind one tab to a chat. A route change or unbind invalidates ordinary results from the prior route. The caller can still receive a relay receipt with confirmed step indexes or an unknown outcome. Check the action's outcome before repeating it. Browser actions and server tools use their respective grants.

For a local calculation, allocate an output using the i.rich file tool, write the CSV, JSONL or Parquet to that file, then register the allocation ID. The owner must request upload in the website chat, either in that turn or a later turn of the same connection. The bridge verifies the stored bytes and sends them using a one-use server permit. A subsequent chat can read workspace files locally if its profile permits that access. Upload authorization remains tied to the original chat and calculation. Workspace input and output files remain on the device after disconnect or deletion of an i.rich chat.

### Local acceptance fixture

Capture the debug executable path from this repository.

```bash
CLI_BIN=$(
    set -o pipefail
    CARGO_PROFILE_TEST_DEBUG=0 cargo test --locked --test bridge_wire print_connected_test_cli -- --ignored --nocapture \
        | sed -n '/^\/.*\/irich$/p'
) || CLI_BIN=
```

Prepare the Research worker from the i.rich `back/` directory. This integration test builds the `target/debug/irich-sql-worker` executable required by the fixture.

```sh
cargo test --locked -p research-engine --test worker --no-run
```

Run the live fixture from the i.rich `front/` directory in the same shell.

```bash
(
    if [ ! -x "${CLI_BIN:-}" ]; then
        printf 'The CLI integration test did not provide an executable path.\n' >&2
        exit 1
    fi
    IRICH_CONNECTED_TEST_CLI="$CLI_BIN" bash scripts/account-live.sh
)
```

The local fixture opts in with `IRICH_CONNECTED_TEST_VAULT=1`, an absolute temporary `IRICH_CONFIG_DIR`, a `connected-test-…` profile and an `https://localhost:<port>` origin. Bridge HTTP and WSS connect directly to IPv4 loopback with normal TLS validation. Pairing writes the fixture credential to owner-only state under the temporary configuration directory. Use the same settings for `bridge run` and `bridge unpair`. Release builds reject any explicit `IRICH_CONNECTED_TEST_VAULT` before accessing credentials or the network.

## Local Claude Code bridge

Claude Code 2.1.331 needs a first-party Anthropic login in the selected local configuration and Channels enabled for the account or organization. For a standard launch, select an installed, approved channel plugin using `--claude-channel-plugin PLUGIN@MARKETPLACE`. The plugin's manifest registers an MCP server named `irich` with this command contract.

```json
{
  "mcpServers": {
    "irich": {
      "type": "stdio",
      "command": "/absolute/path/to/irich",
      "args": ["bridge", "claude-channel", "${IRICH_CLAUDE_RUNTIME}"]
    }
  }
}
```

The bridge sets the runtime directory for each launch. Claude Code supplies the plugin and channel approval. [Claude Code Channels](https://code.claude.com/docs/en/channels)

```sh
irich bridge agent add analyst --harness claude-code --profile-mode custom \
  --workspace /path/to/workspace --claude-home /path/to/claude-profile \
  --claude-channel-plugin PLUGIN@MARKETPLACE
irich bridge doctor --agent analyst
irich bridge start --agent analyst
```

For local channel development, choose `--claude-development-channel` in place of the plugin option. Confirm development channel activation in the Claude terminal. Check `irich bridge status` for the session ID and use `irich bridge attach SESSION_ID` to enter its terminal.

To connect a stopped existing conversation, use `irich bridge claude-resume --agent analyst --thread CLAUDE_SESSION_UUID` in a terminal. Follow the printed share command from a second terminal once the channel is ready. Approval prompts and generation interrupts remain in Claude Code.

The Claude Workspace development path requires macOS, a dedicated signed-in Claude configuration, and a native policy check that confirms both working-directory file limits and the strict shell sandbox. It currently applies to a new managed launch using the explicitly selected development channel. An overriding or unverified managed policy keeps Workspace unavailable. Standard plugin admission with Workspace and the i.rich only profile are separate verification gates.

## Output and exit codes

`--json` writes one JSON result to stdout. Progress, preview notices and errors use stderr. HTTP errors preserve the service's code, message, retry delay and quota details where available. Validation or syntax failures, denied requests and incomplete transfers return nonzero exit codes.

| Exit | Meaning |
| --- | --- |
| `0` | Success |
| `2` | Invalid arguments or input |
| `3` | Authorization, login or credential store error |
| `4` | Operation denied |
| `5` | Object unavailable or expired |
| `6` | Conflict, destination exists or schema confirmation required |
| `7` | Size, queue, budget or quota limit |
| `8` | Transport, service, transfer or local I/O error |
| `9` | Failed or cancelled work, wait timeout or declined confirmation |

## Development

`contracts/` contains the exported Research HTTP v1 schemas, examples and route reference. The initial snapshot comes from server commit `00d4bc6`; update the whole snapshot from the server export when the contract changes.

```sh
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets
```

The integration tests launch the actual binary with local HTTP and WebSocket fixtures. OAuth tests use an in-memory credential adapter excluded from release builds. The Connected protocol export is in `contracts/connected/` and comes from the server's `just bindings` command. The fixtures use synthetic credentials.
