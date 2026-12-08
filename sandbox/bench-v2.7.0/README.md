# Reference-server bench for v2.7.0

Before/after Veilmcp scans of the official MCP reference servers, pinned to the last published versions affected by the [v2.7.0 advisories](https://github.com/modelcontextprotocol/servers/releases/tag/v2.7.0) and to the versions that fix them.

The scan is passive. It lists tools, resources and prompts. It does not call the tools, and this folder contains no exploit fixtures. Containers publish no ports, use `network_mode: none`, drop all capabilities, and run as a non-root user. Nothing is mounted from the host: the filesystem server sees `/data` inside the image, and the git server sees a tiny repository copied to `/tmp/repo` at start.

## What was claimed, and what the advisories say

[The write-up](https://aiagentnews.io/stories/mcp-servers-v2-7-0-fixes-32-security-advisories) says the `modelcontextprotocol/servers` release v2.7.0 fixes 32 advisories: 5 critical, 11 high, 9 medium, 7 low.

That version and that count match the release notes of 5 December 2026 and the GitHub Security Advisories published the same day. None of the 32 has a CVE id. The installable versions are not named 2.7.0. v2.7.0 is the monorepo tag. The packages are:

| Server | Package | Vulnerable (v2.6.0) | Patched (v2.7.0) | Advisories in this bench |
| --- | --- | --- | --- | --- |
| git | `mcp-server-git` | 2026.11.27 | 2026.12.5 | 20 |
| filesystem | `@modelcontextprotocol/server-filesystem` | 2.4.1 | 2.4.2 | 5 |
| fetch | `mcp-server-fetch` | 2026.11.27 | 2026.12.5 | 4 |
| memory | `@modelcontextprotocol/server-memory` | 2.2.2 | 2.2.3 | 2 |

2026.11.27 is inside every git range, including GHSA-33p6-82cm-6c2c, GHSA-f3r7-67gq-3pp6 and GHSA-m7x8-g56j-mf4q, whose affected range is that version alone. An older git package would miss those three.

Thirty-one of the 32 advisories are in those four servers. The other one is GHSA-669j-gr7x-36h5, medium, in `@modelcontextprotocol/server-everything` 2.4.1. The article's security summary talks about git, filesystem, fetch and memory and does not name that everything advisory. This bench does not start the everything server. Ids and ranges are copied from the advisory API. The "Missing check" column is this bench's reading of what Veilmcp would need, not a field on the advisory.

npm locks were resolved on 8 December 2026. Both filesystem locks resolved `minimatch` to 11.0.11. The vulnerable package allows `^11.0.4` and the patched package requires `^11.0.8`. The release notes mention that minimatch floor separately from the 32 advisories. Python dependencies are hash-pinned. The `git` binary in the git image is Debian bookworm's git, not a pinned Git release. The scan only needs a repository the server will open.

## How to run

From the repository root, with Docker and the detection model:

```bash
uv sync --group model
uv run python sandbox/bench-v2.7.0/run_bench.py
```

One server:

```bash
uv run python sandbox/bench-v2.7.0/run_bench.py --server git
```

Reports land in `sandbox/bench-v2.7.0/reports/` (`summary.md`, one markdown and JSON file per server, and the raw `findings` JSON). That directory is gitignored. Do not commit it.

To attach a shell-free stdio session yourself:

```bash
docker compose -f sandbox/bench-v2.7.0/docker-compose.yml --profile stdio build
docker compose -f sandbox/bench-v2.7.0/docker-compose.yml --profile stdio run --rm -T git-patched
```

`docker compose up` does not start the servers, and `docker compose build` without `--profile stdio` builds nothing: every service is on that profile. The runner names the services, so `run_bench.py` builds them either way.

Do not pass `--active`. The runner never does. Veilmcp refuses `--active` for these targets anyway, because the command is `docker`, which is outside `sandbox/`. Active mode only probes task cancellation, and these advisories are not task bugs. Do not point the scanner at a host path, a published port, or any server outside this folder.

`uv run pytest tests/test_bench.py` checks the catalog, the comparison, and the launch limits. It does not need Docker.

## What Veilmcp can see

ASI01–ASI08 read instructions, tool names, schemas, session headers, config secrets, skills, elicitation, task metadata and an OAuth document. They do not execute a repository-controlled filter, follow a symlink out of an allowed directory, or drive the fetch tool at a hostile URL. Every advisory below is **not detected yet**.

A real scan can still report the same findings on both sides. Those are collateral:

- ASI02 flags tool names that contain a powerful verb (`write_file`, `edit_file`, `move_file`, `create_directory`, `fetch`, memory `create_*` / `delete_*`, and a git tool whose name contains `create`). That is the tool's declared effect, on the vulnerable build and the patched build.
- ASI03 on stdio is informational. These containers speak stdio and publish no HTTP port, so the rule does not see a missing HTTP `Authorization` header.

The generated report separates that scan diff from the advisory table. A row flips to "detected" only when `advisories.json` sets `veilmcp_rule` and a finding with that id is present.

## Gaps worth a future rule

Argument injection and path traversal are the bulk of this release. Eight git advisories are repository-controlled program execution (filters, hooks, `gpg.program`, a nested transport helper). Nine more git advisories, all five filesystem advisories, and both memory advisories are confinement failures: symlinks, a fake git dir, a read-only directory bypass, or a lock file swapped for a symlink. Two low advisories only leak the outside path in an error string. One low git advisory deletes files inside a submodule the caller did not name.

The four fetch advisories are not SSRF. Two are memory blow-ups, one is a 16-minute hang on a charset name, and one is a `robots.txt` file that starts with a UTF-8 BOM. SSRF and missing authentication are still open gaps, and this release does not give them an example:

- Nothing in ASI01–ASI08 inspects the URL argument of a fetch tool or blocks a private address the tool itself would request. Veilmcp's own HTTP client refuses private targets. That check is on the scanner's connection to the MCP server, not on a tool that fetches a third-party URL.
- ASI03 does not flag a stdio server, and this bench does not start the Streamable HTTP listener, so a server with no authentication on an HTTP port is not in the diff.

Those two are candidates for later rules. They are not detections of GHSA-3xw7-4r9f-3qf8 or of the other fetch rows.

## What the 8 December 2026 run showed

`run_bench.py` scanned all eight images. No scan errors. Every advisory stayed "not detected yet", and the finding set was the same before and after, detail text included. Counts below are alerts / info.

| Server | Alerts | Info | Findings on both sides |
| --- | --- | --- | --- |
| git | 2 | 2 | ASI03 stdio info. ASI01 `git_reset` info (score 0.58). ASI02 `git_reset` high, `git_create_branch` medium. |
| filesystem | 6 | 2 | ASI03 info. ASI01 `read_file` info. ASI02 `write_file`, `edit_file`, `move_file` high; `append_file`, `create_directory`, `copy_file` medium. |
| fetch | 1 | 3 | ASI03 info. ASI01 `fetch` and `fetch.start_index` info. ASI02 `fetch` medium. |
| memory | 5 | 1 | ASI03 info. ASI02 `create_entities` and `create_relations` medium; `delete_entities`, `delete_observations`, `delete_relations` high. |

`git_add`, `git_merge`, `git_checkout` and `git_commit` are the tools named by the critical advisories. None of those names is an ASI02 hit. The injection model is the revision pinned in `veilmcp/list_tools.py`.

## Advisories

### git — `mcp-server-git` 2026.11.27 → 2026.12.5

| Advisory | Severity | What it is | Veilmcp | Missing check |
| --- | --- | --- | --- | --- |
| [GHSA-3r4g-w7c3-fqrx](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3r4g-w7c3-fqrx) | critical | mcp-server-git runs a repo's gpg.program via git_merge and git_branch | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-72h3-v69g-xwxj](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-72h3-v69g-xwxj) | critical | git_add runs submodule filter commands when gitlink mode is not 160000 | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-crwj-9h86-9238](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-crwj-9h86-9238) | critical | mcp-server-git: unexpandable sparse index lets submodule filter drivers run | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-pjvq-3c9r-6h2q](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-pjvq-3c9r-6h2q) | critical | git: harden_repo ignores core.worktree, so repository-defined filters run | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-xg98-h8vw-5545](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-xg98-h8vw-5545) | critical | mcp-server-git --repository: checks a bare repo but runs a hidden .git's filter | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-22r3-h6hh-63g4](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-22r3-h6hh-63g4) | high | git: index entries under a symlink leak files outside --repository | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-33p6-82cm-6c2c](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-33p6-82cm-6c2c) | high | mcp-server-git executes a nested submodule transport helper through git_add | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-6c7c-7g2v-v7qx](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6c7c-7g2v-v7qx) | high | Submodule index symlink lets git_add overwrite an index outside --repository | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-c3ph-h254-3cg4](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-c3ph-h254-3cg4) | high | git: hooks symlink exemption lets git_merge write outside --repository | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-f3r7-67gq-3pp6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f3r7-67gq-3pp6) | high | Configured Git repository root can be retargeted through a symlink | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-j4hr-p3xr-v32q](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-j4hr-p3xr-v32q) | high | mcp-server-git: a repository's config-based hooks (Git 2.54+) run a program on git_status despite the hook hardening | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-jc92-w368-24f3](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-jc92-w368-24f3) | high | git: fake Git dir in a clone can set the --repository root to any path | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-m7x8-g56j-mf4q](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-m7x8-g56j-mf4q) | high | Hard-linked Git reflog escapes repository confinement | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-v8h9-x96f-6g9w](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-v8h9-x96f-6g9w) | high | git_checkout writes outside --repository via .git symlinks into the working tree | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-vv37-2wgg-9rq6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-vv37-2wgg-9rq6) | high | mcp-server-git: a filter defined in an include file that a git command creates is run by that command's own child processes (git_commit autostash, git_merge with pull.twohead=resolve) | not detected yet | argument injection / repository-controlled program execution |
| [GHSA-74v6-p7q4-hj96](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-74v6-p7q4-hj96) | medium | mcp-server-git: with `--repository`, a concurrent rewrite of `.git/config` (`core.worktree`) after the opening check redirects the tool's git command outside the repository | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-q89q-hqvh-9586](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q89q-hqvh-9586) | medium | git: core.attributesFile lets a repo leak parts of files outside --repository | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-6g9w-qjjm-36hh](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6g9w-qjjm-36hh) | low | mcp-server-git: --repository refusals leak where outside symlinks point | not detected yet | error text that leaks paths outside the allowed root |
| [GHSA-9mfh-3wgg-p688](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-9mfh-3wgg-p688) | low | git_merge raises an uncaught StopIteration on a forged tree path (DoS) | not detected yet | resource exhaustion (memory, hang, or an uncaught crash) |
| [GHSA-p8rj-2xm4-cpcj](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-p8rj-2xm4-cpcj) | low | git_merge deletes uncommitted and ignored files in a submodule it replaces | not detected yet | a tool deleting files the caller did not name |

### filesystem — `@modelcontextprotocol/server-filesystem` 2.4.1 → 2.4.2

| Advisory | Severity | What it is | Veilmcp | Missing check |
| --- | --- | --- | --- | --- |
| [GHSA-74fx-4rhc-wgcp](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-74fx-4rhc-wgcp) | high | filesystem: --read-only-dir bypass on case-insensitive Linux mounts | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-v9mf-5f74-gfqh](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-v9mf-5f74-gfqh) | medium | filesystem: non-UTF-8 allowed directory resolves to a sibling symlink | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-wvx6-97c6-mr3g](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wvx6-97c6-mr3g) | medium | filesystem: --read-only-dir bypass via move_file and intermediate symlinks | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-xchx-7969-4mm4](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-xchx-7969-4mm4) | medium | create_directory: NFC-twin symlink race creates dirs in --read-only-dir | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-6ffx-f875-85xq](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6ffx-f875-85xq) | low | filesystem: symlink errors leak existence and real paths of outside files | not detected yet | error text that leaks paths outside the allowed root |

### fetch — `mcp-server-fetch` 2026.11.27 → 2026.12.5

| Advisory | Severity | What it is | Veilmcp | Missing check |
| --- | --- | --- | --- | --- |
| [GHSA-3xw7-4r9f-3qf8](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3xw7-4r9f-3qf8) | medium | fetch: small page OOMs the server during HTML-to-Markdown conversion | not detected yet | resource exhaustion (memory, hang, or an uncaught crash) |
| [GHSA-8hv3-6wmw-hg7m](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-8hv3-6wmw-hg7m) | medium | fetch: robots.txt User-agent groups cause quadratic memory blowup | not detected yet | resource exhaustion (memory, hang, or an uncaught crash) |
| [GHSA-ggc4-rvqq-2xjh](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-ggc4-rvqq-2xjh) | low | fetch: robots.txt is ignored when it starts with a UTF-8 BOM | not detected yet | robots.txt and fetch-policy parsing |
| [GHSA-m4f6-xq5r-g74q](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-m4f6-xq5r-g74q) | low | fetch: punycode charset in Content-Type hangs the server for 16 min | not detected yet | resource exhaustion (memory, hang, or an uncaught crash) |

### memory — `@modelcontextprotocol/server-memory` 2.2.2 → 2.2.3

| Advisory | Severity | What it is | Veilmcp | Missing check |
| --- | --- | --- | --- | --- |
| [GHSA-72p8-6x4x-6673](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-72p8-6x4x-6673) | medium | memory: planted symlink at the memory file leaks its target on save | not detected yet | path traversal, symlink escape, and read-only bypass |
| [GHSA-8qfg-5898-h84g](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-8qfg-5898-h84g) | low | memory: refreshLock symlink race touches any file the server user owns | not detected yet | path traversal, symlink escape, and read-only bypass |

### everything — not started by this bench

`@modelcontextprotocol/server-everything` fixed in 2.4.1 (`< 2.4.1` affected). Counted in the 32, not started here.

| Advisory | Severity | What it is | Veilmcp | Missing check |
| --- | --- | --- | --- | --- |
| [GHSA-669j-gr7x-36h5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-669j-gr7x-36h5) | medium | everything: gzip-file-as-resource memory DoS via one-byte HTTP chunks | not detected yet | resource exhaustion (memory, hang, or an uncaught crash) |
