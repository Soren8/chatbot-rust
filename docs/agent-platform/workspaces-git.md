# Workspaces, Repositories and GitHub

Filesystem resources for agents: persistent per-user workspaces, repositories
and worktrees inside them, GitHub identity, scoped credentials, and turn-level
snapshots and undo.

## 1. Workspace

A workspace is a persistent volume plus a runner image profile, owned by one
user and independent of any conversation. Threads attach to a workspace (and a
worktree inside it); several threads may share a workspace.

```rust
struct Workspace {
    id: WorkspaceId,
    owner: UserId,
    name: String,
    privacy: PrivacyLevel,              // fixed at creation (architecture.md §5.2)
    image: RunnerImageRef,              // operator-curated images: base, rust, node, python, android
    resources: ResourceProfile,         // cpu, memory, pids, disk quota
    network: NetworkPolicy,             // default for sandboxed commands (tools.md §7.3)
    repositories: Vec<RepositoryId>,
    status: WorkspaceStatus,            // provisioning | stopped | starting | running | degraded | failed | deleting
    created_at: Timestamp,
    last_active_at: Timestamp,
}
```

Volume layout inside the runner:

```
/work/
  repos/<repo-slug>/                 bare-ish main clone (.git + default branch checkout)
  worktrees/<repo-slug>/<worktree>/  git worktrees, one per task branch
  scratch/                           non-repository files
  .agent/                            runner state: journal, snapshots index, harness homes
     harness/<kind>/home/            per-harness HOME (vendor logins live here)
/home/agent/                         user's shell home (dotfiles, caches), persistent
/tmp                                 tmpfs, per-runner boot
```

Workspace metadata is stored in the control plane (plaintext index plus sealed
fields for names); the volume itself lives on the agent host.

### 1.1 Lifecycle

| Action | API | Effect |
|---|---|---|
| Create | `POST /workspaces {name, privacy, image, resources?}` | record + `EnsureRunner` (lazily, on first use) |
| Start / stop | `POST /workspaces/{id}/start`, `/stop` | `EnsureRunner` / `StopRunner` |
| Delete | `DELETE /workspaces/{id}` with a typed confirmation of the name | refuse while threads are running; `DeleteWorkspace`; threads keep their history and show the workspace as deleted |
| Status | `GET /workspaces/{id}` | runner status, disk usage, repositories, worktrees |

Runners start on demand when a turn needs a tool, a terminal is opened, or a
harness is started, and stop after 30 minutes idle (architecture.md §1.3).

### 1.2 Quotas

Per user: workspace count (default 3), disk per workspace (default 20 GiB),
concurrent running runners (default 2). Quotas are enforced by the workspace
manager; the control plane checks them first for good error messages.

### 1.3 Workspace routes

| Route | Body | Result / errors |
|---|---|---|
| `GET /workspaces` | — | `200 {workspaces: [...]}`; `503 workspaces_unavailable` |
| `POST /workspaces` | `{name, privacy}` | `201 {workspace}`; `400 invalid_workspace`; `409 workspace_limit`; `503 workspaces_unavailable` |
| `GET /workspaces/{id}` | — | `200 {workspace}`; `404 workspace_not_found`; `503 workspaces_unavailable` |
| `DELETE /workspaces/{id}` | `{expected_revision, confirm_name}` | `204`; `400 confirmation_mismatch`; `409 revision_conflict` (with `current_revision`); `409 thread_running` while a thread attached to the workspace has a turn in progress; `404 workspace_not_found`; `503 workspaces_unavailable` |

## 2. Repositories

```rust
struct Repository {
    id: RepositoryId,
    workspace_id: WorkspaceId,
    slug: String,                       // directory name
    remote: Option<RemoteRef>,          // { provider: github | generic_https | none, url, owner, name, connection_id? }
    default_branch: String,
    trust: TrustLevel,                  // untrusted (default) | trusted (agent-loop.md §11.3)
    visibility: Option<RepoVisibility>, // public | private, refreshed from GitHub
}
```

Operations (`POST /workspaces/{id}/repositories`):

- `clone {url | github: {owner, name}, branch?}` — clone through `GitOp` with a
  read token if private.
- `init {slug}` — empty repository.
- `import {upload_id}` — tarball upload for repositories without a remote.

Clones are partial (`--filter=blob:none`) by default.

## 3. Worktrees

Each agent task works in its own worktree so concurrent threads do not fight
over one checkout. This mirrors how Codex cloud tasks and the Codex desktop app
isolate tasks.

```rust
struct Worktree {
    id: WorktreeId,
    repository_id: RepositoryId,
    path: RunnerPath,                   // /work/worktrees/<slug>/<name>
    branch: String,                     // agent/<thread-short-id>-<slug> by default
    base: GitRef,                       // branch + commit it started from
    thread_ids: Vec<ThreadId>,
    status: WorktreeStatus,             // active | merged | abandoned
}
```

- Creating a thread with `workspace: {repository, worktree: "new"}` creates a
  worktree from the default branch (or a given base).
- `worktree: "main"` attaches to the main clone (for chores the user wants on
  the main checkout); only one running thread may hold a write lease on a
  checkout at a time. A second writer gets `409 worktree_busy` and may choose
  read-only or a new worktree.
- Cleanup: worktrees of merged branches are removed after 7 days; abandoned
  worktrees are listed in the workspace view for manual deletion.

## 4. GitHub connections and credentials

### 4.1 Connection types

| Type | Use | Credential stored |
|---|---|---|
| **GitHub App** (recommended) | Operator registers one app; each user installs it on the accounts/repositories they choose | installation id per user; the app private key is operator config |
| **OAuth app / user token** | Acting as the user (PRs authored by the user, private repos the app is not installed on) | user-to-server refresh token, sealed with the user's data key |
| **Fine-grained PAT** | Fallback for self-hosters without an app | the token, sealed with the user's data key |

Connection records extend the existing agent-connection pattern
(`agent_connections.rs`): per-user, sealed, AAD-bound, CRUD under
`/github_connections`, with a `check` route that calls `GET /user` or
`GET /installation/repositories` only.

### 4.2 Token broker

The control plane mints tokens per operation and never stores minted tokens:

- GitHub App: `POST /app/installations/{id}/access_tokens` with
  `repositories: [name]` and the minimal `permissions` for the op
  (`contents: read` for clone/fetch, `contents: write` for push,
  `pull_requests: write` for PR creation). Tokens live ≤ 1 hour; the broker
  requests them just in time.
- OAuth tokens are refreshed in the control plane when the user's key is
  present. For `Attended` custody this means GitHub push from an unattended run
  waits for the user (status `awaiting_key`); `RunKey` custody wraps the
  refresh token under the run key for the duration of the run.

### 4.3 Operations

`GitOp { op, token_ref }` from the control plane to the runner:

| `op` | Permission | Approval |
|---|---|---|
| `Clone { url, dest, branch?, filter }` | contents:read | none |
| `Fetch { repo }` | contents:read | none |
| `Push { worktree, remote_branch, force: false }` | contents:write | ask unless the thread's profile pre-approves pushes to `agent/*` branches |
| `Push { force: true }` | contents:write | always ask |
| `CreatePullRequest { worktree, base, title, body, draft }` | executed by the control plane against the GitHub API, not by the runner | ask (publication) |

Pushing to a public repository is a publication event and is checked against
thread privacy (architecture.md §5.1): a `private` thread cannot push to a
public repository.

### 4.3.1 Thread repository routes

A thread holds at most one repository, cloned directly into the thread
workspace (`{workspace_root}/{user}/{thread}`), which is also the harness cwd.

| Route | Body | Result |
|---|---|---|
| `POST /threads/{id}/repository` | `{connection_id, owner, name, branch?}` | Reads `GET /repos/{owner}/{name}` for the default branch and visibility, clones with `filter: blob:none`, records `RepositoryAttached`; `201 {repository}` |
| `GET /threads/{id}/repository` | — | `200 {repository, status: {branch, ahead, behind, changed}}` with divergence measured against `origin/<base_branch>`; both fields are `null` when no repository is attached |
| `POST /threads/{id}/push` | `{force?}` | Pushes `HEAD` to the thread's agent branch; `200 {branch}` |
| `POST /threads/{id}/pull_request` | `{title, body?, base?, draft?}` | Opens a PR from the agent branch (base defaults to the attached base branch), records `PullRequestCreated`; `201 {number, url}` |

- The agent branch is `agent/` plus the first eight alphanumeric characters
  of the thread id. Commits are made by the agent or harness; there is no
  commit route.
- Each operation mints its own token: a user-token connection is used
  directly; an installation connection requires the `github_app` config
  (`app_id`, `private_key_env` naming the environment variable holding the
  PEM) and otherwise answers `409 github_app_not_configured`.
- A `private` thread may not push to or open a PR on a public repository
  (`403 privacy_denied`).
- Errors: `400 invalid_repository` (owner/name segments must match
  `[A-Za-z0-9._-]`, at most 100 characters, no leading `.`),
  `409 repository_already_attached`, `409 workspace_not_empty`,
  `409 repository_not_attached`, `403 github_unauthorized`,
  `404 repository_not_found`, `422 github_rejected`,
  `502 github_unavailable`, `502 git_failed` (with the runner's message),
  `503 runner_unavailable`, `403 agent_runner_unavailable`.
- Clone and push run under the runner client's `git_timeout` (10 min by
  default) rather than its 60 s request timeout; the HTTP request stays open
  for the whole clone.
- The clone base URL is `https://github.com`;
  `AppServices::with_github_git_base` overrides it for tests.

### 4.3.2 Workspace-attached threads

`POST /threads` accepts an optional `workspace_id`. The server verifies that the
workspace belongs to the authenticated user and has the same privacy level as
the thread, then records `WorkspaceAttached`. A thread without a repository
uses `<workspace>/scratch`; a repository is cloned once into
`<workspace>/repos/<owner>__<name>`, and each attached thread receives an
isolated branch worktree at
`<workspace>/worktrees/<owner>__<name>/<thread-short-id>`. Harness turns,
terminals, repository status and pushes use that per-thread worktree. Threads
without a workspace retain their existing per-thread workspace layout.

### 4.4 Git credential helper

Model-run commands (`git push` typed by the agent) must not see tokens.

- The runner installs `git-credential-agent` as the credential helper for
  `https://github.com` in its system gitconfig.
- The helper talks to the runner over a Unix socket that is **not** mounted in
  the inner sandbox (tools.md §7.2). Commands inside the sandbox therefore get
  no credentials: `git push` from `exec_command` fails with an authentication
  error. The model is instructed (base prompt) to use the `git_push` and
  `create_pull_request` tools instead.
- `git_push {remote_branch?, force?}` and `create_pull_request {title, body,
  base?, draft?}` are tools registered when the workspace repository has a
  GitHub connection. They go through approval (§4.3) and then `GitOp`.
  `remote_branch` defaults to the thread's branch; pushing to the repository's
  default branch is rejected so agents must use a pull request.
- For `GitOp`, the runner runs git outside the inner sandbox with the helper
  socket available; the helper answers only for the repository URL in the
  current `GitOp` and only with the token delivered with it, then forgets it.
- Harnesses that push by themselves (Claude Code, Codex) run with the same
  helper available only when the user enables "harness may push" for that
  thread; otherwise the helper denies requests from harness process trees.

Native turns register `git_push {force?}` and `create_pull_request {title,
body?, base?, draft?}` when the thread has an attached GitHub repository and
the turn runs `auto` or `full-auto`. Both ask for approval as
`mcp_tool {server: "github", tool, args}` under every profile, including
`full-auto`, because publishing cannot be undone. They share the code of
`POST /threads/{id}/push` and `POST /threads/{id}/pull_request`: the push
targets the thread's branch, the same privacy check applies, and HTTP errors
come back to the model as failed tool output with the error body.

### 4.5 SSH and other remotes

For runner-side SSH operations, the broker may provide a private key and a
pinned `known_hosts` entry with the operation. The runner validates that the
entry matches the SSH URL, writes both values to a per-operation temporary
directory (the private key is mode `0600`), and invokes Git with
`GIT_SSH_COMMAND` configured for `IdentitiesOnly=yes`, strict host-key checking,
and that pinned host file. The temporary files are removed when the operation
finishes; the key is not exposed to the agent workspace. SSH connections are
not yet configurable from the control plane, so broker operations currently
cannot supply these credentials.

## 5. Snapshots and undo

### 5.1 Turn snapshots

At turn start (before the first mutating tool call) the runner records a
snapshot of each attached worktree:

```text
snapshot(worktree):
    tree = git write-tree using a temporary index:
        GIT_INDEX_FILE=.agent/tmp-index git add -A (respecting .gitignore)
        git write-tree
    commit = git commit-tree tree -p HEAD -m "agent snapshot <thread>/<turn>"
    git update-ref refs/agent/snapshots/<thread>/<turn> commit
```

This is the Codex "ghost commit" approach: snapshots never touch the user's
index, branch or stash, and untracked non-ignored files are included. Files
larger than 10 MiB and ignored paths are excluded and listed in the snapshot
record as `not_restorable`.

### 5.2 Undo

`POST /threads/{id}/turns/{turn_id}/undo` restores the worktree to the
snapshot taken at the start of that turn:

1. Refuse if a turn is running.
2. Compute the paths changed since the snapshot; show them for confirmation
   (UI) — the request carries the confirmed path list hash.
3. `git read-tree` + `git checkout-index` from the snapshot for tracked paths;
   delete files that did not exist in the snapshot; leave `not_restorable`
   paths untouched and report them.
4. Record an `Undo` notice item; the model sees a developer message on the next
   turn that the worktree was reverted to before turn N.

Undo does not rewrite git history the agent created with commits; it restores
working-tree content. Reverting commits is a normal git action.

Snapshot refs older than 14 days or beyond the latest 50 per thread are pruned.

Native turns with a runner workspace snapshot the thread's cwd at turn start.
The undo request body is `{"expected_paths": [...]}`; until it matches the
sorted changed paths the route answers `409 confirmation_required` with
`paths`, and with a match it answers `{restored, deleted, skipped}`. A running
or pending turn answers `409 thread_busy`, and a turn without a snapshot
answers `409 snapshot_unavailable`.

### 5.3 Fork

Forking a thread at a turn (`events-and-storage.md` §6.1) creates a new
worktree from that turn's start snapshot, on a new branch, so the fork can
diverge without affecting the original.

The fork's branch (`agent/<short id>` of the new thread) starts at the
snapshot's parent commit, and the snapshot's content is then restored into the
new worktree, so uncommitted and untracked files carry over without a snapshot
commit entering the branch. The fork copies the thread's settings, workspace
attachment and model history from before `at_turn` started. A thread that
shares its workspace's scratch directory, or whose turn has no snapshot, forks
history only.

### 5.4 Turn diff

The final turn diff (agent-loop.md §2.5) is `git diff <turn-start snapshot>`
against a fresh snapshot at turn end, which captures edits made by shell
commands as well as by `apply_patch`.

The end snapshot is kept at `refs/agent/turn-end/<thread>`, and a non-empty
diff is emitted as `TurnDiff` immediately before `TurnCompleted`.

The runner protocol carries these operations as `Snapshot`, `Restore`,
`SnapshotDiff` (paths and binary patch between two snapshot commits),
`SnapshotChanges` (paths differing from the current working tree, for the undo
confirmation) and `PruneSnapshots`.

## 6. Context files from the workspace

`ReadContextFiles` (architecture.md §3.1) returns for the cwd:

- the project root (nearest `.git` ancestor) and repository identity;
- the `AGENTS.md` chain (agent-loop.md §6.2);
- skills under `.agents/skills/` (agent-loop.md §6.3);
- trusted repository config, roles, rules, hooks and MCP config, only when the
  repository is trusted;
- git status summary: branch, ahead/behind, dirty file count.
