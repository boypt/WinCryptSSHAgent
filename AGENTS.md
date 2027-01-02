# AGENTS.md

Windows-only SSH agent (Go) exposing Windows Certificate Store / smart-card keys over multiple SSH agent protocols. Fork of `buptczq/WinCryptSSHAgent` — module path is still `github.com/buptczq/WinCryptSSHAgent`; use that in imports.

## Development Rules
- Do not preserve backward compatibility.
- Choose the simplest implementation that fully meets the current requirements.
- Prefer established, well-maintained libraries over custom implementations.

## Forked deps (windows/arm64; remove when upstream catches up)
- `go.mod` replaces `hattya/go.notify => boypt/go.notify v0.2.1` (syncs upstream v0.2.0 and adds missing `windows/arm64` syscall bindings, isomorphic to amd64).
- Drop the replace once upstream merges/releases an equivalent (go.notify with arm64 files).

## Tests, build & verify

- Add unit tests for every new deterministic logic path, especially formatting, state selection, filtering, and precedence rules. Test behavior and outcomes from a functional perspective; do not assert UI copy, labels, tooltips, log/flag strings, or other fixed data values that merely mirror the implementation. Prefer small standard-library, table-driven tests with boundary cases.
- Keep pure logic in platform-independent packages so it can be tested on Linux. Current portable test command: `go test ./internal/keydisplay`. Do not assume `go test ./...` can run on Linux; the app and many packages call Win32 APIs.
- For Win32-specific behavior, cross-compile and use the UI smoke-test procedure below instead of writing tests that only assert mocked Win32 calls.
- `go vet ./...` has pre-existing `possible misuse of unsafe.Pointer` warnings (`utils/pageant.go`, `capi/wincapi.go` - Win32 interop). Don't treat them as regressions; just don't add new ones.
- The app is GUI + Win32 (`x/sys/windows`, winio, WMI): it cannot run on Linux/macOS. Cross-compile instead:
  - `go test ./internal/keydisplay` — run portable unit tests.
  - `GOOS=windows GOARCH=amd64 go build` — quick check build
  - `GOOS=windows GOARCH=amd64 go vet ./...` — static checks (expect only the known unsafe.Pointer warnings above).
  - `make` — full 64-bit build: syncs `versioninfo.json` from the latest `v*` git tag (requires `jq`), runs `go generate`, injects version ldflags (`-X main.agentVersion/...`), outputs `WinCryptSSHAgent.exe`. Restores `versioninfo.json` afterward locally (CI keeps it changed).
  - `make all` → amd64 + arm64; `make <arch>` (`amd64`/`arm64`) → single arch; `make clean` removes built exes and generated `*.syso`.
  - When building manually with `go build`, add `-ldflags "-w -s -H=windowsgui"` (same as in `Makefile`).
- `go generate` runs `goversioninfo` with `-platform-specific` — install first: `go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest`. It generates `resource_windows_<arch>.syso` files (all gitignored via `*.syso`).
  - Known quirk: the `Makefile` injects `-X main.agentCommit`, but `main.go` declares `agentBuildHash` — the linker silently ignores `-X` for nonexistent vars, so the commit hash never lands in the binary.

## Release

- Release flow: push the default remote's `master` first (`git push`), then create the lightweight tag (`git tag vX.Y.Z`) and push it. CI only needs the tag (it checks out the tag ref with full history), but mainline must be pushed explicitly: pushing a tag uploads the commits without moving the remote `master` ref.
- **Before tagging, write the CHANGELOG entry**: add a new `## vX.Y.Z` section to `CHANGELOG.md` at release time (there is no maintained Unreleased section; backfill any missed releases the same way) and push that commit first, so the tagged tree carries the release notes. Keep entries high-level — new features and notable changes only, no implementation detail (flag/env names, registry paths, internal identifiers, precedence chains). v1.3.2 and v1.4.0 were tagged without this step and had to be backfilled afterwards.
- CI (`.github/workflows/go.yml`) triggers only on pushing a `v*` tag: builds amd64 + arm64 via `make all` and uploads `WinCryptSSHAgent*.exe` to a **prerelease**. Full git history is fetched because the version derives from `git describe`.
- House style after CI: edit the release to a formal/latest one with notes copied verbatim from the new `CHANGELOG.md` section, e.g. `gh release edit vX.Y.Z --notes-file <md> --prerelease=false --latest`. Tags are lightweight.

## Architecture

- `main.go` — entrypoint: single-instance mutex, systray, debug-log setup, confirm-mode resolution, selects agent backend, launches all `app.Application`s.
- `app/` — one file per transport/protocol (WSL, Hyper-V vsock, Cygwin socket, named pipe, Pageant, XShell, pubkey view). Each implements the `Application` interface (`app/app.go`); new apps must be added to the `applications` slice in `main.go`.
- `sshagent/` — agent backends: `CAPIAgent` (Windows CryptoAPI), `KeyRingAgent` (in-memory fallback), `HVAgent` (Hyper-V guest mode), `WrappedAgent` (composes backends). `SourceAgent` tags requests with the transport's full name so backends can report `Source:`.
- `internal/keydisplay/` — platform-independent key-manager display formatting and state labels; its table-driven unit tests run on Linux.
- `capi/` — CryptoAPI bindings; `utils/` — Win32 helpers (UAC, WSL2 detection, Hyper-V, notifications, confirm dialog + registry).
- Runtime mode switch in `main.go`: if `ConnectHyperV` (dial to `HvsockGUIDParent`) succeeds, the process is inside a guest VM and acts as an agent *client* (`HVAgent`) — all signing is forwarded over vsock to the host's WinCryptSSHAgent. On the physical host the dial fails (not supported), so it serves local cert-store keys via CAPI. WSL2/Linux guests use the same vsock service but connect via socat (byte-forwarder) rather than running this exe.
- Systray menu (`github.com/hattya/go.notify`): the native popup is rebuilt from the Go-side item list on every right-click, and `sysTray.CreateMenu()` replaces that list. `buildMenu()` in `main.go` currently registers application items, **Agent Status**, and **Exit**; call it from the event-loop goroutine whenever menu state changes. Avoid unnecessary separators in the compact three-item menu.

## Runtime flags / env (useful when debugging)

- `WCSA_DEBUG=1` → redirects stdout/stderr to `%USERPROFILE%\WCSA_DEBUG.log` (no console; binary is built `-H=windowsgui`).
- `-i` installs the Hyper-V guest communication service (needs elevation); `-disable-capi` forces in-memory keyring; `-disable-pin-cache` clears smart-card PIN cache after each op.
- `WCSA_CHECKSVR=1` → before each CAPI signing, warns if the Smart Card service is stopped and offers to restart it.
- Confirm mode: `-confirm` flag or `WCSA_CONFIRM=1` forces Manual Confirm and writes the registry; otherwise state loads from `HKCU\Software\WinCryptSSHAgent` DWORD `ConfirmRequired` (absent → Auto). Manual = blocking Yes/No dialog per signing and the "Authenticated" toast is suppressed; Auto = silent signing + toast.

## Dialogs (confirm UI)

- Confirm dialog = `MessageBox` (`MessageBoxIndirect` with `MB_USERICON` + plain-`MessageBox` fallback in `utils/confirm.go`). `TaskDialogIndirect` was tried and reverted — its popup is noticeably slower. Keep the manifest anyway: Common-Controls v6 gives `MessageBox` modern visuals for free.
- Manifest wiring: `versioninfo.json` `ManifestPath` = `app.manifest` (Common-Controls 6.0), embedded by `goversioninfo` during `go generate`. It must be committed — the `Makefile` reverts uncommitted `versioninfo.json` locally after a successful build (`restore-version`; on a failed build restore it manually with `git checkout -- versioninfo.json`), silently dropping the manifest on the next generate.
- goversioninfo id quirk: the manifest occupies resource id 1, shifting the icon group from id 1 to id 2. All icon loads handle both layouts: `initSystray` tries `LoadIcon(2)` then `LoadIcon(1)`; `messageBoxConfirm` tries iconResId 2, then 1, then plain `MessageBox`.
- Caption icon: `MessageBox` resolves the title-bar icon as exe icon id 1 and falls back to the generic `IDI_APPLICATION` icon after the shift. The foreground watcher (`utils/foreground.go`) sets `WM_SETICON` (`ICON_SMALL` + `ICON_BIG`) with the app icon (ids {2,1}, `LR_SHARED`) once the dialog appears.
- Focus: a background tray process cannot rely on `MB_SETFOREGROUND` (foreground-lock no-op). `raiseDialogWhenShown` pins the OS thread, finds the `#32770` dialog via `EnumThreadWindows`, and forces foreground via temporary `AttachThreadInput`. Applies to any thread-owned modal dialog.
- Debugging dialogs from Linux (cannot run): inspect PE resources (e.g. throwaway `debug/pe` lister) for `RT_GROUP_ICON` / `RT_MANIFEST` ids; `WCSA_DEBUG=1` log captures Win32 `HRESULT`s.

## Native UI notes & smoke tests

- The row-list window is partly owner-drawn and partly native child controls. Select the intended font into the paint HDC; send `WM_SETFONT` to buttons, checkboxes, and tooltips too. The current content font is Segoe UI; gray fingerprint details use Consolas. Destroy the parent/child windows before deleting their `HFONT`s.
- When rows are refreshed or removed, refresh row-index/control-ID mappings, checkbox states, and tooltip hit regions together. Keep scrolling, row separators, checkboxes, and tooltips based on the same row-top calculation.
- For vertical layout changes, use a named offset and apply it consistently to headers, row tops, child controls, footer/buttons, scroll limits, and auto-sizing. Recheck both short auto-sized lists and tall scrollable lists.
- Native UI cannot be exercised by Linux cross-compilation alone. For visual/interaction changes, use a throwaway Windows demo harness outside the repo (for example under `/tmp/opencode`) that calls `utils.ShowRowListWindow` with representative static rows and stub callbacks. Build it for Windows amd64, launch on Windows (or via WSL Windows interop), capture a screenshot with PowerShell, and inspect the actual window.
- The UI smoke pass should include Windows Cert, Memory, and Upstream row groups; check font and spacing, labels/button order, hover tooltips, scrolling, and checkbox actions. Exercise a stub Remove All that removes Memory rows, then verify surviving checkbox IDs/states and tooltip hit regions match the refreshed rows. Keep demo binaries, scripts, and screenshots out of commits.
- When investigating a busy cursor, time data loading, native row-control creation, tooltip registration, first paint, and foreground activation separately. In one 3-row check, all row-window setup completed in about 32 ms and tooltip registration took about 3 ms, so a multi-second cursor should not be attributed to tooltip text without further evidence. Remove temporary timing instrumentation after diagnosis.

## Conventions

- Per README: use GitHub issues for everything; discuss non-trivial changes in an issue before a PR.
- Commit messages must start with a conventional type prefix such as `fix:`, `chore:`, `refactor:`, or `feat:`. Use descriptive subjects; messages are not limited to one sentence, and a body may provide additional detail.
- Comments and some script messages are a mix of English and Chinese — match the file you're editing.
- User-facing prompts (dialogs, toasts, menus) are English-only. Keep the copy short and plain: prefer few, simple, common words over long or technical phrasing, and let surrounding context (e.g. the button the item sits under) carry the detail instead of spelling everything out in each label.
- User-facing label for the transport origin is `Source:` (not `Channel:`) in both dialogs and notifications.
