# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-17

### Added

- Releases have a built binary for Apple Silicon Macs with macOS 15 or newer. It
  needs Homebrew's libetpan.
- `zig build install-claude-code`, `install-claude-desktop` and
  `install-chatgpt` install the server and register it with that client. The
  matching `uninstall-` steps remove the registration.
- `zig build install-local` and `uninstall-local` install and remove the binary
  in `~/.local/bin`.
- `tp_imap_mcp auth` preselects the account's login in the browser, so a browser
  signed in to another account does not authorize that one by mistake.

### Changed

- Building needs Zig 0.17.1 or newer.
- `zig build` fails if the versions in `build.zig.zon` and `src/mcp.zig` differ.

### Fixed

- Dropping a dead connection no longer blocks while waiting for the mail server
  to answer a logout.
- The package version in `build.zig.zon` matches the version the server reports. It
  was 0.0.0.

## [0.1.0] - 2026-10-09

Initial version.

### Added

- Several IMAP accounts in one server, over verified TLS, on Apple Silicon macOS
  and Ubuntu.
- Password login, and OAuth 2.0 (XOAUTH2) for Gmail and Microsoft 365.
  Credentials come from environment variables, optionally through 1Password.
- Tools to search and read mail, list attachments, change keywords and save
  drafts.
- Tools to create, rename and delete folders, and to move and copy messages, with
  dry runs and protected system folders.
- `organize_mailbox` and `apply_organization`, which sort a mailbox from a plan
  you confirm first.
- Accounts are read-only unless changes are allowed for them.
- Filters that withhold password-reset and one-time-code emails, and sanitizing
  of everything the model sees.
- A local cache of folder lists and message headers, and an audit log of every
  tool call.
