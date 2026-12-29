# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## 0.6.0 - 2026-12-29

### Added

- macOS (Apple Silicon): the build script uses CommonCrypto, part of the system, instead of OpenSSL. Same database format as on Linux and Windows.

## 0.5.0 - 2026-12-12

### Added

- `exportEncryptedCopy(db, targetPath, { key, salt? })`: an encrypted copy of an open database in a new file, under another raw key, to change the key without rewriting the database in place (`sqlcipher_export` into a database attached with bound parameters, encryption checked before any write, `user_version` and `application_id` copied, rollback journal and `synchronous = FULL`, salt checked, the database's own by default). Refuses an existing target (`FILE_EXISTS`) and removes the copy on any error.
- `readDatabaseSalt`: documented that it must not be called on a database open in the same process (on Linux and macOS, it would drop SQLite's locks).

## 0.4.0 - 2026-12-11

### Added

- Raw key: `openEncryptedDatabase({ dbPath, rawKey: { key, salt? } })` and `applyRawKeyPragmas`, for a 256-bit key the app derives itself (64 lowercase hexadecimal characters; with a 128-bit salt, 32 characters, to create). No PBKDF2, no `kdf_iter`. On creation, page 1 is written at once and SQLCipher's salt is checked against the given one. The refusal of the raw key syntax inside a passphrase stays.
- `readDatabaseSalt(dbPath)` and `DatabaseFileError` (`FILE_EXISTS`, `FILE_MISSING`, `FILE_TOO_SHORT`, `FILE_NOT_PAGE_ALIGNED`, `FILE_NOT_ENCRYPTED`): the rules on the file when the key is raw, checked before the connection is opened. Creating refuses links and leftover journal files, and removes what a failed creation made; opening checks, before any write, that the file's salt did not change since it was read. With a raw key, an already open database is never handed back.

## 0.3.0 - 2026-11-03

### Changed

- **Breaking:** `applySecurityPragmas` and `openEncryptedDatabase` reject a passphrase containing a NUL character (it cut the `PRAGMA key` statement short, and the resulting SQLite error quoted the start of the passphrase) or written in SQLCipher's raw key syntax `x'...'` (which skipped key derivation). The error messages never include the passphrase. A database created with such a passphrase no longer opens: change its key with an earlier version first (`PRAGMA rekey`).

## 0.2.1 - 2026-11-01

### Added

- `vendor/sqlcipher-amalgamation/LICENSE`: the SQLCipher license now ships with the vendored amalgamation, and `npm run sqlcipher:prepare` copies it on every refresh. The README lists the third-party code and the notice an app must reproduce when it ships the native module.
- `CHANGELOG.md`, `CONTRIBUTING.md` and `RELEASE.md`.
- `prepublishOnly` runs the tests: `npm publish` is aborted when a test fails.

### Changed

- `applySecurityPragmas` and `openEncryptedDatabase` validate `kdfIter` (positive integer) and `journalMode` (one of the documented modes) at runtime, and throw before anything is sent to the database. Values allowed by the TypeScript types are unaffected.
- The package no longer ships the declaration source map (`dist/index.d.ts.map`), which pointed to sources that are not published, and `npm run build` now removes stale build files first.

## 0.2.0 - 2026-10-30

First public release on npm.

### Added

- `openEncryptedDatabase`, `closeDatabase`, `runMigrations`, `isCipherAvailable`, `applySecurityPragmas`, `assertCipherAvailable`, `assertEncryptionActive`, `getSqlcipherDatabaseCtor`, `resolveSqlcipherBindingPath` and `createSqlcipherDatabaseCtor`.
- Build scripts that compile the host app's `better-sqlite3` with the vendored SQLCipher amalgamation for Electron, and a runtime check run after each build.
- Best effort bootstrap on `postinstall`, and a strict mode (`npm run sqlcipher:bootstrap:strict`).
- Signature check of the SQLCipher release tag against a pinned key when the amalgamation is regenerated.

### Requirements

- SQLCipher 4.20.0 (SQLite 3.54.1), `better-sqlite3` ^13.0.3, Electron 45, Node.js 22.14 or later.
