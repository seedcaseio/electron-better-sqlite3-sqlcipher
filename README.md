# electron-better-sqlite3-sqlcipher

[![npm version](https://img.shields.io/npm/v/electron-better-sqlite3-sqlcipher)](https://www.npmjs.com/package/electron-better-sqlite3-sqlcipher)
[![license](https://img.shields.io/npm/l/electron-better-sqlite3-sqlcipher)](./LICENSE)
[![node](https://img.shields.io/node/v/electron-better-sqlite3-sqlcipher)](https://nodejs.org)

Builds `better-sqlite3` against SQLCipher for an Electron app, and provides a small typed API to open encrypted databases with the SQLCipher build.

## Role

- Compiles the host app's `better-sqlite3` with the vendored SQLCipher amalgamation (crypto provider: CommonCrypto on macOS, OpenSSL elsewhere).
- Provides a small typed adapter around `better-sqlite3` + SQLCipher PRAGMAs.
- Keeps native encryption concerns outside the app's business and UI layers.

## Public API

- `openEncryptedDatabase(options)`: with `passphrase` (SQLCipher derives the key with PBKDF2, `kdfIter`), or with `rawKey` (a key the app derived itself, see below).
- `closeDatabase()`
- `runMigrations(migrate)`
- `isCipherAvailable(databaseCtor?)`
- `applySecurityPragmas(db, passphrase, options?)`: rejects a passphrase containing a NUL character or written in SQLCipher's raw key syntax `x'...'`.
- `assertCipherAvailable(db)`: throws unless the connection runs SQLCipher (`openEncryptedDatabase` already calls it).
- `assertEncryptionActive(db)`: throws unless the key attached an encrypting codec to the connection (`PRAGMA cipher_status`). `applySecurityPragmas` calls it right after the key, before any write.
- `applyRawKeyPragmas(db, { key, salt? }, options?)`: same as `applySecurityPragmas` with a raw key. It does not apply the rules on the file: without a salt, on an empty or missing file, SQLCipher would write a random salt. Prefer `openEncryptedDatabase`.
- `readDatabaseSalt(dbPath)`: the salt SQLCipher stores in clear in the first 16 bytes of an existing database, as 32 lowercase hexadecimal characters. Only while the database is closed in this process (see below).
- `exportEncryptedCopy(db, targetPath, { key, salt? })`: writes an encrypted copy of an open database into a new file, under another raw key (see below).
- `DatabaseFileError`: thrown when a file cannot be used with a raw key; its `code` is one of `FILE_EXISTS`, `FILE_MISSING`, `FILE_TOO_SHORT`, `FILE_NOT_PAGE_ALIGNED`, `FILE_NOT_ENCRYPTED`. The message never quotes the file (other file system errors, such as a permission denied, are thrown as Node.js gives them).
- `getSqlcipherDatabaseCtor()`: `better-sqlite3` constructor bound to the SQLCipher build. Use it for every connection opened outside `openEncryptedDatabase`.
- `resolveSqlcipherBindingPath()`, `createSqlcipherDatabaseCtor(DatabaseModule, nativeBinding)`

## Raw key

For an app that derives the key itself (for example with Argon2id) instead of SQLCipher's PBKDF2:

```ts
// Create: the app draws the salt, derives the key from the password and the salt.
openEncryptedDatabase({ dbPath, rawKey: { key, salt } });
// Open: the app reads the salt, derives the key again, and opens with the key alone.
const salt = readDatabaseSalt(dbPath);
openEncryptedDatabase({ dbPath, rawKey: { key } });
```

- `key`: exactly 64 lowercase hexadecimal characters (256 bits); `salt`: exactly 32 (128 bits). Anything else is refused before anything reaches the database, and the messages never include them. `kdfIter` is refused: SQLCipher runs no key derivation.
- **Create** (with a salt): refused if anything is at the path, a link included, or if `-wal`, `-shm` or `-journal` files are left there (`FILE_EXISTS`). Page 1 is written at once and `PRAGMA cipher_salt` must equal the given salt, or the call throws: SQLCipher applies the salt only when it first writes page 1. When the creation fails after the connection was opened, the files it made are removed, so that the next attempt is not refused.
- **Open** (without a salt): SQLCipher reads the salt from the file. A file shorter than one page would silently get a new random salt, and would never open again with this key: the file must exist (`FILE_MISSING`), hold at least one 4096-byte page (`FILE_TOO_SHORT`), whole pages only (`FILE_NOT_PAGE_ALIGNED`), and not be a plain SQLite database (`FILE_NOT_ENCRYPTED`). `readDatabaseSalt` applies the same checks. Before any write, the database is read once and its salt must be the one read before opening: a file replaced in between is refused. A failed open never removes anything.
- A wrong key passes the file checks and fails on that first read (`file is not a database`), whatever the journal mode, without changing the file.
- With a raw key, `openEncryptedDatabase` throws if a database is already open, instead of returning it.
- Settings of `cipher_compatibility = 4` (page size 4096, HMAC-SHA512, no plaintext header): the salt is the first 16 bytes of the file.

### Changing the key

`PRAGMA rekey` rewrites the database itself, in place. `exportEncryptedCopy` leaves it untouched and writes a copy instead, which the app checks, then renames over the database:

```ts
exportEncryptedCopy(db, `${dbPath}.new`, { key: newKey });
// 1. Write nothing more to db: it would not be in the copy.
// 2. Open the copy alone with newKey, check its contents, close it.
// 3. Close db, then check that no -wal, -shm or -journal file is left beside either file:
//    an old -wal would be read with the new database. fsync the folder, so that a power
//    loss cannot bring one back.
// 4. Rename the copy over dbPath, then fsync the folder again.
```

- Without a `salt`, the copy keeps the salt of the database, read through the connection. Do not read it with `readDatabaseSalt` while the database is open: on Linux and macOS, closing any descriptor of a file drops every lock the process holds on it, SQLite's included, and another process could then write to the database.
- The copy is attached with the key and the path as bound parameters (never written into the SQL text; the `verbose` option of `better-sqlite3`, meant for debugging, does print bound values), checked to be encrypted (`cipher_status`) before anything is written to it, then filled by `sqlcipher_export`. `user_version` and `application_id`, which `sqlcipher_export` leaves out, are copied too.
- Not kept: the rowids of tables without an `INTEGER PRIMARY KEY`, which are renumbered, and `auto_vacuum`. The copy uses the cipher settings a new database would get (`cipher_default_*`).
- The copy uses the rollback journal and `synchronous = FULL`: when the call returns, the copy is written and no `-wal` file is left beside it. Its salt is checked, through SQLCipher and then in the first 16 bytes of the file. The file is created for its owner only (`0600`).
- Nothing may be at `targetPath` (`FILE_EXISTS`, journal files included), and `db` must not be inside a transaction. On any error, the copy is detached and what was written at `targetPath` is removed, as far as the system allows; the database itself is never changed.

## Why the SQLCipher build is loaded explicitly

`better-sqlite3` 13 ships prebuilt binaries (`prebuilds/`) built with plain SQLite, without SQLCipher. By default it skips compiling when a prebuild exists for the host, and loads the prebuild before `build/Release`. This package therefore:

- compiles with `--force_build=1 --sqlite3=<amalgamation>` (`scripts/rebuild-electron-sqlcipher.sh`);
- opens every connection with `nativeBinding` pointing at `better-sqlite3/build/Release/better_sqlite3.node`;
- `openEncryptedDatabase` refuses to open a database when `cipher_version` is empty. Connections opened with `getSqlcipherDatabaseCtor()` directly must call `assertCipherAvailable(db)` themselves;
- `applySecurityPragmas` enables `cipher_memory_security` before the key, unless `memorySecurity: false`. It is process-wide and can only be enabled: `false` never turns it off. Freed SQLite allocations are zeroed; locking them in RAM is best effort (beyond `RLIMIT_MEMLOCK` on Linux or the Windows working set, memory stays pageable without any error);
- `applySecurityPragmas` checks `cipher_status` right after the key and throws before any write if encryption is not active.

Host apps should not ship `better-sqlite3/prebuilds/`, and should never `require('better-sqlite3')` directly to open a database.

## Install

```bash
npm i electron-better-sqlite3-sqlcipher better-sqlite3@^13
```

`better-sqlite3` is a peer dependency: the host app provides the single copy that gets rebuilt with SQLCipher.

`postinstall` tries to bootstrap automatically (best effort). If it fails, install still succeeds and you can run strict mode manually.

For deterministic local/CI setup, run strict mode manually:

```bash
npm run sqlcipher:bootstrap:strict
```

Host app resolution:

- Scripts use `ELECTRON_SQLCIPHER_APP_ROOT` (or `INIT_CWD`) to find the host app root.
- The Electron version is read from the host `package.json`. Set `ELECTRON_VERSION` explicitly if it is not found there.

## Platforms

Linux: supported and tested. Windows: supported, to be revalidated after the move to Electron 45, better-sqlite3 13 and SQLCipher 4.20. macOS: builds and runs on Apple Silicon (macOS 15), Intel not tested.

- Linux: the bundled Bash scripts build and check the runtime.
- Windows: the host app runs its own build (same `node-gyp` flags and amalgamation) and must ship the OpenSSL DLLs next to the executable.
- macOS: the same Bash scripts build with CommonCrypto, part of the system: no OpenSSL to install or ship. The database format is the same on every platform.

## System dependencies

Linux: `build-essential`, `python3` and the OpenSSL 3.x development headers (`libssl-dev`). SQLCipher 4.7+ no longer supports OpenSSL older than 3.0.

macOS: the Xcode Command Line Tools (`xcode-select --install`).

## SQLCipher version

The amalgamation in `vendor/sqlcipher-amalgamation/` is generated from SQLCipher `v4.20.0` (SQLite 3.54.1) (see `VERSION.txt`). To move to another release, see [`vendor/README.md`](vendor/README.md).

## Runtime versions

- Node.js: `>=22.14.0`
- `better-sqlite3`: `^13.0.3` (N-API)
- Electron host app: `45.x`

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)

Third-party code shipped in this package:

- SQLCipher (`vendor/sqlcipher-amalgamation/`), Copyright Zetetic LLC, BSD-style license: see [`vendor/sqlcipher-amalgamation/LICENSE`](vendor/sqlcipher-amalgamation/LICENSE).
- SQLite, on which SQLCipher is based, is in the [public domain](https://sqlite.org/copyright.html).

The native module built by this package contains SQLCipher. An app that ships it in binary form must reproduce the SQLCipher copyright notice and license in its documentation or other materials (for example an "About" or third-party notices screen).
