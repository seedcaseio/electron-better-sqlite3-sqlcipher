import * as fs from 'fs';
import * as path from 'path';
import type BetterSqlite3 from 'better-sqlite3';

export type BetterSqlite3Database = BetterSqlite3.Database;
export type BetterSqlite3Ctor = new (path: string) => BetterSqlite3Database;
type BetterSqlite3Module = new (path: string, options?: BetterSqlite3.Options) => BetterSqlite3Database;

export type SecurityPragmaOptions = {
  kdfIter?: number;
  /**
   * Enables `PRAGMA cipher_memory_security` (default true): SQLite allocations, page buffers
   * included, are zeroed when freed and mlocked on a best-effort basis. Process-wide, and
   * SQLCipher can only enable it: `false` skips enabling but never turns it off.
   */
  memorySecurity?: boolean;
  foreignKeys?: boolean;
  secureDelete?: boolean;
  journalMode?: 'DELETE' | 'TRUNCATE' | 'PERSIST' | 'MEMORY' | 'WAL' | 'OFF';
};

/**
 * A raw 256-bit key, derived by the caller (SQLCipher then skips PBKDF2).
 * `key`: 64 lowercase hexadecimal characters. `salt`: 32 lowercase hexadecimal characters,
 * given only to create a new database, which then stores exactly this salt; to open an
 * existing database, leave it out (SQLCipher reads the salt from the file).
 */
export type RawKey = {
  key: string;
  salt?: string;
};

type DatabaseLocation = {
  dbPath: string;
  databaseCtor?: BetterSqlite3Ctor;
};

export type OpenEncryptedDatabaseOptions =
  | (SecurityPragmaOptions & DatabaseLocation & { passphrase: string; rawKey?: undefined })
  | (Omit<SecurityPragmaOptions, 'kdfIter'> & DatabaseLocation & { rawKey: RawKey; passphrase?: undefined });

/** Why a database file cannot be used with a raw key. The message never quotes the file. */
export type DatabaseFileErrorCode =
  /** Creating with a salt: a file is already there. */
  | 'FILE_EXISTS'
  /** Opening: there is no file. */
  | 'FILE_MISSING'
  /** Opening: shorter than one page, so it holds no salt (SQLCipher would write a new one). */
  | 'FILE_TOO_SHORT'
  /** Opening: not a whole number of pages. */
  | 'FILE_NOT_PAGE_ALIGNED'
  /** Opening: a plain, unencrypted SQLite database. */
  | 'FILE_NOT_ENCRYPTED';

export class DatabaseFileError extends Error {
  readonly code: DatabaseFileErrorCode;
  constructor(code: DatabaseFileErrorCode) {
    super(`Database file cannot be used: ${code}.`);
    this.name = 'DatabaseFileError';
    this.code = code;
  }
}

const DEFAULT_KDF_ITER = 256000;
/** SQLCipher 4 page size (cipher_compatibility = 4); the salt is the first 16 bytes of page 1. */
const PAGE_SIZE = 4096;
const SALT_BYTES = 16;
const RAW_KEY = /^[0-9a-f]{64}$/;
const RAW_SALT = /^[0-9a-f]{32}$/;
const SQLITE_HEADER = Buffer.from('SQLite format 3\0', 'latin1');
/** SQLCipher reads a key of this shape as raw key material and skips PBKDF2. */
const RAW_KEY_SYNTAX = /^x'[0-9a-f]*'$/i;
const JOURNAL_MODES: readonly string[] = ['DELETE', 'TRUNCATE', 'PERSIST', 'MEMORY', 'WAL', 'OFF'];
let activeDb: BetterSqlite3Database | null = null;

export function openEncryptedDatabase(options: OpenEncryptedDatabaseOptions): BetterSqlite3Database {
  const rawKey = options.rawKey;
  if (rawKey !== undefined && activeDb) {
    // Never hand back another database than the one this key and salt describe.
    throw new Error('A database is already open: close it first.');
  }
  if (activeDb) return activeDb;
  let fileSalt: string | null = null;
  const creating = rawKey !== undefined && rawKey !== null && rawKey.salt !== undefined;
  if (rawKey !== undefined) {
    if (options.passphrase !== undefined) {
      throw new Error('Invalid options: give either a passphrase or a raw key, not both.');
    }
    // Every check before the connection: opening it can already create the file.
    checkRawKeyOptions(rawKey, options);
    fileSalt = checkRawKeyFile(options.dbPath, creating);
  }
  const db = new (options.databaseCtor ?? getSqlcipherDatabaseCtor())(options.dbPath);
  try {
    // Check SQLCipher before any PRAGMA that writes (journal_mode=WAL): a plain SQLite
    // build must never create an unencrypted vault file. cipher_version needs no key.
    assertCipherAvailable(db);
    if (rawKey !== undefined) applyRawKey(db, rawKey, options, fileSalt);
    else applySecurityPragmas(db, options.passphrase, options);
  } catch (err) {
    db.close();
    // The file did not exist before this call: remove what the failed creation left, so
    // that the next creation is not refused (FILE_EXISTS) or the next open (FILE_TOO_SHORT).
    if (creating && options.dbPath !== ':memory:') removeDatabaseFiles(options.dbPath);
    throw err;
  }
  activeDb = db;
  return db;
}

export function closeDatabase(): void {
  if (!activeDb) return;
  activeDb.close();
  activeDb = null;
}

export function runMigrations(migrate: (db: BetterSqlite3Database) => void = () => {}): void {
  if (!activeDb) throw new Error('Database is not open. Call openEncryptedDatabase() first.');
  migrate(activeDb);
}

export function isCipherAvailable(databaseCtor?: BetterSqlite3Ctor): boolean {
  const DbCtor = databaseCtor ?? getSqlcipherDatabaseCtor();
  let db: BetterSqlite3Database | null = null;
  try {
    db = new DbCtor(':memory:');
    db.pragma("key='probe'");
    const cipherVersion = db.pragma('cipher_version', { simple: true }) as string | undefined;
    return Boolean(cipherVersion);
  } catch {
    return false;
  } finally {
    db?.close();
  }
}

export function applySecurityPragmas(
  db: BetterSqlite3Database,
  passphrase: string,
  options?: SecurityPragmaOptions,
): void {
  // These values are interpolated into PRAGMA statements: check them at runtime, before
  // anything reaches the database, since TypeScript types do not exist at runtime.
  const kdfIter = options?.kdfIter ?? DEFAULT_KDF_ITER;
  if (!Number.isSafeInteger(kdfIter) || kdfIter < 1) {
    throw new Error('Invalid kdfIter: expected a positive integer.');
  }
  const journalMode = options?.journalMode ?? 'WAL';
  if (!JOURNAL_MODES.includes(journalMode)) {
    throw new Error(`Invalid journalMode: expected one of ${JOURNAL_MODES.join(', ')}.`);
  }
  // The messages below never include the passphrase.
  if (typeof passphrase !== 'string') {
    throw new Error('Invalid passphrase: expected a string.');
  }
  // A NUL ends the SQL statement early: the key would be truncated and the error
  // SQLite reports would quote the start of the passphrase.
  if (passphrase.includes('\0')) {
    throw new Error('Invalid passphrase: NUL characters are not allowed.');
  }
  // A passphrase shaped like x'<hex>' would be used as the raw key, without PBKDF2.
  if (RAW_KEY_SYNTAX.test(passphrase)) {
    throw new Error("Invalid passphrase: the raw key syntax x'...' is not accepted.");
  }
  // Before the key, so the copies of the passphrase SQLite makes while parsing it are wiped.
  if (options?.memorySecurity !== false) db.pragma('cipher_memory_security = ON');
  const escapedKey = passphrase.replace(/'/g, "''");
  db.pragma(`key='${escapedKey}'`);
  // Before any write (journal_mode=WAL can create the file): the key must have attached
  // an encrypting codec to this connection, not just loaded a SQLCipher-capable library.
  assertEncryptionActive(db);
  db.pragma(`kdf_iter=${kdfIter}`);
  applyConnectionPragmas(db, journalMode, options);
}

/**
 * Same as `applySecurityPragmas` with a raw key: SQLCipher runs no PBKDF2, so there is no
 * `kdf_iter`. With a salt (creation), checks that SQLCipher took exactly this salt.
 * Does not apply the rules on the file (`openEncryptedDatabase` does): without a salt, on an
 * empty or missing file, SQLCipher would write a random salt.
 */
export function applyRawKeyPragmas(
  db: BetterSqlite3Database,
  rawKey: RawKey,
  options?: Omit<SecurityPragmaOptions, 'kdfIter'>,
): void {
  applyRawKey(db, rawKey, options, null);
}

/** `fileSalt`: when opening, the salt read from the file before the connection was opened. */
function applyRawKey(
  db: BetterSqlite3Database,
  rawKey: RawKey,
  options: Omit<SecurityPragmaOptions, 'kdfIter'> | undefined,
  fileSalt: string | null,
): void {
  // Interpolated into PRAGMAs: checked first. The messages never include the key.
  const journalMode = checkRawKeyOptions(rawKey, options);
  if (options?.memorySecurity !== false) db.pragma('cipher_memory_security = ON');
  db.pragma(`key="x'${rawKey.key}${rawKey.salt ?? ''}'"`);
  assertEncryptionActive(db);
  if (rawKey.salt !== undefined) {
    // SQLCipher applies the given salt when it first writes page 1, and reports a
    // placeholder until then: write it now, without changing anything (user_version set
    // to its own value), so that the salt can be checked whatever the journal mode.
    const userVersion = db.pragma('user_version', { simple: true });
    if (!Number.isSafeInteger(userVersion)) throw new Error('Unexpected user_version.');
    db.pragma(`user_version = ${userVersion as number}`);
    const salt = db.pragma('cipher_salt', { simple: true }) as string | undefined;
    if (typeof salt !== 'string' || salt.toLowerCase() !== rawKey.salt) {
      throw new Error('SQLCipher did not take the given salt. Refusing to use the database.');
    }
  } else if (fileSalt !== null) {
    // Before any write: a wrong key fails here, on the first read ("file is not a
    // database"), and the salt must be the one read before opening (the file was not
    // replaced in between by one that would get a new random salt).
    db.prepare('SELECT count(*) FROM sqlite_master').get();
    const salt = db.pragma('cipher_salt', { simple: true }) as string | undefined;
    if (typeof salt !== 'string' || salt.toLowerCase() !== fileSalt) {
      throw new Error('The database file changed while it was opened. Refusing to use it.');
    }
  }
  applyConnectionPragmas(db, journalMode, options);
}

function applyConnectionPragmas(
  db: BetterSqlite3Database,
  journalMode: string,
  options?: Omit<SecurityPragmaOptions, 'kdfIter'>,
): void {
  db.pragma(`journal_mode = ${journalMode}`);
  db.pragma(`foreign_keys = ${options?.foreignKeys === false ? 'OFF' : 'ON'}`);
  db.pragma(`secure_delete = ${options?.secureDelete === false ? 'OFF' : 'ON'}`);
}

/** Checks a raw key and its options; returns the journal mode. */
function checkRawKeyOptions(rawKey: RawKey, options?: Omit<SecurityPragmaOptions, 'kdfIter'>): string {
  checkRawKey(rawKey);
  if ((options as SecurityPragmaOptions | undefined)?.kdfIter !== undefined) {
    throw new Error('Invalid kdfIter: not used with a raw key.');
  }
  const journalMode = options?.journalMode ?? 'WAL';
  if (!JOURNAL_MODES.includes(journalMode)) {
    throw new Error(`Invalid journalMode: expected one of ${JOURNAL_MODES.join(', ')}.`);
  }
  return journalMode;
}

function checkRawKey(rawKey: RawKey): void {
  if (rawKey === null || typeof rawKey !== 'object') {
    throw new Error('Invalid raw key: expected { key, salt? }.');
  }
  if (typeof rawKey.key !== 'string' || !RAW_KEY.test(rawKey.key)) {
    throw new Error('Invalid raw key: expected 64 lowercase hexadecimal characters.');
  }
  if (rawKey.salt !== undefined && (typeof rawKey.salt !== 'string' || !RAW_SALT.test(rawKey.salt))) {
    throw new Error('Invalid salt: expected 32 lowercase hexadecimal characters.');
  }
}

/**
 * The rules on the file when the key is raw. Creating (with a salt): no file may exist, or
 * the salt would not be the one stored. Opening (without): SQLCipher reads the salt from the
 * file, so the file must hold one; a shorter file would silently get a new random salt, and
 * the database would never open again with this key. `:memory:` is not a file.
 */
function checkRawKeyFile(dbPath: string, creating: boolean): string | null {
  if (dbPath === ':memory:') return null;
  if (creating) {
    // lstat: a link, even dangling, is a file there (SQLite would follow it). Leftover
    // journal files of an earlier database at this path are refused too.
    for (const p of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, `${dbPath}-journal`]) {
      if (pathExists(p)) throw new DatabaseFileError('FILE_EXISTS');
    }
    return null;
  }
  return readDatabaseSalt(dbPath);
}

/** True unless the path is absent (ENOENT); any other error is thrown. Links are not followed. */
function pathExists(p: string): boolean {
  try {
    fs.lstatSync(p);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw err;
  }
}

function removeDatabaseFiles(dbPath: string): void {
  for (const p of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, `${dbPath}-journal`]) {
    try {
      fs.rmSync(p, { force: true });
    } catch {
      // Best effort: the original error is the one to report.
    }
  }
}

/** Name the copy is attached under while `exportEncryptedCopy` runs. */
const COPY_SCHEMA = 'sqlcipher_export_copy';

/**
 * Writes an encrypted copy of `db` into a new file at `targetPath`, under another raw key,
 * to change the key without touching the database itself: the caller then checks the copy
 * and renames it over the database. Uses `sqlcipher_export` into a database attached with
 * `x'<key><salt>'`, then copies `user_version` and `application_id`, which
 * `sqlcipher_export` leaves out. Implicit rowids (no `INTEGER PRIMARY KEY`) and
 * `auto_vacuum` are not kept. The copy uses the rollback journal (no `-wal` file left)
 * with `synchronous = FULL`: once this returns, the copy is on disk. Checks that the copy
 * is encrypted (`cipher_status`) before writing it, and its salt afterwards.
 *
 * Without `rawKey.salt`, the copy keeps the salt of `db`, read through the connection.
 * (Never read it with `readDatabaseSalt` while the database is open: see there.)
 * Nothing may exist at `targetPath` (`FILE_EXISTS`, journal files included); the file is
 * created readable by its owner only. On any error, what was written there is removed,
 * as far as the system allows. The messages never include the key.
 */
export function exportEncryptedCopy(db: BetterSqlite3Database, targetPath: string, rawKey: RawKey): void {
  checkRawKey(rawKey);
  if (typeof targetPath !== 'string' || targetPath === '' || targetPath === ':memory:') {
    throw new Error('Invalid target path: expected a file path.');
  }
  // `synchronous` and ATTACH cannot change inside a transaction.
  if (db.inTransaction) throw new Error('exportEncryptedCopy cannot run inside a transaction.');
  // Absolute: SQLite would read a path starting with "file:" as a URI, and write elsewhere.
  const copyPath = path.resolve(targetPath);
  checkRawKeyFile(copyPath, true);
  const copySalt = rawKey.salt ?? readOpenDatabaseSalt(db);
  // Read before attaching: interpolated into PRAGMAs below.
  // `Number`: BigInt on a connection with `defaultSafeIntegers`.
  const userVersion = Number(db.pragma('user_version', { simple: true }));
  const applicationId = Number(db.pragma('application_id', { simple: true }));
  if (!Number.isSafeInteger(userVersion) || !Number.isSafeInteger(applicationId)) {
    throw new Error('Unexpected user_version or application_id.');
  }
  createEmptyFile(copyPath);
  let attached = false;
  try {
    // Bound parameters: neither the path nor the key is written into the SQL text.
    db.prepare(`ATTACH DATABASE ? AS ${COPY_SCHEMA} KEY ?`).run(copyPath, `x'${rawKey.key}${copySalt}'`);
    attached = true;
    const status = db.pragma(`${COPY_SCHEMA}.cipher_status`, { simple: true }) as string | number | undefined;
    if (String(status) !== '1') {
      throw new Error('SQLCipher encryption is not active on the copy. Refusing to write it.');
    }
    db.pragma(`${COPY_SCHEMA}.journal_mode = DELETE`);
    db.pragma(`${COPY_SCHEMA}.synchronous = FULL`);
    db.prepare(`SELECT sqlcipher_export('${COPY_SCHEMA}')`).get();
    db.pragma(`${COPY_SCHEMA}.user_version = ${userVersion}`);
    db.pragma(`${COPY_SCHEMA}.application_id = ${applicationId}`);
    const salt = db.pragma(`${COPY_SCHEMA}.cipher_salt`, { simple: true }) as string | undefined;
    if (typeof salt !== 'string' || salt.toLowerCase() !== copySalt) {
      throw new Error('SQLCipher did not take the given salt for the copy. Refusing to use it.');
    }
    db.exec(`DETACH DATABASE ${COPY_SCHEMA}`);
    attached = false;
    // The copy is closed: reading its file drops no lock.
    if (readDatabaseSalt(copyPath) !== copySalt) {
      throw new Error('The copy does not start with the given salt. Refusing to use it.');
    }
  } catch (err) {
    if (attached) {
      try {
        db.exec(`DETACH DATABASE ${COPY_SCHEMA}`);
      } catch {
        // Best effort: the original error is the one to report.
      }
    }
    removeDatabaseFiles(copyPath);
    throw err;
  }
}

/** The salt of an open database, through its connection: opening its file would drop its locks. */
function readOpenDatabaseSalt(db: BetterSqlite3Database): string {
  const salt = db.pragma('cipher_salt', { simple: true }) as string | undefined;
  if (typeof salt !== 'string' || !RAW_SALT.test(salt.toLowerCase())) {
    throw new Error('The salt of the open database could not be read.');
  }
  return salt.toLowerCase();
}

/** Creates the file, for its owner only; refuses one that appeared since the checks. */
function createEmptyFile(filePath: string): void {
  try {
    fs.closeSync(fs.openSync(filePath, 'wx', 0o600));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') throw new DatabaseFileError('FILE_EXISTS');
    throw err;
  }
}

/**
 * The salt SQLCipher stores in clear in the first 16 bytes of an existing database, as
 * 32 lowercase hexadecimal characters, to derive the raw key from. Throws a
 * `DatabaseFileError` when the file cannot hold an encrypted database.
 *
 * Only while the database is closed in this process: on Linux and macOS, closing any
 * descriptor of a file drops every lock the process holds on it, SQLite's included. On an
 * open database, use `PRAGMA cipher_salt`.
 */
export function readDatabaseSalt(dbPath: string): string {
  let size: number;
  try {
    size = fs.statSync(dbPath).size;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') throw new DatabaseFileError('FILE_MISSING');
    throw err;
  }
  if (size < PAGE_SIZE) throw new DatabaseFileError('FILE_TOO_SHORT');
  if (size % PAGE_SIZE !== 0) throw new DatabaseFileError('FILE_NOT_PAGE_ALIGNED');
  const head = Buffer.alloc(SALT_BYTES);
  const fd = fs.openSync(dbPath, 'r');
  try {
    if (fs.readSync(fd, head, 0, SALT_BYTES, 0) !== SALT_BYTES) throw new DatabaseFileError('FILE_TOO_SHORT');
  } finally {
    fs.closeSync(fd);
  }
  if (head.equals(SQLITE_HEADER)) throw new DatabaseFileError('FILE_NOT_ENCRYPTED');
  return head.toString('hex');
}

/** Throws unless the connection runs SQLCipher. Call it on every connection the app opens. */
export function assertCipherAvailable(db: BetterSqlite3Database): void {
  const cipherVersion = db.pragma('cipher_version', { simple: true }) as string | undefined;
  if (!cipherVersion) {
    throw new Error(
      'SQLCipher is not available in current SQLite runtime. Build better-sqlite3 against SQLCipher before starting the app.',
    );
  }
}

/**
 * Throws unless the key attached an encrypting codec to this connection
 * (`PRAGMA cipher_status`, SQLCipher 4.12+). `applySecurityPragmas` calls it right after the key.
 */
export function assertEncryptionActive(db: BetterSqlite3Database): void {
  const status = db.pragma('cipher_status', { simple: true }) as string | number | undefined;
  if (String(status) !== '1') {
    throw new Error('SQLCipher encryption is not active on this connection. Refusing to use it.');
  }
}

/**
 * Path of the SQLCipher build of better-sqlite3 (`node-gyp rebuild --force_build=1 --sqlite3=...`).
 * better-sqlite3 13 ships prebuilt binaries built with plain SQLite and loads them first,
 * so the SQLCipher build must always be passed explicitly as `nativeBinding`.
 */
export function resolveSqlcipherBindingPath(resolve: (id: string) => string = require.resolve): string {
  const entry = resolve('better-sqlite3'); // <package>/lib/index.js
  return path.join(path.dirname(entry), '..', 'build', 'Release', 'better_sqlite3.node');
}

export function createSqlcipherDatabaseCtor(
  DatabaseModule: BetterSqlite3Module,
  nativeBinding: string,
): BetterSqlite3Ctor {
  return function SqlcipherDatabase(dbPath: string) {
    return new DatabaseModule(dbPath, { nativeBinding });
  } as unknown as BetterSqlite3Ctor;
}

let sqlcipherDatabaseCtor: BetterSqlite3Ctor | null = null;

/** better-sqlite3 constructor bound to the SQLCipher build: use it for every connection. */
export function getSqlcipherDatabaseCtor(): BetterSqlite3Ctor {
  if (!sqlcipherDatabaseCtor) {
    sqlcipherDatabaseCtor = createSqlcipherDatabaseCtor(loadBetterSqlite3Module(), resolveSqlcipherBindingPath());
  }
  return sqlcipherDatabaseCtor;
}

function loadBetterSqlite3Module(): BetterSqlite3Module {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const mod = require('better-sqlite3') as BetterSqlite3Module | { default: BetterSqlite3Module };
  if (typeof mod === 'function') return mod;
  if (mod && typeof mod.default === 'function') return mod.default;
  throw new Error('Failed to load better-sqlite3');
}
