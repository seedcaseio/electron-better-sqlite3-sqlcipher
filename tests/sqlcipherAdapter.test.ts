import { beforeEach, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  applyRawKeyPragmas,
  applySecurityPragmas,
  assertCipherAvailable,
  assertEncryptionActive,
  closeDatabase,
  createSqlcipherDatabaseCtor,
  DatabaseFileError,
  isCipherAvailable,
  openEncryptedDatabase,
  readDatabaseSalt,
  resolveSqlcipherBindingPath,
  runMigrations,
} from '../src';

type FakeDb = {
  closed: boolean;
  pragmaCalls: string[];
  execCalls: string[];
  close: () => void;
  pragma: (query: string, options?: { simple?: boolean }) => unknown;
  exec: (query: string) => void;
};

// cipherStatus null: the pragma is unknown, as on a plain SQLite build.
function createFakeDb(cipherVersion: string | undefined, cipherStatus: string | null = '1'): FakeDb {
  return {
    closed: false,
    pragmaCalls: [],
    execCalls: [],
    close() {
      this.closed = true;
    },
    pragma(query: string, options?: { simple?: boolean }) {
      this.pragmaCalls.push(query);
      if (query === 'cipher_version' && options?.simple) return cipherVersion;
      if (query === 'cipher_status' && options?.simple) return cipherStatus ?? undefined;
      return undefined;
    },
    exec(query: string) {
      this.execCalls.push(query);
    },
  };
}

describe('sqlcipher adapter', () => {
  it('opens encrypted database and applies expected PRAGMA initialization', () => {
    const fakeDb = createFakeDb('4.20.0 community');
    const FakeCtor = class {
      constructor(_path: string) {
        return fakeDb;
      }
    } as unknown as new (path: string) => any;

    const db = openEncryptedDatabase({
      dbPath: ':memory:',
      passphrase: "abc'def",
      databaseCtor: FakeCtor,
    });

    expect(db).toBe(fakeDb);
    expect(fakeDb.pragmaCalls).toContain("key='abc''def'");
    // Memory security is enabled before the key so key derivation is covered.
    expect(fakeDb.pragmaCalls.indexOf('cipher_memory_security = ON')).toBeLessThan(
      fakeDb.pragmaCalls.indexOf("key='abc''def'"),
    );
    expect(fakeDb.pragmaCalls).toContain('kdf_iter=256000');
    expect(fakeDb.pragmaCalls).toContain('journal_mode = WAL');
    expect(fakeDb.pragmaCalls).toContain('foreign_keys = ON');
    expect(fakeDb.pragmaCalls).toContain('secure_delete = ON');
    closeDatabase();
    expect(fakeDb.closed).toBe(true);
  });

  it('fails explicitly when SQLCipher is unavailable', () => {
    const fakeDb = createFakeDb(undefined);
    const FakeCtor = class {
      constructor(_path: string) {
        return fakeDb;
      }
    } as unknown as new (path: string) => any;

    expect(() =>
      openEncryptedDatabase({
        dbPath: ':memory:',
        passphrase: 'secret',
        databaseCtor: FakeCtor,
      }),
    ).toThrow(/SQLCipher is not available/);
    // Nothing was written (no key, no journal_mode=WAL) before the cipher check failed.
    expect(fakeDb.pragmaCalls).toEqual(['cipher_version']);
    expect(fakeDb.closed).toBe(true);
  });

  it('runs migration callback on active database', () => {
    const fakeDb = createFakeDb('4.20.0 community');
    const FakeCtor = class {
      constructor(_path: string) {
        return fakeDb;
      }
    } as unknown as new (path: string) => any;

    openEncryptedDatabase({ dbPath: ':memory:', passphrase: 'secret', databaseCtor: FakeCtor });
    runMigrations((db: any) => {
      db.exec('CREATE TABLE IF NOT EXISTS test_table(id INTEGER PRIMARY KEY)');
    });
    expect(fakeDb.execCalls[0]).toContain('CREATE TABLE IF NOT EXISTS test_table');
    closeDatabase();
  });

  it('checks cipher availability via health check', () => {
    const fakeDb = createFakeDb('4.20.0 community');
    const FakeCtor = class {
      constructor(_path: string) {
        return fakeDb;
      }
    } as unknown as new (path: string) => any;
    expect(isCipherAvailable(FakeCtor)).toBe(true);
  });

  it('exposes pragma helper for custom settings', () => {
    const fakeDb = createFakeDb('4.20.0 community');
    applySecurityPragmas(fakeDb as any, 'secret', {
      kdfIter: 1000,
      memorySecurity: false,
      foreignKeys: false,
      secureDelete: false,
      journalMode: 'DELETE',
    });
    // memorySecurity: false skips the pragma (SQLCipher cannot turn it off anyway).
    expect(fakeDb.pragmaCalls).toEqual([
      "key='secret'",
      'cipher_status',
      'kdf_iter=1000',
      'journal_mode = DELETE',
      'foreign_keys = OFF',
      'secure_delete = OFF',
    ]);
  });

  it('rejects invalid pragma options before sending anything to the database', () => {
    const invalidOptions = [
      { kdfIter: 0 },
      { kdfIter: -1 },
      { kdfIter: 1.5 },
      { kdfIter: Number.NaN },
      { kdfIter: '1000; PRAGMA rekey=x' },
      { journalMode: 'wal' },
      { journalMode: 'WAL; PRAGMA rekey=x' },
    ];
    for (const options of invalidOptions) {
      const fakeDb = createFakeDb('4.20.0 community');
      expect(() => applySecurityPragmas(fakeDb as any, 'secret', options as any)).toThrow(/Invalid (kdfIter|journalMode)/);
      expect(fakeDb.pragmaCalls).toEqual([]);
    }
  });

  it('rejects a passphrase with a NUL or in raw key syntax, without sending or echoing it', () => {
    const invalidPassphrases = [
      'abc\0def',
      "x'2DD29CA851E7B56E4697B0E1F08507293D761A05CE4D1B628663F411A8086D99'",
      "X''",
      42,
    ];
    for (const passphrase of invalidPassphrases) {
      const fakeDb = createFakeDb('4.20.0 community');
      let message = '';
      try {
        applySecurityPragmas(fakeDb as any, passphrase as any);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toMatch(/^Invalid passphrase/);
      expect(message).not.toContain('abc');
      expect(message).not.toContain('2DD29C');
      expect(fakeDb.pragmaCalls).toEqual([]);
    }
  });

  it('still accepts passphrases that only look close to the raw key syntax', () => {
    for (const passphrase of ["x'not hex'", "my x'abc' pass", "x'abc"]) {
      const fakeDb = createFakeDb('4.20.0 community');
      expect(() => applySecurityPragmas(fakeDb as any, passphrase)).not.toThrow();
    }
  });

  it('closes the database when openEncryptedDatabase gets invalid options', () => {
    const fakeDb = createFakeDb('4.20.0 community');
    const FakeCtor = class {
      constructor(_path: string) {
        return fakeDb;
      }
    } as unknown as new (path: string) => any;
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', passphrase: 'secret', databaseCtor: FakeCtor, kdfIter: -1 }),
    ).toThrow(/Invalid kdfIter/);
    expect(fakeDb.closed).toBe(true);
  });

  it('resolves the SQLCipher build of better-sqlite3, not its plain SQLite prebuilds', () => {
    const entry = path.join('/app', 'node_modules', 'better-sqlite3', 'lib', 'index.js');
    const bindingPath = resolveSqlcipherBindingPath(() => entry);
    expect(bindingPath).toBe(
      path.join('/app', 'node_modules', 'better-sqlite3', 'build', 'Release', 'better_sqlite3.node'),
    );
    expect(bindingPath).not.toContain('prebuilds');
  });

  it('resolves the installed better-sqlite3 by default', () => {
    expect(resolveSqlcipherBindingPath()).toMatch(/better-sqlite3[\\/]build[\\/]Release[\\/]better_sqlite3\.node$/);
  });

  it('always passes the SQLCipher build as nativeBinding', () => {
    const calls: Array<{ dbPath: string; options: unknown }> = [];
    const fakeDb = createFakeDb('4.20.0 community');
    const FakeModule = class {
      constructor(dbPath: string, options?: unknown) {
        calls.push({ dbPath, options });
        return fakeDb;
      }
    } as unknown as new (path: string, options?: object) => any;

    const Ctor = createSqlcipherDatabaseCtor(FakeModule, '/app/build/Release/better_sqlite3.node');
    const db = new Ctor('/vault/db.sqlite');

    expect(db).toBe(fakeDb);
    expect(calls).toEqual([
      { dbPath: '/vault/db.sqlite', options: { nativeBinding: '/app/build/Release/better_sqlite3.node' } },
    ]);
  });

  it('exposes the cipher guard for connections opened outside openEncryptedDatabase', () => {
    expect(() => assertCipherAvailable(createFakeDb(undefined) as any)).toThrow(/SQLCipher is not available/);
    expect(() => assertCipherAvailable(createFakeDb('4.20.0 community') as any)).not.toThrow();
  });

  it('refuses to write when the key did not activate encryption', () => {
    const fakeDb = createFakeDb('4.20.0 community', '0');
    const FakeCtor = class {
      constructor(_path: string) {
        return fakeDb;
      }
    } as unknown as new (path: string) => any;

    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', passphrase: 'secret', databaseCtor: FakeCtor }),
    ).toThrow(/encryption is not active/);
    // Stopped right after the key: no kdf_iter, journal_mode or other write.
    expect(fakeDb.pragmaCalls).toEqual([
      'cipher_version',
      'cipher_memory_security = ON',
      "key='secret'",
      'cipher_status',
    ]);
    expect(fakeDb.closed).toBe(true);
  });

  it('exposes the encryption guard', () => {
    expect(() => assertEncryptionActive(createFakeDb('4.20.0 community', '0') as any)).toThrow(/not active/);
    expect(() => assertEncryptionActive(createFakeDb('4.20.0 community', null) as any)).toThrow(/not active/);
    expect(() => assertEncryptionActive(createFakeDb('4.20.0 community', '1') as any)).not.toThrow();
  });
});

describe('raw key', () => {
  const KEY = 'ab'.repeat(32);
  const SALT = '0123456789abcdef0123456789abcdef';

  // openEncryptedDatabase gives back a database still open: start each test without one.
  beforeEach(() => closeDatabase());

  // A fake connection that reports `salt` as cipher_salt (null: nothing) and keeps user_version.
  function createRawKeyDb(salt: string | null = SALT, cipherStatus: string | null = '1', userVersion: unknown = 7) {
    const db = createFakeDb('4.20.0 community', cipherStatus) as FakeDb & { prepare: (sql: string) => { get: () => unknown } };
    db.prepare = (sql: string) => ({
      get: () => {
        db.pragmaCalls.push(`read: ${sql}`);
        return { 'count(*)': 0 };
      },
    });
    const pragma = db.pragma.bind(db);
    db.pragma = (query: string, options?: { simple?: boolean }) => {
      if (query === 'cipher_salt' && options?.simple) {
        db.pragmaCalls.push(query);
        return salt ?? undefined;
      }
      if (query === 'user_version' && options?.simple) {
        db.pragmaCalls.push(query);
        return userVersion;
      }
      return pragma(query, options);
    };
    return db;
  }

  function ctorFor(db: FakeDb, opened: string[] = []) {
    return class {
      constructor(dbPath: string) {
        opened.push(dbPath);
        return db;
      }
    } as unknown as new (path: string) => any;
  }

  function tempDir() {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'sqlcipher-adapter-test-'));
  }

  it('creates with the key and salt, writes page 1, checks the salt, sets no kdf_iter', () => {
    const db = createRawKeyDb();
    openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(db) });
    const calls = db.pragmaCalls;
    const key = `key="x'${KEY}${SALT}'"`;
    expect(calls).toContain(key);
    expect(calls.indexOf('cipher_memory_security = ON')).toBeLessThan(calls.indexOf(key));
    // Encryption checked before the first write, the salt after it.
    expect(calls.indexOf('cipher_status')).toBeLessThan(calls.indexOf('user_version = 7'));
    expect(calls.indexOf('user_version = 7')).toBeLessThan(calls.indexOf('cipher_salt'));
    expect(calls.some((c) => c.startsWith('kdf_iter'))).toBe(false);
    expect(calls).toContain('journal_mode = WAL');
    expect(calls).toContain('secure_delete = ON');
    closeDatabase();
  });

  function vaultFile(dir: string, salt = SALT) {
    const file = path.join(dir, 'vault.sqlite');
    fs.writeFileSync(file, Buffer.concat([Buffer.from(salt, 'hex'), Buffer.alloc(4096 - 16, 1)]));
    return file;
  }

  it('opens with the key alone: reads, then checks the salt of the file, before journal_mode', () => {
    const dir = tempDir();
    const file = vaultFile(dir);
    const db = createRawKeyDb();
    openEncryptedDatabase({ dbPath: file, rawKey: { key: KEY }, databaseCtor: ctorFor(db) });
    const calls = db.pragmaCalls;
    expect(calls).toContain(`key="x'${KEY}'"`);
    expect(calls.some((c) => c.startsWith('user_version'))).toBe(false);
    const read = calls.findIndex((c) => c.startsWith('read:'));
    expect(calls.indexOf('cipher_status')).toBeLessThan(read);
    expect(read).toBeLessThan(calls.indexOf('cipher_salt'));
    expect(calls.indexOf('cipher_salt')).toBeLessThan(calls.indexOf('journal_mode = WAL'));
    closeDatabase();
    fs.rmSync(dir, { recursive: true });
  });

  it('refuses a file replaced between the check and the connection, and leaves it', () => {
    const dir = tempDir();
    const file = vaultFile(dir);
    const db = createRawKeyDb('e'.repeat(32));
    expect(() => openEncryptedDatabase({ dbPath: file, rawKey: { key: KEY }, databaseCtor: ctorFor(db) })).toThrow(
      /changed while it was opened/,
    );
    expect(db.closed).toBe(true);
    expect(db.pragmaCalls).not.toContain('journal_mode = WAL');
    expect(fs.existsSync(file)).toBe(true);
    fs.rmSync(dir, { recursive: true });
  });

  it('never hands back a database already open', () => {
    const first = createRawKeyDb();
    openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(first) });
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(createRawKeyDb()) }),
    ).toThrow(/already open/);
    closeDatabase();
  });

  it('removes what a failed creation left, and only then', () => {
    const dir = tempDir();
    const file = path.join(dir, 'new.sqlite');
    // The fake connection does not create files: make them as SQLite would.
    const creatingCtor = (db: FakeDb) =>
      class {
        constructor(dbPath: string) {
          fs.writeFileSync(dbPath, Buffer.alloc(4096));
          fs.writeFileSync(`${dbPath}-wal`, 'x');
          return db;
        }
      } as unknown as new (path: string) => any;
    expect(() =>
      openEncryptedDatabase({ dbPath: file, rawKey: { key: KEY, salt: SALT }, databaseCtor: creatingCtor(createRawKeyDb('f'.repeat(32))) }),
    ).toThrow(/did not take/);
    expect(fs.readdirSync(dir)).toEqual([]);
    // An open that fails never removes the file.
    const existing = vaultFile(dir);
    expect(() =>
      openEncryptedDatabase({ dbPath: existing, rawKey: { key: KEY }, databaseCtor: ctorFor(createRawKeyDb('e'.repeat(32))) }),
    ).toThrow();
    expect(fs.existsSync(existing)).toBe(true);
    fs.rmSync(dir, { recursive: true });
  });

  it('refuses an unexpected user_version before writing', () => {
    const db = createRawKeyDb(SALT, '1', 'x');
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(db) }),
    ).toThrow(/user_version/);
    expect(db.pragmaCalls.some((c) => c.startsWith('user_version ='))).toBe(false);
  });

  it('applyRawKeyPragmas: same order, no file rules', () => {
    const db = createRawKeyDb();
    applyRawKeyPragmas(db as any, { key: KEY, salt: SALT });
    expect(db.pragmaCalls.indexOf('cipher_memory_security = ON')).toBeLessThan(db.pragmaCalls.indexOf(`key="x'${KEY}${SALT}'"`));
    expect(db.pragmaCalls).toContain('cipher_salt');
    const plain = createRawKeyDb();
    applyRawKeyPragmas(plain as any, { key: KEY }, { memorySecurity: false });
    expect(plain.pragmaCalls).not.toContain('cipher_memory_security = ON');
    expect(plain.pragmaCalls.some((c) => c.startsWith('read:') || c === 'cipher_salt')).toBe(false);
  });

  it('refuses a database that did not take the given salt, and closes it', () => {
    const db = createRawKeyDb('f'.repeat(32));
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(db) }),
    ).toThrow(/did not take the given salt/);
    expect(db.closed).toBe(true);
    // null: cipher_salt gives nothing.
    const missing = createRawKeyDb(null);
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(missing) }),
    ).toThrow(/did not take the given salt/);
  });

  it('refuses to go on when the key did not activate encryption', () => {
    const db = createRawKeyDb(SALT, '0');
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, databaseCtor: ctorFor(db) }),
    ).toThrow(/not active/);
    expect(db.pragmaCalls.some((c) => c.startsWith('user_version ='))).toBe(false);
  });

  it('checks the key, the salt and the options before opening anything, never echoing the key', () => {
    const bad: unknown[] = [
      { key: KEY.toUpperCase() },
      { key: KEY.slice(1) },
      { key: KEY + 'a' },
      { key: `${KEY.slice(2)}'"` },
      { key: KEY, salt: SALT.toUpperCase() },
      { key: KEY, salt: SALT.slice(2) },
      { key: KEY, salt: 42 },
      { key: 42 },
      null,
    ];
    for (const rawKey of bad) {
      const opened: string[] = [];
      let message = '';
      try {
        openEncryptedDatabase({ dbPath: ':memory:', rawKey: rawKey as any, databaseCtor: ctorFor(createRawKeyDb(), opened) });
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toMatch(/Invalid (raw key|salt)/);
      expect(message).not.toContain(KEY.slice(0, 16));
      expect(opened).toEqual([]);
    }
    const opened: string[] = [];
    const db = createRawKeyDb();
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, kdfIter: 5, databaseCtor: ctorFor(db, opened) } as any),
    ).toThrow(/kdfIter/);
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, journalMode: 'NOPE', databaseCtor: ctorFor(db, opened) } as any),
    ).toThrow(/journalMode/);
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: { key: KEY, salt: SALT }, passphrase: 'x', databaseCtor: ctorFor(db, opened) } as any),
    ).toThrow(/not both/);
    expect(() =>
      openEncryptedDatabase({ dbPath: ':memory:', rawKey: null, passphrase: 'x', databaseCtor: ctorFor(db, opened) } as any),
    ).toThrow(/not both/);
    expect(opened).toEqual([]);
    expect(() => applyRawKeyPragmas(db as any, { key: KEY }, { kdfIter: 5 } as any)).toThrow(/kdfIter/);
  });

  it('applies the file rules before opening', () => {
    const dir = tempDir();
    const run = (dbPath: string, rawKey: { key: string; salt?: string }) => {
      const opened: string[] = [];
      let code = 'none';
      try {
        openEncryptedDatabase({ dbPath, rawKey, databaseCtor: ctorFor(createRawKeyDb(), opened) });
        closeDatabase();
      } catch (err) {
        code = err instanceof DatabaseFileError ? err.code : (err as Error).message;
      }
      return { code, opened: opened.length };
    };
    const existing = path.join(dir, 'existing');
    fs.writeFileSync(existing, Buffer.alloc(4096, 2));
    expect(run(existing, { key: KEY, salt: SALT })).toEqual({ code: 'FILE_EXISTS', opened: 0 });
    expect(run(path.join(dir, 'missing'), { key: KEY })).toEqual({ code: 'FILE_MISSING', opened: 0 });
    const empty = path.join(dir, 'empty');
    fs.writeFileSync(empty, '');
    expect(run(empty, { key: KEY })).toEqual({ code: 'FILE_TOO_SHORT', opened: 0 });
    for (const leftover of ['-wal', '-shm', '-journal']) {
      fs.writeFileSync(path.join(dir, `left${leftover}`), 'x');
      expect(run(path.join(dir, 'left'), { key: KEY, salt: SALT })).toEqual({ code: 'FILE_EXISTS', opened: 0 });
      fs.rmSync(path.join(dir, `left${leftover}`));
    }
    fs.symlinkSync(path.join(dir, 'elsewhere'), path.join(dir, 'link'));
    expect(run(path.join(dir, 'link'), { key: KEY, salt: SALT })).toEqual({ code: 'FILE_EXISTS', opened: 0 });
    fs.writeFileSync(path.join(dir, 'partial'), Buffer.alloc(4096 + 1, 2));
    expect(run(path.join(dir, 'partial'), { key: KEY })).toEqual({ code: 'FILE_NOT_PAGE_ALIGNED', opened: 0 });
    fs.writeFileSync(path.join(dir, 'plain'), Buffer.concat([Buffer.from('SQLite format 3\0', 'latin1'), Buffer.alloc(4096 - 16)]));
    expect(run(path.join(dir, 'plain'), { key: KEY })).toEqual({ code: 'FILE_NOT_ENCRYPTED', opened: 0 });
    expect(run(path.join(dir, 'new'), { key: KEY, salt: SALT })).toEqual({ code: 'none', opened: 1 });
    // The file holds the salt the fake connection reports.
    fs.writeFileSync(existing, Buffer.concat([Buffer.from(SALT, 'hex'), Buffer.alloc(4096 - 16, 2)]));
    expect(run(existing, { key: KEY })).toEqual({ code: 'none', opened: 1 });
    // In memory there is no file: no salt to read, nothing to check.
    expect(run(':memory:', { key: KEY })).toEqual({ code: 'none', opened: 1 });
    fs.rmSync(dir, { recursive: true });
  });

  it('reads the salt of an existing database and refuses what cannot hold one', () => {
    const dir = tempDir();
    const file = (name: string, content: Buffer) => {
      const p = path.join(dir, name);
      fs.writeFileSync(p, content);
      return p;
    };
    const page = Buffer.concat([Buffer.from(SALT, 'hex'), Buffer.alloc(4096 - 16, 3)]);
    expect(readDatabaseSalt(file('one', page))).toBe(SALT);
    expect(readDatabaseSalt(file('two', Buffer.concat([page, page])))).toBe(SALT);
    const codeOf = (p: string) => {
      try {
        readDatabaseSalt(p);
        return 'none';
      } catch (err) {
        expect(err).toBeInstanceOf(DatabaseFileError);
        return (err as DatabaseFileError).code;
      }
    };
    expect(codeOf(path.join(dir, 'missing'))).toBe('FILE_MISSING');
    expect(codeOf(file('empty', Buffer.alloc(0)))).toBe('FILE_TOO_SHORT');
    expect(codeOf(file('short', page.subarray(0, 4095)))).toBe('FILE_TOO_SHORT');
    expect(codeOf(file('partial', Buffer.concat([page, page.subarray(0, 100)])))).toBe('FILE_NOT_PAGE_ALIGNED');
    const plain = Buffer.concat([Buffer.from('SQLite format 3\0', 'latin1'), Buffer.alloc(4096 - 16)]);
    expect(codeOf(file('plain', plain))).toBe('FILE_NOT_ENCRYPTED');
    fs.rmSync(dir, { recursive: true });
  });
});
