import fs from "node:fs";
import path from "node:path";
import { createHash, createPublicKey, randomUUID, sign } from "node:crypto";
import lockfile from "proper-lockfile";

import { ensurePrivateDir, rabbitlockHome, resolvedPath, writePrivateFile } from "./paths.mjs";
import { deriveEd25519, exportSigningPublicKey, verifyEd25519 } from "./signing.mjs";

const VERSION = 1;
const HASH = /^[0-9a-f]{64}$/;
const LOCK_OPTIONS = { realpath: false, stale: 30000 };
const sleepWord = new Int32Array(new SharedArrayBuffer(4));

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const serialize = (value) => JSON.stringify(value) + "\n";

function signed(payload, key) {
  return { ...payload, signature: sign(null, Buffer.from(serialize(payload)), key).toString("base64url") };
}

function authenticate(payload, key) {
  const { signature, ...rest } = payload;
  return verifyEd25519(key, Buffer.from(serialize(rest)), signature);
}

function readIfPresent(file) {
  try {
    return fs.readFileSync(file);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
}

function receiptPaths(file) {
  const absolute = path.resolve(file);
  const log = path.join(resolvedPath(path.dirname(absolute)), path.basename(absolute));
  const checkpoint = path.join(rabbitlockHome(), "receipt-checkpoints", `${sha256(log)}.json`);
  return { log, checkpoint };
}

function withLock(checkpoint, action) {
  const deadline = Date.now() + 5000;
  for (;;) {
    let release;
    try {
      release = lockfile.lockSync(checkpoint, LOCK_OPTIONS);
    } catch (err) {
      if (err.code !== "ELOCKED" || Date.now() >= deadline) throw err;
      Atomics.wait(sleepWord, 0, 0, 15);
      continue;
    }
    try {
      return action();
    } finally {
      release();
    }
  }
}

function parseObject(line, description) {
  try {
    const value = JSON.parse(line.toString("utf8"));
    if (value && typeof value === "object" && !Array.isArray(value)) return value;
  } catch {
    // Errors identify the line without exposing its contents.
  }
  throw new Error(`Invalid ${description}.`);
}

function legacyPrefix(bytes) {
  if (!bytes.length) return 0;
  if (bytes.at(-1) !== 10) throw new Error("Legacy receipt file is missing its final newline.");
  let count = 0;
  for (const line of bytes.toString("utf8").trimEnd().split("\n")) {
    if (!line.trim()) continue;
    const entry = parseObject(line, "legacy receipt");
    if (Object.hasOwn(entry, "version")) throw new Error("Signed receipts require their original local checkpoint.");
    count += 1;
  }
  return count;
}

function loadCheckpoint(bytes) {
  const packet = parseObject(bytes, "receipt checkpoint");
  const { version, publicKey, logId, legacy, committed, pending } = packet;
  let key;
  try {
    key = createPublicKey({ key: Buffer.from(publicKey, "base64url"), format: "der", type: "spki" });
  } catch {
    throw new Error("Invalid receipt checkpoint public key.");
  }
  if (version !== VERSION || key.asymmetricKeyType !== "ed25519" || !authenticate(packet, key) ||
    !bytes.equals(Buffer.from(serialize(packet))) || typeof logId !== "string" ||
    !Number.isSafeInteger(legacy?.size) || legacy.size < 0 || !Number.isSafeInteger(legacy?.count) || legacy.count < 0 ||
    !HASH.test(legacy?.hash) || !Number.isSafeInteger(committed?.size) || committed.size < legacy.size ||
    !Number.isSafeInteger(committed?.length) || committed.length < 0 || committed.length > committed.size - legacy.size ||
    !Number.isSafeInteger(committed?.sequence) || committed.sequence < 0 ||
    (committed.hash !== null && !HASH.test(committed.hash)) || (pending !== null && typeof pending !== "string")) {
    throw new Error("Invalid receipt checkpoint signature or format.");
  }
  const { signature: _signature, ...state } = packet;
  return { state, key };
}

function checkRecord(raw, logId, previous, key, onEntry) {
  const entry = parseObject(raw, `receipt at sequence ${previous.sequence + 1}`);
  if (entry.version !== VERSION || entry.logId !== logId || entry.sequence !== previous.sequence + 1 ||
    entry.previousHash !== previous.hash || !raw.equals(Buffer.from(serialize(entry))) || !authenticate(entry, key)) {
    throw new Error(`Invalid receipt chain at sequence ${previous.sequence + 1}.`);
  }
  onEntry?.(entry);
  return advance(previous, raw);
}

function scanRecords(bytes, logId, previous, key, onEntry) {
  let offset = 0;
  while (offset < bytes.length) {
    const end = bytes.indexOf(10, offset);
    if (end === -1) throw new Error("Receipt log ends with an incomplete line.");
    previous = checkRecord(bytes.subarray(offset, end + 1), logId, previous, key, onEntry);
    offset = end + 1;
  }
  return previous;
}

function initialHead(legacy) {
  return { hash: legacy.size ? legacy.hash : null, sequence: 0, size: legacy.size, length: 0 };
}

function sameHead(left, right) {
  return left.size === right.size && left.sequence === right.sequence && left.hash === right.hash;
}

function advance(previous, bytes) {
  return { size: previous.size + bytes.length, length: bytes.length, sequence: previous.sequence + 1, hash: sha256(bytes) };
}

function receiptFileSize(file) {
  try {
    const stat = fs.lstatSync(file);
    if (!stat.isFile()) throw new Error("Receipt log must be a regular file.");
    return stat.size;
  } catch (err) {
    if (err.code === "ENOENT") return 0;
    throw err;
  }
}

function readRange(file, offset, size) {
  const buffer = Buffer.alloc(size);
  if (size === 0) return buffer;
  const fd = fs.openSync(file, "r");
  try {
    let read = 0;
    while (read < size) {
      const next = fs.readSync(fd, buffer, read, size - read, offset + read);
      if (!next) throw new Error("Receipt log was truncated while being read.");
      read += next;
    }
    return buffer;
  } finally {
    fs.closeSync(fd);
  }
}

function append(file, bytes) {
  if (!bytes.length) return;
  const fd = fs.openSync(file, "a", 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function writeCheckpoint(file, state, key) {
  writePrivateFile(file, serialize(signed(state, key)));
}

function recover(file, state, key) {
  const { committed, pending, logId, legacy } = state;
  const size = receiptFileSize(file);
  if (size < committed.size) throw new Error("Receipt log is truncated relative to its checkpoint.");
  if (committed.length || legacy.size) {
    const length = committed.length || legacy.size;
    const raw = readRange(file, committed.size - length, length);
    if (sha256(raw) !== committed.hash) throw new Error("Receipt log head differs from its checkpoint.");
  }
  if (pending === null) {
    if (size !== committed.size) throw new Error("Receipt log length differs from its checkpoint.");
    return false;
  }

  const expected = Buffer.from(pending);
  const next = checkRecord(expected, logId, committed, key);
  const written = size - committed.size;
  if (written > expected.length || !readRange(file, committed.size, written).equals(expected.subarray(0, written))) {
    throw new Error("Interrupted receipt write does not match its checkpoint.");
  }
  append(file, expected.subarray(written));
  state.committed = next;
  state.pending = null;
  return true;
}

/** Synchronously append signed receipts under a single per-log lock shared by RabbitLock writers. */
export function createReceiptWriter(filePath, session, values, seed) {
  const paths = receiptPaths(filePath);
  const privateKey = deriveEd25519(seed, "rabbitlock receipt signing v1");
  const publicKey = exportSigningPublicKey(privateKey);
  const key = createPublicKey(privateKey);
  const secretValues = Object.values(values).filter((value) => value.length >= 4);
  ensurePrivateDir(path.dirname(paths.log));
  ensurePrivateDir(path.dirname(paths.checkpoint));

  return (entry) => withLock(paths.checkpoint, () => {
    receiptFileSize(paths.log);
    const before = readIfPresent(paths.checkpoint);
    let state;
    let recovered = false;
    if (before) {
      ({ state } = loadCheckpoint(before));
      if (state.publicKey !== publicKey) throw new Error("Receipt log belongs to a different RabbitLock identity.");
      recovered = recover(paths.log, state, key);
    } else {
      const existing = readIfPresent(paths.log) ?? Buffer.alloc(0);
      const legacy = { size: existing.length, count: legacyPrefix(existing), hash: sha256(existing) };
      state = {
        version: VERSION, publicKey, logId: randomUUID(), legacy,
        committed: initialHead(legacy),
        pending: null,
      };
    }

    const { committed } = state;
    const redacted = JSON.parse(JSON.stringify(entry, (_name, value) => {
      if (typeof value !== "string") return value;
      for (const secret of secretValues) value = value.split(secret).join("[REDACTED]");
      return value;
    }));
    const row = signed({
      ...redacted, ts: new Date().toISOString(), session, version: VERSION, logId: state.logId,
      sequence: committed.sequence + 1, previousHash: committed.hash,
    }, privateKey);
    const text = Buffer.from(serialize(row));
    state.pending = text.toString("utf8");
    writeCheckpoint(paths.checkpoint, state, privateKey);
    append(paths.log, text);
    state.committed = advance(committed, text);
    state.pending = null;
    writeCheckpoint(paths.checkpoint, state, privateKey);
    return true;
  });
}

export function verifiedReceiptSnapshot(filePath) {
  const { log, checkpoint } = receiptPaths(filePath);
  const snapshot = () => {
    receiptFileSize(log);
    return { bytes: readIfPresent(log) ?? Buffer.alloc(0), saved: readIfPresent(checkpoint) };
  };
  const { bytes, saved } = fs.existsSync(path.dirname(checkpoint)) ? withLock(checkpoint, snapshot) : snapshot();
  if (!saved) return { bytes, signed: 0, legacy: legacyPrefix(bytes) };

  const { state, key } = loadCheckpoint(saved);
  const { logId, legacy, committed, pending } = state;
  if (bytes.length < committed.size || sha256(bytes.subarray(0, legacy.size)) !== legacy.hash) {
    throw new Error("Receipt log is truncated or the legacy prefix was changed.");
  }
  const previous = scanRecords(bytes.subarray(legacy.size), logId, initialHead(legacy), key);
  const expected = pending === null ? committed : checkRecord(Buffer.from(pending), logId, committed, key);
  if (!sameHead(previous, expected)) {
    throw new Error("Receipt log head differs from its checkpoint.");
  }
  return { bytes, signed: previous.sequence, legacy: legacy.count };
}

export function verifyReceipts(filePath) {
  const { signed, legacy } = verifiedReceiptSnapshot(filePath);
  return { signed, legacy };
}

export function parseReceiptLines(contents, tail) {
  const lines = contents.toString("utf8").split("\n").filter((line) => line.trim());
  return (tail ? lines.slice(-tail) : lines).map((line) => parseObject(line, "receipt"));
}

export function readReceipts(filePath, tail) {
  const contents = readIfPresent(filePath);
  return contents ? parseReceiptLines(contents, tail) : [];
}

/**
 * Verifies a downloaded receipt log without the writer's local checkpoint: every line must be
 * signed by `key` (an Ed25519 public key) and chained from the first, and the chain must end at
 * `head` (SHA-256 hex of the last line) after `count` receipts, when given. CI logs are written
 * fresh for each run, so a log with an unsigned legacy prefix is rejected.
 */
export function verifyReceiptChain(bytes, key, { head, count } = {}) {
  if (!bytes.length) throw new Error("Receipt log is empty.");
  const firstEnd = bytes.indexOf(10);
  const first = parseObject(bytes.subarray(0, firstEnd === -1 ? bytes.length : firstEnd), "receipt at sequence 1");
  if (first.sequence !== 1 || first.previousHash !== null || typeof first.logId !== "string") {
    throw new Error("Receipt log does not start at sequence 1: lines are missing or it has an unsigned prefix.");
  }
  const last = scanRecords(bytes, first.logId, { hash: null, sequence: 0, size: 0, length: 0 }, key);
  if (head !== undefined && last.hash !== head) throw new Error("Receipt log head differs from the checkpoint: lines were added, removed or changed.");
  if (count !== undefined && last.sequence !== count) throw new Error(`Receipt log has ${last.sequence} receipts, the checkpoint says ${count}.`);
  return { count: last.sequence, head: last.hash, logId: first.logId };
}

/** The signed checkpoint file that seals `filePath` (under RABBITLOCK_HOME). */
export function receiptCheckpointPath(filePath) {
  return receiptPaths(filePath).checkpoint;
}
