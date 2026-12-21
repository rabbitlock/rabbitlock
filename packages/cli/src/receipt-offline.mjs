import { createPublicKey } from "node:crypto";
import fs from "node:fs";

import { verifyReceiptChain } from "./receipts.mjs";

/**
 * Offline verification of a CI receipt log. `ci run` prints the run's signing public key and the
 * chain's checkpoint (head hash and count) in the job summary, and writes them next to the log as
 * `<receipts>.pub` and `<receipts>.checkpoint.json`. Anyone with the artifact can then check it with
 * `rabbitlock receipts verify --key K --checkpoint H FILE`, comparing K and H with the job summary.
 */

const HASH = /^[0-9a-f]{64}$/;

/** An Ed25519 SPKI public key in base64 or base64url, or a file that holds one. */
export function loadVerifyKey(value) {
  let text = String(value ?? "").trim();
  if (text && fs.existsSync(text) && fs.statSync(text).isFile()) text = fs.readFileSync(text, "utf8").trim();
  try {
    const key = createPublicKey({ key: Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64"), format: "der", type: "spki" });
    if (key.asymmetricKeyType === "ed25519") return key;
  } catch {
    // fall through
  }
  throw new Error("--key must be the run's Ed25519 public key (base64 or base64url, as in the job summary) or a file holding it.");
}

/** A head hash, or a `.checkpoint.json` file holding { head, count }. */
export function loadCheckpoint(value, count) {
  if (HASH.test(value ?? "")) return { head: value, count };
  if (value && fs.existsSync(value)) {
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(value, "utf8"));
    } catch {
      parsed = null;
    }
    if (parsed && HASH.test(parsed.head ?? "") && Number.isSafeInteger(parsed.count)) {
      if (count !== undefined && count !== parsed.count) throw new Error(`--count ${count} differs from the checkpoint file's count ${parsed.count}.`);
      return { head: parsed.head, count: parsed.count };
    }
  }
  throw new Error("--checkpoint must be the 64-character head hash from the job summary, or a .checkpoint.json file.");
}

export function verifyReceiptsOffline(file, { key, checkpoint, count }) {
  return verifyReceiptChain(fs.readFileSync(file), loadVerifyKey(key), loadCheckpoint(checkpoint, count));
}

/** Writes `<receipts>.pub` and `<receipts>.checkpoint.json` for an already verified log. */
export function writeCheckpointFiles(file, publicKey) {
  const { head, count, logId } = verifyReceiptChain(fs.readFileSync(file), createPublicKey({
    key: Buffer.from(publicKey, "base64url"), format: "der", type: "spki",
  }));
  fs.writeFileSync(`${file}.pub`, `${publicKey}\n`, { mode: 0o644 });
  fs.writeFileSync(`${file}.checkpoint.json`, `${JSON.stringify({ version: 1, logId, head, count, publicKey }, null, 2)}\n`, { mode: 0o644 });
  return { head, count, logId };
}
