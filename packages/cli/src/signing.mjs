import { createPrivateKey, createPublicKey, hkdfSync, verify } from "node:crypto";

const ED25519_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");

export function deriveEd25519(seed, purpose) {
  if (typeof seed !== "string" || !/^[0-9a-f]{64}$/i.test(seed) || seed.length !== 64) {
    throw new Error("Signing requires the RabbitLock identity seed.");
  }
  const seedBytes = Buffer.from(seed, "hex");
  const derived = Buffer.from(hkdfSync("sha256", seedBytes, Buffer.alloc(0), purpose, 32));
  const encoded = Buffer.concat([ED25519_PKCS8, derived]);
  try {
    return createPrivateKey({ key: encoded, format: "der", type: "pkcs8" });
  } finally {
    seedBytes.fill(0);
    derived.fill(0);
    encoded.fill(0);
  }
}

export function exportSigningPublicKey(privateKey) {
  return createPublicKey(privateKey).export({ format: "der", type: "spki" }).toString("base64url");
}

export function importSigningKey(value, type, setting) {
  let bytes;
  let canonical;
  try {
    bytes = Buffer.from(value, "base64url");
    const options = { format: "der", type };
    const load = type === "spki" ? createPublicKey : createPrivateKey;
    const key = load({ ...options, key: bytes });
    canonical = key.export(options);
    if (key.asymmetricKeyType === "ed25519" && bytes.toString("base64url") === value && canonical.equals(bytes)) return key;
  } catch {
    // Keep configured values out of errors.
  } finally {
    if (type === "pkcs8") {
      bytes?.fill(0);
      canonical?.fill(0);
    }
  }
  throw new Error(`Set ${setting} to an Ed25519 ${type.toUpperCase()} key in unpadded base64url.`);
}

export function verifyEd25519(key, message, signature) {
  if (typeof signature !== "string" || signature.length !== 86 || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
  const bytes = Buffer.from(signature, "base64url");
  return bytes.toString("base64url") === signature && verify(null, message, key, bytes);
}
