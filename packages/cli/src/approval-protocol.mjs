import { sign } from "node:crypto";

import { verifyEd25519 } from "./signing.mjs";

export const APPROVAL_SIGNATURE = "x-rabbitlock-signature";
const prefixes = {
  request: Buffer.from("rabbitlock.approval.request.v1\n"),
  response: Buffer.from("rabbitlock.approval.response.v1\n"),
};

export function signApproval(key, direction, bytes) {
  return `ed25519=${sign(null, Buffer.concat([prefixes[direction], bytes]), key).toString("base64url")}`;
}

export function verifyApproval(key, direction, bytes, signature) {
  return typeof signature === "string" && signature.startsWith("ed25519=") &&
    verifyEd25519(key, Buffer.concat([prefixes[direction], bytes]), signature.slice(8));
}
