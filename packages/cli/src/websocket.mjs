import { randomBytes } from "node:crypto";

/**
 * WebSocket (RFC 6455) framing for the broker. No extension is ever negotiated (the broker strips
 * `Sec-WebSocket-Extensions` from the handshake), so RSV bits must be zero and payloads are never
 * compressed: what the broker reads is what the endpoints read.
 */

export const OPCODES = { continuation: 0, text: 1, binary: 2, close: 8, ping: 9, pong: 10 };
/** Largest single frame the broker accepts in either direction. */
export const MAX_FRAME_BYTES = 16 * 1024 * 1024;

export class WebSocketError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/**
 * Incremental frame parser. `push(chunk)` returns the frames completed so far as
 * `{ fin, opcode, payload }` with the payload unmasked. Frames must be masked iff `masked` (client
 * frames are, server frames are not). Throws WebSocketError with a close code on a protocol error.
 */
export function createFrameParser({ masked, maxPayload = MAX_FRAME_BYTES }) {
  const chunks = [];
  let total = 0;
  let header = null;

  const head = (n) => {
    while (chunks[0].length < n) chunks.splice(0, 2, Buffer.concat([chunks[0], chunks[1]]));
    return chunks[0];
  };
  const take = (n) => {
    total -= n;
    if (chunks[0].length >= n) {
      const out = chunks[0].subarray(0, n);
      chunks[0] = chunks[0].subarray(n);
      if (chunks[0].length === 0) chunks.shift();
      return out;
    }
    const parts = [];
    let need = n;
    while (need > 0) {
      const chunk = chunks[0];
      if (chunk.length <= need) {
        parts.push(chunk);
        chunks.shift();
        need -= chunk.length;
      } else {
        parts.push(chunk.subarray(0, need));
        chunks[0] = chunk.subarray(need);
        need = 0;
      }
    }
    return Buffer.concat(parts, n);
  };

  function readHeader() {
    const start = head(2);
    const fin = (start[0] & 0x80) !== 0;
    const rsv = start[0] & 0x70;
    const opcode = start[0] & 0x0f;
    const isMasked = (start[1] & 0x80) !== 0;
    const short = start[1] & 0x7f;
    const size = 2 + (short === 126 ? 2 : short === 127 ? 8 : 0) + (isMasked ? 4 : 0);
    if (rsv !== 0) throw new WebSocketError(1002, "reserved bits set without a negotiated extension");
    if (![0, 1, 2, 8, 9, 10].includes(opcode)) throw new WebSocketError(1002, `unknown opcode ${opcode}`);
    if (isMasked !== masked) throw new WebSocketError(1002, masked ? "client frame not masked" : "server frame masked");
    if (opcode >= 8 && (!fin || short > 125)) throw new WebSocketError(1002, "invalid control frame");
    if (total < size) return null;
    const bytes = take(size);
    let length = short;
    let offset = 2;
    if (short === 126) {
      length = bytes.readUInt16BE(2);
      offset = 4;
    } else if (short === 127) {
      const big = bytes.readBigUInt64BE(2);
      if (big > BigInt(maxPayload)) throw new WebSocketError(1009, "frame too large");
      length = Number(big);
      offset = 10;
    }
    if (length > maxPayload) throw new WebSocketError(1009, "frame too large");
    return { fin, opcode, length, mask: isMasked ? Buffer.from(bytes.subarray(offset, offset + 4)) : null };
  }

  return {
    push(chunk) {
      if (chunk.length) {
        chunks.push(chunk);
        total += chunk.length;
      }
      const frames = [];
      for (;;) {
        if (!header) {
          if (total < 2) break;
          header = readHeader();
          if (!header) break;
        }
        if (total < header.length) break;
        const payload = Buffer.from(header.length ? take(header.length) : Buffer.alloc(0));
        if (header.mask) {
          for (let i = 0; i < payload.length; i++) payload[i] ^= header.mask[i & 3];
        }
        frames.push({ fin: header.fin, opcode: header.opcode, payload });
        header = null;
      }
      return frames;
    },
  };
}

/** Encodes one frame; client-to-server frames get a fresh random mask. */
export function encodeFrame({ fin = true, opcode, payload = Buffer.alloc(0) }, mask = false) {
  const length = payload.length;
  const lengthBytes = length < 126 ? 0 : length < 65536 ? 2 : 8;
  const offset = 2 + lengthBytes + (mask ? 4 : 0);
  const out = Buffer.allocUnsafe(offset + length);
  out[0] = (fin ? 0x80 : 0) | opcode;
  out[1] = (mask ? 0x80 : 0) | (length < 126 ? length : length < 65536 ? 126 : 127);
  if (lengthBytes === 2) out.writeUInt16BE(length, 2);
  if (lengthBytes === 8) out.writeBigUInt64BE(BigInt(length), 2);
  if (mask) {
    const key = randomBytes(4);
    key.copy(out, 2 + lengthBytes);
    for (let i = 0; i < length; i++) out[offset + i] = payload[i] ^ key[i & 3];
  } else {
    payload.copy(out, offset);
  }
  return out;
}

export function closePayload(code, reason = "") {
  const text = Buffer.from(reason, "utf8").subarray(0, 123);
  const out = Buffer.alloc(2 + text.length);
  out.writeUInt16BE(code, 0);
  text.copy(out, 2);
  return out;
}

function drained(socket) {
  return new Promise((resolve) => {
    const done = () => {
      socket.off("drain", done);
      socket.off("close", done);
      resolve();
    };
    socket.on("drain", done);
    socket.on("close", done);
  });
}

/**
 * Relays an established WebSocket connection between the agent (`client`) and the upstream
 * (`server`), frame by frame, in order.
 *
 * - Agent data messages up to `maxMessage` bytes are reassembled and passed to
 *   `onClientMessage({ opcode, payload })`, which returns `{ payload }` to forward (as one frame)
 *   or `{ fail: [code, reason] }` to close both sides. Larger messages are forwarded unchanged.
 * - Upstream data frames go through a per-message streaming scrubber from `scrubber()`, so a value
 *   split across fragments is still caught; control frame payloads are scrubbed too.
 * - `onEnd(stats)` is called once when both sockets are closed.
 */
export function relayWebSocket({ client, server, clientHead, serverHead, onClientMessage, scrubber, onEnd, maxMessage, maxFrame = MAX_FRAME_BYTES }) {
  const stats = { framesFromAgent: 0, framesFromUpstream: 0, messagesFromAgent: 0, messagesFromUpstream: 0 };
  let failed = false;
  let open = 2;

  const send = async (socket, frame, mask) => {
    if (socket.destroyed || socket.writableEnded) return;
    if (!socket.write(encodeFrame(frame, mask))) await drained(socket);
  };

  const fail = (code, reason) => {
    if (failed) return;
    failed = true;
    stats.failureCode = code;
    stats.failureReason = reason;
    const payload = closePayload(code, reason);
    if (!client.destroyed) client.end(encodeFrame({ opcode: OPCODES.close, payload }, false));
    if (!server.destroyed) server.end(encodeFrame({ opcode: OPCODES.close, payload }, true));
    for (const socket of [client, server]) setTimeout(() => socket.destroy(), 2000).unref();
  };

  const closeCode = (payload) => (payload.length >= 2 ? payload.readUInt16BE(0) : 1005);

  let message = null;
  async function fromAgent(frame) {
    stats.framesFromAgent++;
    if (frame.opcode >= 8) {
      if (frame.opcode === OPCODES.close) stats.agentCloseCode = closeCode(frame.payload);
      return send(server, frame, true);
    }
    if (frame.opcode !== OPCODES.continuation) {
      if (message) throw new WebSocketError(1002, "new message before the previous one finished");
      message = { opcode: frame.opcode, parts: [], size: 0, streaming: false };
    } else if (!message) {
      throw new WebSocketError(1002, "continuation without a message");
    }
    const current = message;
    if (frame.fin) {
      message = null;
      stats.messagesFromAgent++;
    }
    if (current.streaming) return send(server, frame, true);
    current.parts.push(frame.payload);
    current.size += frame.payload.length;
    if (current.size > maxMessage) {
      // Too large to rewrite: forward what was held back, then the rest as it comes, unchanged.
      current.streaming = true;
      return send(server, { fin: frame.fin, opcode: current.opcode, payload: Buffer.concat(current.parts) }, true);
    }
    if (!frame.fin) return undefined;
    const result = await onClientMessage({ opcode: current.opcode, payload: Buffer.concat(current.parts) });
    if (result.fail) return fail(...result.fail);
    return send(server, { fin: true, opcode: current.opcode, payload: result.payload }, true);
  }

  let scrubbing = null;
  async function fromUpstream(frame) {
    stats.framesFromUpstream++;
    if (frame.opcode >= 8) {
      const once = scrubber();
      let payload = once.active ? Buffer.concat([once.write(frame.payload), once.end()]) : frame.payload;
      if (frame.opcode === OPCODES.close) {
        stats.upstreamCloseCode = closeCode(frame.payload);
        if (payload.length > 125) payload = payload.subarray(0, 2);
      } else if (payload.length > 125) {
        payload = payload.subarray(0, 125);
      }
      return send(client, { ...frame, payload }, false);
    }
    if (frame.opcode !== OPCODES.continuation) {
      if (scrubbing) throw new WebSocketError(1002, "new message before the previous one finished");
      scrubbing = scrubber();
    } else if (!scrubbing) {
      throw new WebSocketError(1002, "continuation without a message");
    }
    let payload = scrubbing.active ? scrubbing.write(frame.payload) : frame.payload;
    if (frame.fin) {
      if (scrubbing.active) payload = Buffer.concat([payload, scrubbing.end()]);
      scrubbing = null;
      stats.messagesFromUpstream++;
    }
    return send(client, { fin: frame.fin, opcode: frame.opcode, payload }, false);
  }

  const pump = (source, parser, handle) => {
    let chain = Promise.resolve();
    const feed = (chunk) => {
      if (failed) return;
      source.pause();
      chain = chain
        .then(async () => {
          for (const frame of parser.push(chunk)) {
            if (failed) return;
            await handle(frame);
          }
        })
        .then(
          () => { if (!failed && !source.destroyed) source.resume(); },
          (err) => fail(err instanceof WebSocketError ? err.code : 1011, err instanceof WebSocketError ? err.message : "internal error"),
        );
    };
    source.on("data", feed);
    return feed;
  };

  const finish = () => {
    open--;
    if (open === 0) onEnd(stats);
  };
  for (const [socket, other] of [[client, server], [server, client]]) {
    socket.on("error", () => socket.destroy());
    socket.on("end", () => other.end());
    socket.once("close", () => {
      if (!other.destroyed) {
        other.end();
        setTimeout(() => other.destroy(), 2000).unref();
      }
      finish();
    });
  }

  const feedAgent = pump(client, createFrameParser({ masked: true, maxPayload: maxFrame }), fromAgent);
  const feedUpstream = pump(server, createFrameParser({ masked: false, maxPayload: maxFrame }), fromUpstream);
  if (serverHead?.length) feedUpstream(serverHead);
  else server.resume();
  if (clientHead?.length) feedAgent(clientHead);
  else client.resume();
  return { fail };
}
