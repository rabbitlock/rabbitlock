import { execFile } from "node:child_process";
import { randomInt, randomUUID } from "node:crypto";
import fs from "node:fs";
import readline from "node:readline";
import tty from "node:tty";
import { promisify } from "node:util";

const run = promisify(execFile);
export const DEFAULT_APPROVAL_TIMEOUT = 120;
export const APPROVAL_CHANNELS = new Set(["dialog", "terminal", "webhook"]);
const RESULTS = new Set(["once", "session", "deny"]);

export function stripTerminalControls(text) {
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "");
}

function humanDecision(channel, result) {
  const uid = process.getuid?.();
  return { channel, result, reason: "operator", ...(uid !== undefined && { actor: `uid:${uid}` }) };
}

function deny(channel, reason) {
  return { channel, result: "deny", reason };
}

function requestLabel({ secret, host, port, method, path }) {
  const destination = stripTerminalControls(`${method} https://${host}${port && port !== 443 ? `:${port}` : ""}${path}`).replace(/[\n\t]/g, " ");
  return `${secret}\n${destination}`;
}

async function askDialog(request, { signal, allowSession }) {
  const channel = "dialog";
  const message = `An agent wants to use ${requestLabel(request)}\n\nAllow?`;
  try {
    if (process.platform === "darwin") {
      const buttons = allowSession ? '{"Deny", "Allow once", "Allow for session"}' : '{"Deny", "Allow once"}';
      const { stdout } = await run("/usr/bin/osascript", [
        "-e", "on run argv",
        "-e", `display dialog (item 1 of argv) with title "RabbitLock" buttons ${buttons} default button "Deny"`,
        "-e", "end run",
        message,
      ], { signal });
      if (/button returned:Allow for session/.test(stdout) && allowSession) return humanDecision(channel, "session");
      if (/button returned:Allow once/.test(stdout)) return humanDecision(channel, "once");
      if (/button returned:Deny/.test(stdout)) return humanDecision(channel, "deny");
      return deny(channel, "invalid_response");
    }

    if (process.platform === "linux") {
      const escaped = message.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      const { stdout } = await run("/usr/bin/zenity", [
        "--question", "--title=RabbitLock", `--text=${escaped}`, "--ok-label=Allow once",
        "--cancel-label=Deny", "--default-cancel",
        ...(allowSession ? ["--extra-button=Allow for session"] : []),
      ], { signal });
      if (allowSession && stdout.trim() === "Allow for session") return humanDecision(channel, "session");
      if (!stdout.trim()) return humanDecision(channel, "once");
      return deny(channel, "invalid_response");
    }
  } catch (err) {
    if (signal.aborted) return deny(channel, signal.reason);
    if (process.platform === "linux" && allowSession && err.stdout?.trim() === "Allow for session") {
      return humanDecision(channel, "session");
    }
    if (process.platform === "linux" && err.code === 1 && !err.stderr?.trim()) return humanDecision(channel, "deny");
    if (process.platform === "darwin" && /\(-128\)/.test(err.stderr ?? "")) return humanDecision(channel, "deny");
  }
  return deny(channel, "unavailable");
}

async function askTerminal(request, { signal, allowSession, setPromptActive }) {
  const channel = "terminal";
  let fd;
  try {
    fd = fs.openSync("/dev/tty", "r+");
  } catch {
    return deny(channel, "unavailable");
  }
  const input = new tty.ReadStream(fd);
  const reader = readline.createInterface({ input, terminal: false });
  try {
    setPromptActive(true);
    const code = String(randomInt(100000, 1000000));
    const options = [`once ${code}`, ...(allowSession ? [`session ${code}`] : []), "deny"];
    fs.writeSync(fd, `\nRabbitLock approval\n${requestLabel(request)}\nType ${options.join(" / ")} > `);
    return await new Promise((resolve) => {
      const finish = (result) => {
        signal.removeEventListener("abort", aborted);
        resolve(result);
      };
      const aborted = () => {
        try {
          fs.writeSync(fd, "\n");
        } catch {
          // The controlling terminal may have closed.
        }
        finish(deny(channel, signal.reason));
      };
      reader.once("line", (line) => {
        const choice = line.trim();
        if (choice === options[0]) finish(humanDecision(channel, "once"));
        else if (allowSession && choice === options[1]) finish(humanDecision(channel, "session"));
        else if (choice === "deny" || !choice) finish(humanDecision(channel, "deny"));
        else finish(deny(channel, "invalid_response"));
      });
      reader.once("close", () => finish(deny(channel, "unavailable")));
      input.once("error", () => finish(deny(channel, "unavailable")));
      signal.addEventListener("abort", aborted, { once: true });
      if (signal.aborted) aborted();
    });
  } finally {
    reader.close();
    input.destroy();
    setPromptActive(false);
  }
}

export function createApprover(channel, { setPromptActive = () => {}, webhook } = {}) {
  if (!APPROVAL_CHANNELS.has(channel)) throw new Error("Approval channel must be dialog, terminal, or webhook.");
  if (channel === "webhook") {
    if (!webhook) throw new Error("Configure an approval webhook receiver before starting the session.");
    return webhook;
  }
  return (request, options) => {
    const forced = process.env.RABBITLOCK_APPROVER;
    if (forced === "allow" || forced === "deny") {
      return { channel: "override", result: forced === "allow" ? "session" : "deny", reason: "override", actor: "environment" };
    }
    if (channel === "terminal") return askTerminal(request, { ...options, setPromptActive });
    return askDialog(request, options);
  };
}

function normalized(value, channel) {
  if (RESULTS.has(value)) return { channel, result: value, reason: "custom" };
  if (!RESULTS.has(value?.result)) return deny(channel, "invalid_response");
  return value;
}

/** Bound each attempt, including providers that ignore their cancellation signal. */
async function askBounded(approver, request, { channel, timeoutMs, signal, allowSession, approvalId }) {
  const controller = new AbortController();
  const cancelled = () => controller.abort("cancelled");
  if (signal?.aborted) cancelled();
  else signal?.addEventListener("abort", cancelled, { once: true });
  const deadline = Date.now() + timeoutMs;
  const timer = setTimeout(() => controller.abort("timeout"), timeoutMs);
  try {
    if (controller.signal.aborted) return deny(channel, controller.signal.reason);
    const interrupted = new Promise((resolve) => {
      controller.signal.addEventListener("abort", () => resolve(deny(channel, controller.signal.reason)), { once: true });
    });
    const response = Promise.resolve().then(() => approver(request, {
      signal: controller.signal, allowSession, approvalId, deadline,
    }));
    return normalized(await Promise.race([response, interrupted]), channel);
  } catch {
    return deny(channel, "error");
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancelled);
  }
}

/** Serialize prompts and retain an explicit session grant only for approval: once. */
export function createApprovalGate(policy, approver = createApprover("dialog"), {
  channel = "dialog", timeoutMs = DEFAULT_APPROVAL_TIMEOUT * 1000, record = () => {},
} = {}) {
  const sessionApprovals = new Map();
  let queue = Promise.resolve();

  return async function check(names, request, { signal } = {}) {
    const gated = names.filter((name) => policy.secrets[name].approval !== "never");
    if (!gated.length) return { ok: true };
    const pending = queue.then(async () => {
      const approvalIds = [];
      for (const name of gated) {
        const allowSession = policy.secrets[name].approval === "once";
        const prior = allowSession && sessionApprovals.get(name);
        if (prior && !signal?.aborted) {
          approvalIds.push(prior);
          continue;
        }
        const approvalId = randomUUID();
        const verdict = await askBounded(approver, { secret: name, ...request }, { channel, timeoutMs, signal, allowSession, approvalId });
        const result = verdict.result === "session" && !allowSession ? "once" : verdict.result;
        const approved = result !== "deny";
        record({
          ...request, approvalId, secrets: [name],
          decision: approved ? "approval_granted" : "denied_approval",
          ...(!approved && { blocked: [name] }),
          approval: { ...verdict, result },
        });
        if (!approved) return { ok: false, secret: name };
        approvalIds.push(approvalId);
        if (result === "session") sessionApprovals.set(name, approvalId);
      }
      return { ok: true, approvalIds };
    });
    queue = pending.catch(() => {});
    return pending;
  };
}
