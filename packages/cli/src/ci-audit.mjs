import { egressAllowed, secretAllowedForRequest } from "./policy.mjs";

/**
 * Audit mode for `ci run --audit`: record what an agent does without blocking it, so a tight
 * policy can be generated from the receipts.
 *
 * What stays enforced: the agent's isolation and placeholders, scrubbing of responses, HTTPS-only
 * injection, each secret's `hosts` (a real value is never sent to a host outside them) and its
 * `inject` locations (widening them would let an agent publish a real value through a request
 * body, such as a PR comment). What is relaxed: `requests`, `approval` and `egress`. Each request
 * the policy would have blocked is receipted as `audit_would_block`, with the decision it would
 * have made and why.
 */

/** The policy the proxy enforces in audit mode: same hosts and inject locations, any method and path, any egress. */
export function auditPolicy(policy) {
  const secrets = Object.fromEntries(Object.entries(policy.secrets).map(([name, rule]) => [name, {
    hosts: rule.hosts, approval: "never", inject: rule.inject,
  }]));
  return { ...policy, secrets, egress: null };
}

/** Why `policy` would have stopped this injected request, or [] if it would have allowed it. */
export function wouldBlock(policy, entry, placeholders) {
  const reasons = [];
  let would = null;
  const path = entry.path ?? "";
  const placeholderInPath = [...placeholders.values()].some((placeholder) => path.includes(placeholder));
  for (const name of entry.secrets ?? []) {
    const rule = policy.secrets[name];
    if (!rule) continue;
    const pathScoped = rule.requests?.some((request) => request.path !== undefined || request.path_prefix !== undefined);
    if ((pathScoped && placeholderInPath) || !secretAllowedForRequest(rule, entry.method, path)) {
      would = "blocked_request";
      reasons.push(`${name}: ${entry.method} ${path} matches none of its requests rules`);
      continue;
    }
    const outside = (entry.inject?.[name] ?? []).filter((where) => !rule.inject.includes(where));
    if (outside.length) {
      would ??= "not_injected";
      reasons.push(`${name}: used in the ${outside.join(" and ")}, but inject allows only ${rule.inject.join(", ")}`);
    }
  }
  return { would, reason: reasons.join("; ") };
}

/** Wraps the receipt writer: requests the real policy would have blocked become `audit_would_block`. */
export function auditReceipts(policy, placeholders, receipt) {
  return (entry) => {
    if (entry.decision === "injected") {
      const { would, reason } = wouldBlock(policy, entry, placeholders);
      if (would) return receipt({ ...entry, decision: "audit_would_block", would, reason });
    } else if (entry.decision === "allowed_egress" && !egressAllowed(policy, entry.host, policy.egress ?? [])) {
      return receipt({ ...entry, decision: "audit_would_block", would: "blocked_egress", reason: `${entry.host} is not in egress` });
    }
    return receipt(entry);
  };
}
