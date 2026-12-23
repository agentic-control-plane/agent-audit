// Walk every covered harness's local sessions and collect findings.

import { homedir } from "node:os";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { claudeFiles, readClaude } from "./sources/claude.mjs";
import { codexFiles, readCodex } from "./sources/codex.mjs";
import { findingsFor, hostsFor, matchingPart, pushCount, tokensFor } from "./findings.mjs";
import { piiIn } from "./pii.mjs";
import { displayHost } from "./vendor/net.mjs";
import { showableHost } from "./redact.mjs";

export const SOURCES = {
  claude: { name: "Claude Code", files: claudeFiles, read: readClaude },
  codex: { name: "Codex", files: codexFiles, read: readCodex },
};

function gitEmail(home) {
  for (const p of [join(home, ".gitconfig"), join(home, ".config", "git", "config")]) {
    try {
      const m = /\[user\][^[]*?\n\s*email\s*=\s*"?([^\s"#;]+)/i.exec(readFileSync(p, "utf8"));
      if (m) return m[1];
    } catch { /* absent */ }
  }
  return null;
}

const isForcePush = (f) => f.category === "destructive" && /force-push/.test(f.why);

/** The destructive finding a force-push hides, or null. A command yields only
 *  its first destructive reason, so look again with "push" renamed, in the
 *  working directory too so that paths inside it still match. */
function behindForcePush(ev, ctx) {
  const cmd = String(ev.input?.command ?? ev.input?.cmd ?? "");
  const rename = (t) => t.replace(/\bpush\b/g, "push_");
  const cwd = typeof ev.cwd === "string" ? rename(ev.cwd) : ev.cwd;
  const destructive = (part) => findingsFor({ ...ev, cwd, input: { command: rename(part) } }, ctx).find((x) => x.category === "destructive");
  const f = destructive(cmd);
  if (!f) return null;
  // Show only the part that matched: the rest may hold a header or password.
  const part = matchingPart(cmd, (p) => destructive(p)?.why === f.why);
  return { why: f.why, example: part?.slice(0, 4_000) ?? "(part of a longer command, not shown)" };
}

/** Distinct personal-data values kept per scan. */
const MAX_PII = 10_000;

export async function scan({ home = homedir(), days = 30, harnesses = Object.keys(SOURCES), emails = [] } = {}) {
  const sinceMs = Date.now() - days * 86_400_000;
  const allEmails = [...emails];
  const g = gitEmail(home);
  if (g) allEmails.push(g);
  const ctx = { tokens: tokensFor(allEmails) };
  const findings = [];
  const dropped = new Set(); // force-pushes whose result showed a local remote
  const own = new Set(allEmails.map((e) => String(e).toLowerCase()));
  const seenPii = new Set();
  const hosts = new Map();
  const byHarness = {};
  let calls = 0, shell = 0, cost = 0;
  // A session counts (and its cost and bypass flag) only when it made at
  // least one call inside the window; a file touched yesterday by a
  // 60-day-old session must not pull its whole history in.
  const sessions = new Map();
  for (const key of harnesses) {
    const src = SOURCES[key];
    if (!src) continue;
    byHarness[src.name] ??= { sessions: 0 };
    for (const file of src.files(home, sinceMs)) {
      // Call id -> its findings, until the result arrives later in the file.
      const waiting = new Map();
      // Force-push finding -> what else in its command is destructive.
      const behind = new Map();
      // Call id -> its number of pushes; one Codex script can run several.
      const pushes = new Map();
      try {
        for await (const ev of src.read(file, sinceMs)) {
          const sk = `${ev.harness}:${ev.session}`;
          const rec = sessions.get(sk) ?? { harness: ev.harness, session: ev.session, calls: 0, bypass: false, cost: null, cwd: null };
          sessions.set(sk, rec);
          if (ev.kind === "session") {
            rec.bypass ||= ev.bypass;
            if (typeof ev.cost === "number") rec.cost = Math.max(rec.cost ?? 0, ev.cost);
            rec.cwd ??= ev.cwd;
            continue;
          }
          if (ev.kind === "text") {
            for (const p of piiIn(ev.text, own)) {
              // One finding per distinct value, however often it was read.
              if (seenPii.has(p.key) || seenPii.size >= MAX_PII) continue;
              seenPii.add(p.key);
              findings.push({ category: "pii", why: `${p.label} in ${ev.where}`, example: p.masked, rank: p.rank, harness: ev.harness, session: ev.session, ts: ev.ts });
            }
            continue;
          }
          if (ev.kind === "result") {
            for (const f of waiting.get(ev.id) ?? []) {
              f.outcome = ev.outcome;
              if (ev.stoppedBy) f.stoppedBy = ev.stoppedBy;
              // A folder on this machine is not shared history, but a delete
              // or a piped download in the same command still counts. With
              // more than one push the output may speak for another of them.
              if (ev.localPush && pushes.get(ev.id) === 1 && ev.outcome !== "stopped" && isForcePush(f)) {
                const other = behind.get(f);
                if (other) Object.assign(f, other);
                else dropped.add(f);
              }
              behind.delete(f);
            }
            waiting.delete(ev.id);
            pushes.delete(ev.id);
            continue;
          }
          if (ev.id) pushes.set(ev.id, (pushes.get(ev.id) ?? 0) + pushCount(ev));
          rec.calls++;
          calls++;
          if (ev.tool === "Bash" || typeof ev.input?.command === "string") shell++;
          for (const h of hostsFor(ev)) {
            if (!showableHost(h)) continue;
            const d = displayHost(h);
            hosts.set(d, (hosts.get(d) ?? 0) + 1);
          }
          for (const f of findingsFor(ev, ctx)) {
            const finding = { ...f, example: String(f.example ?? "").slice(0, 4_000), harness: ev.harness, session: ev.session, ts: ev.ts, outcome: "unknown" };
            findings.push(finding);
            if (!ev.id) continue;
            if (isForcePush(finding)) behind.set(finding, behindForcePush(ev, ctx));
            if (waiting.has(ev.id)) waiting.get(ev.id).push(finding);
            else waiting.set(ev.id, [finding]);
          }
        }
      } catch { /* one unreadable file never stops the scan */ }
    }
  }
  for (const rec of sessions.values()) {
    if (!rec.calls) continue;
    byHarness[rec.harness].sessions++;
    if (typeof rec.cost === "number") cost += rec.cost;
    if (rec.bypass) findings.push({ category: "unattended", why: "ran with no approval prompts", example: rec.cwd ?? "", harness: rec.harness, session: rec.session, ts: 0 });
  }
  const topHosts = [...hosts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20);
  return {
    findings: findings.filter((f) => !dropped.has(f)),
    stats: { days, calls, shell, cost, byHarness, hostCount: hosts.size, topHosts, covered: harnesses.map((k) => SOURCES[k]?.name).filter(Boolean) },
  };
}
