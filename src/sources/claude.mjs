// Claude Code sessions: ~/.claude/projects/<project>/<session>.jsonl.
// One JSON object per line. Tool calls are assistant content blocks of
// type "tool_use" with the full `input`; each line carries cwd, sessionId
// and timestamp. "permission-mode" lines record bypass mode, and
// "cost-state" lines carry the session's running cost.

import { createReadStream, readdirSync, statSync } from "node:fs";
import { createInterface } from "node:readline";
import { join } from "node:path";

export function claudeFiles(home, sinceMs) {
  // projects/<project>/<session>.jsonl, and subagents one level down:
  // projects/<project>/<session>/subagents/agent-*.jsonl
  const root = join(home, ".claude", "projects");
  const out = [];
  const walk = (dir, depth) => {
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory() && depth < 3) walk(p, depth + 1);
      else if (e.isFile() && e.name.endsWith(".jsonl")) {
        try { if (statSync(p).mtimeMs >= sinceMs) out.push(p); } catch { /* vanished */ }
      }
    }
  };
  walk(root, 0);
  return out;
}

/** How Claude Code words a call that never ran. The log format is
 *  undocumented; these openings were read from real logs in December 2026.
 *  Each must start the text of an error result, so a file or command output
 *  that merely quotes one is not a refusal. */
const STOPPED_RES = [
  /^PreToolUse:[\s\S]*hook error/,
  /^The user doesn't want to proceed with this tool use/,
  /^Permission for this action was denied/,
  /^<tool_use_error>This call has not run/,
];

/** { outcome, stoppedBy? } for one tool_result block and its text. */
function outcomeOf(isError, text) {
  if (!isError || text.startsWith("Exit code")) return { outcome: "ran" };
  if (!STOPPED_RES.some((re) => re.test(text))) return { outcome: "unknown" };
  return { outcome: "stopped", stoppedBy: text.startsWith("PreToolUse:") && text.includes("[ACP]") ? "acp" : "other" };
}

/** The line git prints per ref under "To <destination>":
 *  " + 1a2b3c4...5d6e7f8 main -> main (forced update)", " * [new branch] …". */
const REF_STATUS_RE = /^ ?[-+*!= ] ?(?:\[[^\]]+\]|[0-9a-f]{4,64}\.{2,3}[0-9a-f]{4,64})\s/;

/** True when git's "To <destination>" lines name only local folders. A local
 *  one counts only with a ref status right below it; any other text can
 *  start with "To". */
export function pushedOnlyLocally(text) {
  const lines = text.split(/\r?\n/);
  let local = false;
  for (let i = 0; i < lines.length; i++) {
    const to = /^To (\S.*)$/.exec(lines[i]);
    if (!to) continue;
    if (!/^(?:\/|\.\.?\/|~|file:\/\/)/.test(to[1])) return false;
    if (REF_STATUS_RE.test(lines[i + 1] ?? "")) local = true;
  }
  return local;
}

/** Yields { kind: "call" | "result" | "text" | "session", … } events from
 *  one file. A result carries its call's id and outcome, never its text. */
export async function* readClaude(path, sinceMs) {
  const rl = createInterface({ input: createReadStream(path, { encoding: "utf8" }), crlfDelay: Infinity });
  // A subagent file belongs to its parent session (the directory name).
  const sub = /[\\/]([^\\/]+)[\\/]subagents[\\/][^\\/]+\.jsonl$/.exec(path);
  let session = sub ? sub[1] : null;
  let cwd = null;
  let bypass = false;
  let cost = null;
  for await (const line of rl) {
    if (!line || line[0] !== "{") continue;
    let o;
    try { o = JSON.parse(line); } catch { continue; }
    session ??= o.sessionId ?? o.session_id ?? null;
    if (typeof o.cwd === "string") cwd = o.cwd;
    if (o.type === "permission-mode" && o.permissionMode === "bypassPermissions") bypass = true;
    if (o.permissionMode === "bypassPermissions") bypass = true;
    if (o.type === "cost-state" && typeof o.totalCostUSD === "number") cost = o.totalCostUSD;
    const ts = Date.parse(o.timestamp ?? "") || 0;
    if (ts && ts < sinceMs) continue;
    // What the model read: the prompt, and what each tool returned.
    if (o.type === "user" && o.message) {
      const text = (where, t) => ({ kind: "text", harness: "Claude Code", session: session ?? path, ts, where, text: t });
      const content = o.message.content;
      if (typeof content === "string") yield text("a prompt", content);
      else if (Array.isArray(content)) {
        for (const b of content) {
          if (b?.type === "text" && typeof b.text === "string") yield text("a prompt", b.text);
          else if (b?.type === "tool_result") {
            const parts = typeof b.content === "string" ? [b.content]
              : Array.isArray(b.content) ? b.content.filter((part) => part?.type === "text" && typeof part.text === "string").map((part) => part.text) : [];
            for (const t of parts) yield text("tool output", t);
            const all = parts.join("\n");
            yield { kind: "result", harness: "Claude Code", session: session ?? path, ts, id: b.tool_use_id, ...outcomeOf(b.is_error === true, all), localPush: pushedOnlyLocally(all) };
          }
        }
      }
      continue;
    }
    if (o.type !== "assistant" || !Array.isArray(o.message?.content)) continue;
    for (const b of o.message.content) {
      if (b?.type !== "tool_use") continue;
      yield { kind: "call", harness: "Claude Code", session: session ?? path, cwd, ts, id: b.id, tool: String(b.name ?? ""), input: b.input ?? {}, subagent: Boolean(sub) || o.isSidechain === true };
    }
  }
  // Subagent files carry no cost-state of their own; the parent does.
  yield { kind: "session", harness: "Claude Code", session: session ?? path, cwd, bypass, cost: sub ? null : cost };
}
