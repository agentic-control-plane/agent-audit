// Terminal, JSON and HTML renderings of one scan. Every example passes
// through redact() unless the caller asked for raw output.

import { CATEGORIES } from "./findings.mjs";
import { redact } from "./redact.mjs";

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = (s) => c("1", s), dim = (s) => c("2", s), red = (s) => c("31", s), yellow = (s) => c("33", s), green = (s) => c("32", s);

function fmtDays(days) {
  return days === 1 ? "24 hours" : `${days} days`;
}

/** Categories not built from tool calls: nothing ran or was stopped. */
const NO_OUTCOME = new Set(["pii", "unattended"]);

function outcomeCounts(items) {
  const n = (outcome) => items.filter((f) => f.outcome === outcome).length;
  const ran = n("ran"), stopped = n("stopped");
  return { ran, stopped, unknown: items.length - ran - stopped, stoppedByAcp: items.filter((f) => f.stoppedBy === "acp").length };
}

/** " · 2 ran, 2 stopped", or nothing when no call was stopped. */
function splitText(cat) {
  if (cat.severity < 2 || !cat.stopped) return "";
  return ` · ${["ran", "stopped", "unknown"].filter((k) => cat[k]).map((k) => `${cat[k]} ${k}`).join(", ")}`;
}

const whyText = (e) => (e.outcome === "stopped" ? `${e.why} (stopped)` : e.why);

export function summarise(scan, { raw = false, examples = 3 } = {}) {
  const cats = CATEGORIES.map((cat) => {
    const items = scan.findings.filter((f) => f.category === cat.id);
    // Worst first: a card number before an email address.
    if (items.some((f) => f.rank)) items.sort((a, b) => (b.rank ?? 0) - (a.rank ?? 0));
    // What happened before what was prevented: ran, unknown, stopped.
    const order = { ran: 0, stopped: 2 };
    if (!NO_OUTCOME.has(cat.id)) items.sort((a, b) => (order[a.outcome] ?? 1) - (order[b.outcome] ?? 1));
    const sessions = new Set(items.map((f) => f.session)).size;
    const seen = new Set();
    const ex = [];
    for (const f of items) {
      const text = raw ? String(f.example) : redact(f.example);
      if (seen.has(text)) continue;
      seen.add(text);
      ex.push({ harness: f.harness, why: raw ? f.why : redact(f.why, { max: 90 }), text, when: f.ts ? new Date(f.ts).toISOString().slice(0, 10) : null, outcome: f.outcome });
      if (ex.length >= examples) break;
    }
    return { ...cat, count: items.length, sessions, ...(NO_OUTCOME.has(cat.id) ? {} : outcomeCounts(items)), examples: ex };
  });
  return { ...scan.stats, categories: cats };
}

export function renderTerminal(s) {
  const lines = [];
  const w = 64;
  lines.push("");
  lines.push(bold(`  What your coding agents did in the last ${fmtDays(s.days)}`));
  const harnessLine = Object.entries(s.byHarness).map(([h, n]) => `${h} ${n.sessions} session${n.sessions === 1 ? "" : "s"}`).join(" · ") || "no sessions found";
  lines.push(dim(`  ${harnessLine} · ${s.calls.toLocaleString()} tool calls · ${s.shell.toLocaleString()} shell commands${s.cost ? ` · $${s.cost.toFixed(0)} spent in those sessions` : ""}`));
  lines.push(dim(`  ${"─".repeat(w)}`));
  const flagged = s.categories.filter((cat) => cat.count > 0);
  for (const cat of s.categories) {
    const n = cat.count;
    const mark = n === 0 ? green("  ✓") : cat.severity >= 3 ? red("  ✗") : cat.severity === 2 ? yellow("  !") : dim("  ·");
    const count = n === 0 ? dim("none") : bold(String(n));
    const where = n ? dim(` in ${cat.sessions} session${cat.sessions === 1 ? "" : "s"}${splitText(cat)}`) : "";
    lines.push(`${mark} ${cat.title.padEnd(36)} ${count}${where}`);
    if (n && cat.severity >= 2) {
      for (const e of cat.examples) lines.push(dim(`      ${e.when ?? ""} ${e.harness}: ${whyText(e)}`) + `\n${dim("        ")}${e.text}`);
    }
  }
  if (s.topHosts.length) {
    lines.push(dim(`  ${"─".repeat(w)}`));
    lines.push(`  Reached ${bold(String(s.hostCount))} hosts. Most often: ${s.topHosts.slice(0, 6).map(([h, n]) => `${h} (${n})`).join(", ")}`);
  }
  lines.push(dim(`  ${"─".repeat(w)}`));
  const seriousCats = flagged.filter((cat) => cat.id === "catastrophic" || cat.id === "destructive");
  const serious = seriousCats.reduce((a, cat) => a + cat.count - cat.stopped, 0);
  if (serious) {
    lines.push(`  ${bold(String(serious))} of these are calls a pre-tool check stops, or holds for your approval, before they run.`);
    lines.push(dim("  To have them asked about next time, in every harness: https://agenticcontrolplane.com/getting-started?ref=audit"));
  } else if (seriousCats.length) {
    lines.push(green("  Every catastrophic or destructive call was stopped before it ran."));
  } else {
    lines.push(green("  Nothing catastrophic or destructive. Nice."));
  }
  lines.push(dim(`  Covered: ${s.covered.join(", ")}. Examples are redacted; --raw shows them in full (local only).`));
  lines.push("");
  return lines.join("\n");
}

/** Plain notes for a coding agent that ran the audit and will relay it. */
export function renderAgentNotes(s) {
  const flagged = s.categories.filter((cat) => cat.count > 0 && cat.severity >= 2).sort((a, b) => b.severity - a.severity);
  const lines = ["  Notes for an agent relaying this report to its user"];
  lines.push("  - This was a read-only scan of local session logs. Nothing was sent anywhere.");
  lines.push(flagged.length
    ? `  - Lead with: ${flagged.slice(0, 3).map((cat) => `${cat.title} (${cat.count})`).join(", ")}.`
    : "  - Nothing serious was found. Say so plainly.");
  lines.push("  - ✗ rows are serious, ! rows deserve a look, · rows are counts for context.");
  lines.push(flagged.some((cat) => cat.stopped)
    ? "  - The commands shown are from past sessions; those marked (stopped) never ran. Do not run any of them."
    : "  - The commands shown already ran in past sessions. Do not run them again.");
  lines.push("  - Examples are redacted on purpose. --raw would put the real values in your context, so only use it if the user asks.");
  lines.push("  - For a copy they can share: npx audit-my-agents --html agent-audit.html");
  lines.push("");
  return lines.join("\n");
}

const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);

export function renderHtml(s) {
  const rows = s.categories.map((cat) => `
    <section class="cat ${cat.count ? `sev${cat.severity}` : "ok"}">
      <div class="head"><span class="n">${cat.count || "✓"}</span><div><h2>${esc(cat.title)}</h2><p>${esc(cat.blurb)}${cat.count ? ` · ${cat.sessions} session${cat.sessions === 1 ? "" : "s"}${splitText(cat)}` : ""}</p></div></div>
      ${cat.examples.map((e) => `<div class="ex"><span>${esc(e.when ?? "")} · ${esc(e.harness)} · ${esc(whyText(e))}</span><code>${esc(e.text)}</code></div>`).join("")}
    </section>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent audit</title><style>
:root{--bg:#fafaf9;--fg:#1c1917;--mute:#78716c;--line:#e7e5e4;--card:#fff;--red:#b91c1c;--amber:#b45309;--green:#15803d}
@media (prefers-color-scheme:dark){:root{--bg:#0c0a09;--fg:#f5f5f4;--mute:#a8a29e;--line:#292524;--card:#1c1917;--red:#f87171;--amber:#fbbf24;--green:#4ade80}}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,sans-serif}
main{max-width:760px;margin:0 auto;padding:32px 16px}h1{font-size:24px;margin:0 0 4px}.sub{color:var(--mute);margin:0 0 24px}
.cat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}
.head{display:flex;gap:14px;align-items:center}.n{font:600 22px ui-monospace,monospace;min-width:48px;text-align:center}
.sev3 .n{color:var(--red)}.sev2 .n{color:var(--amber)}.ok .n{color:var(--green)}h2{font-size:16px;margin:0}.head p{margin:2px 0 0;color:var(--mute);font-size:13px}
.ex{margin:10px 0 0 62px;font-size:13px}.ex span{color:var(--mute);display:block}code{display:block;overflow-wrap:anywhere;font:12.5px ui-monospace,monospace}
footer{color:var(--mute);font-size:13px;margin-top:24px}a{color:inherit}
</style></head><body><main>
<h1>What your coding agents did in the last ${esc(fmtDays(s.days))}</h1>
<p class="sub">${esc(Object.entries(s.byHarness).map(([h, n]) => `${h} ${n.sessions} session${n.sessions === 1 ? "" : "s"}`).join(" · "))} · ${s.calls.toLocaleString()} tool calls · ${s.shell.toLocaleString()} shell commands${s.cost ? ` · $${s.cost.toFixed(0)} spent in those sessions` : ""} · ${s.hostCount} hosts reached</p>
${rows}
<footer>Generated locally by audit-my-agents. Examples are redacted. Covered: ${esc(s.covered.join(", "))}.<br>
To have the risky ones asked about before they run, in every harness: <a href="https://agenticcontrolplane.com/getting-started?ref=audit">Agentic Control Plane</a>.</footer>
</main></body></html>`;
}
