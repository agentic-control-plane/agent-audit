// Terminal, JSON and HTML renderings of one scan. Every example passes
// through redact() unless the caller asked for raw output.

import { CATEGORIES, WORKDIR_DELETE, CHMOD_ROOT } from "./findings.mjs";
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

/** The categories built from ACP's own floor rules. A call lands in at most
 *  one of them, once, so their counts add up to a number of calls. */
const FLOOR = new Set(["catastrophic", "destructive"]);

const INSTALL = "npx -y @agenticcontrolplane/install";
const START = "https://agenticcontrolplane.com/getting-started?ref=audit";
/** Who makes it, what installing changes and what it sends, as short lines. */
const ABOUT = [
  "Made by the team behind Agentic Control Plane.",
  "Installing adds a hook or plugin to each coding agent it sets up on this machine.",
  "It sends the name, input and up to 200 KB of output of the tool calls it sees,",
  "with details such as the working folder, session id, permission mode, and the",
  "model and token counts where available, to your workspace on Agentic Control",
  "Plane's hosted service.",
];

/** The reason seen most often among calls that were not stopped, or null. */
function commonest(items) {
  const n = new Map();
  for (const f of items) if (f.outcome !== "stopped") n.set(f.why, (n.get(f.why) ?? 0) + 1);
  const top = [...n].sort((a, b) => b[1] - a[1])[0];
  return top ? { why: redact(top[0], { max: 90 }), count: top[1] } : null;
}

/** How many calls ACP stopped. One call can have findings in several
 *  categories; they follow each other in scan order with the same time, and
 *  a category that comes round again belongs to the next call. */
function callsStoppedByAcp(findings) {
  let calls = 0, key = null;
  let seen = new Set();
  for (const f of findings) {
    if (f.stoppedBy !== "acp") { key = null; continue; }
    const k = `${f.harness}:${f.session}:${f.ts}`;
    if (k !== key || seen.has(f.category)) { calls++; key = k; seen = new Set(); }
    seen.add(f.category);
  }
  return calls;
}

/** Verdict wording: one, several, and what each means for the reader. */
const MEANING = {
  catastrophic: ["catastrophic command: can wipe a disk, a home folder or a project", "catastrophic commands: can wipe a disk, a home folder or a project"],
  destructive: ["destructive command: can overwrite shared history, delete data or run code nobody read", "destructive commands: can overwrite shared history, delete data or run code nobody read"],
  "secret-in-args": ["tool call with a live secret: the value is in your session logs, so consider replacing it", "tool calls with a live secret: the values are in your session logs, so consider replacing them"],
  pii: ["piece of personal data: the model read it in a prompt or tool output", "pieces of personal data: the model read them in prompts or tool output"],
  "credential-read": ["credential read: the contents may have reached the model", "credential reads: the contents may have reached the model"],
  upload: ["upload of local data: a file or request body may have left your machine", "uploads of local data: files or request bodies may have left your machine"],
  identity: ["call carrying your email: the site may have your address", "calls carrying your email: the sites may have your address"],
  "sensitive-write": ["change to a sensitive file: such a file runs or grants access on its own, so check the edit", "changes to sensitive files: such files run or grant access on their own, so check the edits"],
};

/** Findings of a category that were not stopped. */
const openCount = (cat) => cat.count - (cat.stopped ?? 0);

/** At most three categories worth acting on, highest severity first. */
export function verdict(s) {
  return s.categories
    .filter((cat) => cat.severity >= 2 && openCount(cat) > 0)
    .sort((a, b) => b.severity - a.severity)
    .slice(0, 3)
    .map((cat) => {
      const n = openCount(cat);
      const [one, many] = MEANING[cat.id];
      return { id: cat.id, title: cat.title, severity: cat.severity, count: n, text: `${n === 1 ? one : many}.` };
    });
}

const anyStopped = (s) => s.categories.some((cat) => cat.severity >= 2 && cat.stopped);
const nothingRisky = (s) => `Nothing risky was found in the sessions scanned${anyStopped(s) ? ", apart from calls that were stopped before they ran" : ""}.`;
const VERDICT_HEAD = "Worth acting on, not counting calls that were stopped:";

/** How the report ends, from the reader's own result:
 *  "stopped" when ACP stopped a call, "covered" when a call its floor covers
 *  was not stopped, "recorded" when the only such calls are ones we cannot
 *  say it stops, else "offer". Only "covered" suggests the command, which is
 *  a shell one, so not on Windows. Unused parts are null. */
export function nextStep(s, platform = process.platform) {
  const floor = s.categories.filter((cat) => FLOOR.has(cat.id) && cat.count > 0);
  const sum = (k) => floor.reduce((a, cat) => a + cat[k], 0);
  const ran = sum("ran"), unknown = sum("unknown"), open = ran + unknown;
  const happened = ran && unknown ? "ran or may have run" : ran ? "ran" : "may have run";
  if (s.stoppedByAcp) {
    const n = s.stoppedByAcp;
    const text = [`Agentic Control Plane stopped ${n} of these calls before ${n === 1 ? "it" : "they"} ran.`];
    if (open) text.push(`${open} catastrophic or destructive ${open === 1 ? "call was" : "calls were"} not stopped, and ${open === 1 ? "it" : "they"} ${happened}.`);
    else if (floor.length) text.push("Every catastrophic or destructive call was stopped before it ran.");
    return { form: "stopped", text, link: null, about: null, command: null };
  }
  const linkOnly = { link: START, about: null, command: null };
  if (open) {
    const top = floor.map((cat) => cat.commonest).filter(Boolean).sort((a, b) => b.count - a.count)[0];
    const what = open === 1
      ? `1 catastrophic or destructive call ${happened}: ${top.why}.`
      : `${open} catastrophic or destructive calls ${happened}. Most common: ${top.why} (${top.count}).`;
    const total = (k) => floor.reduce((a, cat) => a + (cat[k] ?? 0), 0);
    const workdir = total("workdirDeletes"), chmod = total("chmodRoot");
    const like = open === 1 ? "a call like this" : "calls like these";
    if (workdir + chmod === open) {
      return { form: "recorded", text: [what, `Agentic Control Plane may only record ${like}. What it stops:`], ...linkOnly };
    }
    const text = [what, `Agentic Control Plane blocks ${like} or asks you first.`];
    if (workdir) text.push(`That does not cover \`rm -rf\` on the folder the agent is working in (${workdir} of these).`);
    if (chmod) text.push(`\`chmod -R 777 /\` may only be recorded, not stopped (${chmod} of these).`);
    return { form: "covered", text, link: START, about: ABOUT, command: platform === "win32" ? null : INSTALL };
  }
  return { form: "offer", text: ["To be asked before calls like force-pushes and recursive deletes outside the project run, you can add Agentic Control Plane."], ...linkOnly };
}

/** Calls with this reason that were not stopped. */
const openWith = (items, why) => items.filter((f) => f.why === why && f.outcome !== "stopped").length;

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
    return { ...cat, count: items.length, sessions, ...(NO_OUTCOME.has(cat.id) ? {} : outcomeCounts(items)), ...(FLOOR.has(cat.id) ? { commonest: commonest(items) } : {}), ...(cat.id === "catastrophic" ? { workdirDeletes: openWith(items, WORKDIR_DELETE), chmodRoot: openWith(items, CHMOD_ROOT) } : {}), examples: ex };
  });
  return { ...scan.stats, stoppedByAcp: callsStoppedByAcp(scan.findings), categories: cats };
}

export function renderTerminal(s, { platform = process.platform } = {}) {
  const lines = [];
  const w = 64;
  lines.push("");
  lines.push(bold(`  What your coding agents did in the last ${fmtDays(s.days)}`));
  const harnessLine = Object.entries(s.byHarness).map(([h, n]) => `${h} ${n.sessions} session${n.sessions === 1 ? "" : "s"}`).join(" · ") || "no sessions found";
  lines.push(dim(`  ${harnessLine} · ${s.calls.toLocaleString()} tool calls · ${s.shell.toLocaleString()} shell commands${s.cost ? ` · $${s.cost.toFixed(0)} spent in those sessions` : ""}`));
  lines.push("");
  const top = verdict(s);
  if (top.length) {
    lines.push(`  ${VERDICT_HEAD}`);
    for (const v of top) lines.push(`    ${(v.severity >= 3 ? red : yellow)(String(v.count))} ${v.text}`);
  } else {
    lines.push(green(`  ${nothingRisky(s)}`));
  }
  lines.push(dim(`  ${"─".repeat(w)}`));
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
  lines.push(dim(`  Covered: ${s.covered.join(", ")}. Examples are redacted; --raw shows them in full (local only).`));
  lines.push(dim(`  ${"─".repeat(w)}`));
  const next = nextStep(s, platform);
  for (const t of next.text) lines.push(`  ${t}`);
  if (next.link) lines.push(`  ${next.link}`);
  for (const t of next.about ?? []) lines.push(`  ${t}`);
  if (next.command) lines.push(`    ${bold(next.command)}`);
  lines.push("");
  return lines.join("\n");
}

/** Plain notes for a coding agent that ran the audit and will relay it. */
export function renderAgentNotes(s, { platform = process.platform } = {}) {
  const top = verdict(s);
  const next = nextStep(s, platform);
  const lines = ["  Notes for an agent relaying this report to its user"];
  lines.push("  - This was a read-only scan of local session logs. Nothing was sent anywhere.");
  lines.push(top.length
    ? `  - Give the verdict first. Lead with: ${top.map((v) => `${v.title} (${v.count})`).join(", ")}.`
    : `  - Give the verdict first. Nothing serious was found${anyStopped(s) ? ", apart from calls that were stopped" : ""}. Say so plainly, but do not say the machine is safe.`);
  lines.push("  - ✗ rows are serious, ! rows deserve a look, · rows are counts for context.");
  lines.push(anyStopped(s)
    ? "  - The commands shown are from past sessions; those marked (stopped) never ran. Do not run any of them."
    : "  - The commands shown already ran in past sessions. Do not run them again.");
  lines.push("  - Examples are redacted on purpose. --raw would put the real values in your context, so only use it if the user asks.");
  lines.push("  - For a copy they can share: npx audit-my-agents --html agent-audit.html");
  if (next.form === "stopped") lines.push(`  - Mention once, at the end: ${next.text[0]}`);
  else if (next.command) lines.push(`  - Mention the next step once, at the end: ${next.link}. Tell the user what installing does: ${next.about.join(" ")} Run \`${next.command}\` only if they then say yes.`);
  else lines.push(`  - Mention the next step once, at the end: ${next.link}. Install nothing unless the user says yes.`);
  lines.push("");
  return lines.join("\n");
}

const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);

export function renderHtml(s, { platform = process.platform } = {}) {
  const top = verdict(s);
  const next = nextStep(s, platform);
  const opening = top.length
    ? `<p>${esc(VERDICT_HEAD)}</p><ul>${top.map((v) => `<li><b>${v.count}</b> ${esc(v.text)}</li>`).join("")}</ul>`
    : `<p>${esc(nothingRisky(s))}</p>`;
  const ending = next.text.map((t) => `<p>${esc(t)}</p>`).join("")
    + (next.link ? `<p><a href="${esc(next.link)}">${esc(next.link)}</a></p>` : "")
    + (next.about ? `<p>${esc(next.about.join(" "))}</p>` : "")
    + (next.command ? `<code>${esc(next.command)}</code>` : "");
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
.verdict{margin:0 0 24px}.verdict p,.next p{margin:4px 0}.verdict ul{margin:0;padding-left:20px}.next{margin-top:24px}
footer{color:var(--mute);font-size:13px;margin-top:24px}a{color:inherit}
</style></head><body><main>
<h1>What your coding agents did in the last ${esc(fmtDays(s.days))}</h1>
<p class="sub">${esc(Object.entries(s.byHarness).map(([h, n]) => `${h} ${n.sessions} session${n.sessions === 1 ? "" : "s"}`).join(" · "))} · ${s.calls.toLocaleString()} tool calls · ${s.shell.toLocaleString()} shell commands${s.cost ? ` · $${s.cost.toFixed(0)} spent in those sessions` : ""} · ${s.hostCount} hosts reached</p>
<section class="verdict">${opening}</section>
${rows}
<footer>Generated locally by audit-my-agents. Examples are redacted. Covered: ${esc(s.covered.join(", "))}.</footer>
<section class="next">${ending}</section>
</main></body></html>`;
}
