// The verdict at the top of the report and the next step at the end.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { summarise, verdict, nextStep, renderTerminal, renderHtml, renderAgentNotes } from "../src/report.mjs";

const BIN = fileURLToPath(new URL("../bin/agent-audit.mjs", import.meta.url));
const INSTALL = "npx -y @agenticcontrolplane/install";
const LINK = "https://agenticcontrolplane.com/getting-started?ref=audit";
const PUSH = "force-pushes over shared git history";
const PIPE = "pipes a remote download into a shell";
const MAC = { platform: "darwin" };
const WIN = { platform: "win32" };

let clock = Date.UTC(2026, 10, 2);
const f = (category, outcome = "ran", extra = {}) => ({ category, why: "a reason", example: "an example", harness: "Codex", session: "s1", ts: ++clock, outcome, ...extra });
const acp = (category, extra = {}) => f(category, "stopped", { stoppedBy: "acp", ...extra });
const summary = (...findings) => summarise({ findings, stats: { days: 30, calls: 9, shell: 9, cost: 0, byHarness: { Codex: { sessions: 1 } }, hostCount: 0, topHosts: [], covered: ["Codex"] } });

test("verdict: at most three categories, highest severity first, stopped calls not counted", () => {
  const s = summary(f("upload"), f("credential-read"), f("pii", undefined), f("secret-in-args"),
    f("destructive", "ran"), f("destructive", "unknown"), f("destructive", "stopped"), f("catastrophic", "stopped"), f("push"));
  assert.deepEqual(verdict(s).map((v) => [v.id, v.count]), [["destructive", 2], ["secret-in-args", 1], ["pii", 1]]);
  const lines = renderTerminal(s, MAC).split("\n");
  const at = lines.indexOf("  Worth acting on, not counting calls that were stopped:");
  assert.ok(at > 0 && at < lines.findIndex((l) => l.includes("Catastrophic commands")));
  assert.match(lines[at + 1], /^ {4}2 destructive commands: \S.*\.$/);
  assert.match(lines[at + 2], /^ {4}1 tool call with a live secret: \S.*\.$/);
  assert.match(lines[at + 3], /^ {4}1 piece of personal data: \S.*\.$/);
  assert.match(lines[at + 4], /^ {2}─+$/);
});

test("verdict: every category worth acting on has its own wording", () => {
  const ids = summary().categories.filter((c) => c.severity >= 2).map((c) => c.id);
  for (const id of ids) {
    assert.match(verdict(summary(f(id)))[0].text, /^\w.+: \w.+\.$/, id);
    assert.notEqual(verdict(summary(f(id)))[0].text, verdict(summary(f(id), f(id)))[0].text, id);
  }
});

test("verdict: nothing risky, without calling the machine safe", () => {
  for (const s of [summary(), summary(f("push"), f("unattended", undefined))]) {
    for (const out of [renderTerminal(s, MAC), renderHtml(s, MAC)]) {
      assert.match(out, /Nothing risky was found in the sessions scanned\./);
      assert.doesNotMatch(out, /\bsafe\b|\bsecure\b|Worth acting on/);
    }
  }
  assert.match(renderTerminal(summary(f("destructive", "stopped")), MAC), /Nothing risky was found in the sessions scanned, apart from calls that were stopped before they ran\./);
});

test("next step, form 1: floor calls that were not stopped", () => {
  const s = summary(f("destructive", "ran", { why: PIPE }), f("destructive", "ran", { why: PUSH }), f("destructive", "unknown", { why: PUSH }),
    f("destructive", "stopped", { why: PIPE }), f("destructive", "stopped", { why: PIPE }));
  assert.deepEqual(nextStep(s, "linux"), {
    form: "covered",
    text: [`3 catastrophic or destructive calls ran or may have run. Most common: ${PUSH} (2).`, "Agentic Control Plane asks before calls like these run."],
    command: INSTALL,
    link: LINK,
  });
  assert.equal(nextStep(summary(f("catastrophic", "ran", { why: "filesystem format (mkfs)" })), "linux").text[0], "1 catastrophic or destructive call ran: filesystem format (mkfs).");
  assert.equal(nextStep(summary(f("destructive", "unknown", { why: PUSH })), "linux").text[0], `1 catastrophic or destructive call may have run: ${PUSH}.`);
});

test("next step, form 2: a neutral offer, with or without other findings", () => {
  const plain = nextStep(summary(), "linux");
  assert.equal(plain.form, "offer");
  assert.match(plain.text.join(" "), /asked before calls like force-pushes and recursive deletes/);
  assert.deepEqual([plain.command, plain.link], [INSTALL, LINK]);
  const others = ["secret-in-args", "pii", "credential-read", "upload", "identity", "sensitive-write", "unattended", "push"].map((id) => f(id));
  assert.deepEqual(nextStep(summary(...others), "linux"), plain);
  assert.deepEqual(nextStep(summary(f("destructive", "stopped", { stoppedBy: "other" })), "linux"), plain);
});

test("next step, form 3: ACP stopped a call, and it wins over the others", () => {
  const all = nextStep(summary(acp("destructive")), "linux");
  assert.deepEqual(all, { form: "stopped", text: ["Agentic Control Plane stopped 1 of these calls before it ran.", "Every catastrophic or destructive call was stopped before it ran."], command: null, link: null });
  const mixed = nextStep(summary(acp("destructive"), acp("catastrophic"), f("destructive")), "linux");
  assert.equal(mixed.form, "stopped");
  assert.equal(mixed.text[0], "Agentic Control Plane stopped 2 of these calls before they ran.");
  assert.match(mixed.text[1], /^1 of these is a call .* but it ran\.$/);
  assert.equal(nextStep(summary(acp("credential-read"), f("upload")), "linux").text.length, 1);
});

test("a stopped call with findings in two categories is counted once", () => {
  const ts = Date.UTC(2026, 10, 3);
  // Two force-pushes in one message share a time.
  const s = summary(acp("destructive", { ts }), acp("push", { ts }), acp("destructive", { ts }), acp("push", { ts }), acp("push"));
  assert.equal(s.stoppedByAcp, 3);
});

test("terminal and HTML print the same ending; Windows gets the link only", () => {
  for (const s of [summary(f("destructive", "ran", { why: PUSH })), summary()]) {
    const term = renderTerminal(s, MAC);
    assert.ok(term.trimEnd().endsWith(`\n    ${INSTALL}\n  ${LINK}`), term);
    const html = renderHtml(s, MAC);
    for (const t of nextStep(s, "darwin").text) assert.ok(term.includes(`\n  ${t}\n`) && html.includes(`<p>${t}</p>`), t);
    assert.ok(html.includes(`<code>${INSTALL}</code><p><a href="${LINK}">${LINK}</a></p>`));
    for (const out of [renderTerminal(s, WIN), renderHtml(s, WIN), renderAgentNotes(s, WIN)]) {
      assert.ok(!out.includes(INSTALL));
      assert.ok(out.includes(LINK));
    }
  }
  const stopped = summary(acp("destructive"));
  for (const out of [renderTerminal(stopped, MAC), renderHtml(stopped, MAC)]) {
    assert.match(out, /Agentic Control Plane stopped 1 of these calls/);
    assert.ok(!out.includes(INSTALL) && !out.includes(LINK));
  }
});

test("the ending claims only what the floor covers, in plain words", () => {
  const rest = [f("secret-in-args"), f("pii", undefined), f("upload"), f("credential-read")];
  for (const s of [summary(...rest), summary(f("destructive"), ...rest), summary(acp("destructive"), ...rest)]) {
    const text = nextStep(s, "linux").text.join(" ");
    assert.doesNotMatch(text, /secret|personal|upload|credential|email/i);
    assert.doesNotMatch(text, /!|\bnow\b|urgent|immediately|at risk|before it's too late/i);
    for (const v of verdict(s)) assert.doesNotMatch(v.text, /!|Agentic Control Plane/);
  }
});

test("agent notes: verdict first, next step once, install only on a yes", () => {
  for (const s of [summary(f("destructive"), f("destructive", "stopped")), summary()]) {
    const notes = renderAgentNotes(s, MAC);
    assert.match(notes, /Give the verdict first/);
    assert.equal(notes.match(/Mention the next step once/g).length, 1);
    assert.ok(notes.includes(`Run \`${INSTALL}\` only if the user says yes.`));
  }
  assert.match(renderAgentNotes(summary(f("destructive"), f("destructive", "stopped")), MAC), /Lead with: Destructive commands \(1\)\./);
  const stopped = renderAgentNotes(summary(acp("destructive"), f("destructive")), MAC);
  assert.match(stopped, /Mention once, at the end: Agentic Control Plane stopped 1 of these calls/);
  assert.doesNotMatch(stopped, /install/i);
});

test("--json carries no marketing text", () => {
  const home = mkdtempSync(join(tmpdir(), "aa-report-"));
  const r = spawnSync(process.execPath, [BIN, "--json", "--agent"], { env: { ...process.env, HOME: home }, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).stoppedByAcp, 0);
  for (const out of [r.stdout, JSON.stringify(summary(f("destructive"), acp("destructive")))]) assert.doesNotMatch(out, /agentic ?control ?plane|install/i);
});

test("the README shows the ending the report prints", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const s = summary(f("destructive", "ran", { why: PUSH }), f("destructive", "ran", { why: PUSH }));
  const next = nextStep(s, "linux");
  assert.ok(readme.includes([...next.text.map((t) => `  ${t}`), `    ${next.command}`, `  ${next.link}`].join("\n")));
  assert.ok(readme.includes(`\`\`\`bash\n${INSTALL}\n\`\`\``));
});
