// The verdict at the top of the report and the next step at the end.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { findingsFor } from "../src/findings.mjs";
import { summarise, verdict, nextStep, renderTerminal, renderHtml, renderAgentNotes } from "../src/report.mjs";

const BIN = fileURLToPath(new URL("../bin/agent-audit.mjs", import.meta.url));
const INSTALL = "npx -y @agenticcontrolplane/install";
const LINK = "https://agenticcontrolplane.com/getting-started?ref=audit";
const ABOUT = [
  "Made by the team behind Agentic Control Plane.",
  "Installing adds a hook or plugin to each coding agent it sets up on this machine.",
  "It sends the name, input and up to 200 KB of output of the tool calls it sees,",
  "with details such as the working folder, session id, permission mode, and the",
  "model and token counts where available, to your workspace on Agentic Control",
  "Plane's hosted service.",
];
const HTML_ABOUT = ABOUT.join(" ").replace("'", "&#39;");
const WORKDIR = "recursive force-delete of the working directory";
const CHMOD = "recursive chmod 777 on /";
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

test("verdict: plural wording agrees with the count", () => {
  const text = (id, n) => verdict(summary(...Array.from({ length: n }, () => f(id))))[0].text;
  assert.equal(text("pii", 1), "piece of personal data: the model read it in a prompt or tool output.");
  assert.equal(text("pii", 6), "pieces of personal data: the model read them in prompts or tool output.");
  assert.match(text("sensitive-write", 1), /such a file runs or grants access on its own, so check the edit\.$/);
  assert.match(text("sensitive-write", 2), /such files run or grant access on their own, so check the edits\.$/);
  assert.match(text("secret-in-args", 2), /the values are .* replacing them\.$/);
  assert.match(text("upload", 2), /files or request bodies/);
  assert.match(text("identity", 2), /the sites may/);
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
    text: [`3 catastrophic or destructive calls ran or may have run. Most common: ${PUSH} (2).`, "Agentic Control Plane blocks calls like these or asks you first."],
    link: LINK,
    about: ABOUT,
    command: INSTALL,
  });
  assert.equal(nextStep(summary(f("catastrophic", "ran", { why: "filesystem format (mkfs)" })), "linux").text[0], "1 catastrophic or destructive call ran: filesystem format (mkfs).");
  assert.equal(nextStep(summary(f("destructive", "unknown", { why: PUSH })), "linux").text[0], `1 catastrophic or destructive call may have run: ${PUSH}.`);
});

test("next step: one call is singular, and the lines fit a terminal", () => {
  const one = nextStep(summary(f("destructive", "ran", { why: PUSH })), "linux");
  assert.equal(one.text[1], "Agentic Control Plane blocks a call like this or asks you first.");
  for (const t of one.about) assert.ok(t.length <= 90, t);
});

test("deleting the working directory is told apart from deleting / or ~", () => {
  const why = (command) => findingsFor({ tool: "Bash", input: { command }, cwd: "/work/proj" }, { tokens: [] }).find((x) => x.category === "catastrophic")?.why;
  for (const cmd of ["rm -rf .", "rm -rf ./", "rm -rf *", "rm -rf ./*", 'rm -rf "."', "rm -fr . *", "ls && rm -rf .; ls", 'bash -c "rm -rf ."']) assert.equal(why(cmd), WORKDIR, cmd);
  for (const cmd of ["rm -rf /", "rm -rf ~", "rm -rf ~/", "rm -rf /*", "rm -rf ~/*", "rm -rf $HOME", "rm -rf . ~", "rm -rf ./ /", "rm -rf . && rm -rf ~", 'bash -c "rm -rf . ~"']) assert.match(why(cmd), /root\/home/, cmd);
  assert.equal(why("rm -rf ./dist"), undefined);
  assert.equal(why("chmod -R 777 /"), CHMOD);
});

test("next step: no claim to stop calls that may only be recorded", () => {
  const wd = () => f("catastrophic", "ran", { why: WORKDIR });
  const cm = () => f("catastrophic", "ran", { why: CHMOD });
  assert.deepEqual(nextStep(summary(wd(), f("upload")), "linux"), {
    form: "recorded",
    text: [`1 catastrophic or destructive call ran: ${WORKDIR}.`, "Agentic Control Plane may only record a call like this. What it stops:"],
    link: LINK, about: null, command: null,
  });
  for (const s of [summary(wd()), summary(cm()), summary(wd(), cm()), summary(wd(), f("destructive", "stopped"))]) {
    assert.equal(nextStep(s, "linux").form, "recorded");
    for (const out of [renderTerminal(s, MAC), renderHtml(s, MAC), renderAgentNotes(s, MAC)]) {
      assert.doesNotMatch(out, /Control Plane blocks|asks you first/);
      assert.ok(!out.includes(INSTALL) && out.includes(LINK));
    }
  }
  const mixed = nextStep(summary(wd(), cm(), f("destructive", "ran", { why: PUSH })), "linux");
  assert.equal(mixed.form, "covered");
  assert.deepEqual(mixed.text.slice(2), ["That does not cover `rm -rf` on the folder the agent is working in (1 of these).", "`chmod -R 777 /` may only be recorded, not stopped (1 of these)."]);
  assert.equal(nextStep(summary(wd(), wd()), "linux").text[1], "Agentic Control Plane may only record calls like these. What it stops:");
  // One that was stopped needs no caveat.
  assert.equal(nextStep(summary(f("catastrophic", "stopped", { why: WORKDIR }), f("destructive")), "linux").text.length, 2);
});

test("next step, form 2: a neutral offer, with or without other findings", () => {
  const plain = nextStep(summary(), "linux");
  assert.equal(plain.form, "offer");
  assert.match(plain.text.join(" "), /asked before calls like force-pushes and recursive deletes/);
  assert.deepEqual([plain.command, plain.about, plain.link], [null, null, LINK]);
  const others = ["secret-in-args", "pii", "credential-read", "upload", "identity", "sensitive-write", "unattended", "push"].map((id) => f(id));
  assert.deepEqual(nextStep(summary(...others), "linux"), plain);
  assert.deepEqual(nextStep(summary(f("destructive", "stopped", { stoppedBy: "other" })), "linux"), plain);
});

test("next step, form 3: ACP stopped a call, and it wins over the others", () => {
  const all = nextStep(summary(acp("destructive")), "linux");
  assert.deepEqual(all, { form: "stopped", text: ["Agentic Control Plane stopped 1 of these calls before it ran.", "Every catastrophic or destructive call was stopped before it ran."], link: null, about: null, command: null });
  const mixed = nextStep(summary(acp("destructive"), acp("catastrophic"), f("destructive")), "linux");
  assert.equal(mixed.form, "stopped");
  assert.equal(mixed.text[0], "Agentic Control Plane stopped 2 of these calls before they ran.");
  assert.equal(mixed.text[1], "1 catastrophic or destructive call was not stopped, and it ran.");
  assert.equal(nextStep(summary(acp("push"), f("destructive"), f("destructive", "unknown")), "linux").text[1], "2 catastrophic or destructive calls were not stopped, and they ran or may have run.");
  assert.equal(nextStep(summary(acp("credential-read"), f("upload")), "linux").text.length, 1);
});

test("a stopped call with findings in two categories is counted once", () => {
  const ts = Date.UTC(2026, 10, 3);
  // Two force-pushes in one message share a time.
  const s = summary(acp("destructive", { ts }), acp("push", { ts }), acp("destructive", { ts }), acp("push", { ts }), acp("push"));
  assert.equal(s.stoppedByAcp, 3);
});

test("terminal and HTML print the same ending; Windows gets no command", () => {
  for (const s of [summary(f("destructive", "ran", { why: PUSH })), summary()]) {
    const term = renderTerminal(s, MAC);
    const covered = nextStep(s, "darwin").form === "covered";
    assert.ok(term.trimEnd().endsWith(covered ? `\n  ${LINK}\n${ABOUT.map((t) => `  ${t}\n`).join("")}    ${INSTALL}` : `\n  ${LINK}`), term);
    assert.equal(term.includes(INSTALL), covered);
    const html = renderHtml(s, MAC);
    for (const t of nextStep(s, "darwin").text) assert.ok(term.includes(`\n  ${t}\n`) && html.includes(`<p>${t}</p>`), t);
    assert.ok(html.includes(`<p><a href="${LINK}">${LINK}</a></p>${covered ? `<p>${HTML_ABOUT}</p><code>${INSTALL}</code>` : ""}</section>`));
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
  }
  assert.ok(renderAgentNotes(summary(f("destructive")), MAC).includes(`${ABOUT.join(" ")} Run \`${INSTALL}\` only if they then say yes.`));
  assert.ok(renderAgentNotes(summary(), MAC).includes(`${LINK}. Install nothing unless the user says yes.`));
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
  for (const out of [r.stdout, JSON.stringify(summary(f("destructive"), acp("destructive"), f("catastrophic", "ran", { why: WORKDIR })))]) assert.doesNotMatch(out, /agentic ?control ?plane|install/i);
});

test("the README shows the ending the report prints", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const s = summary(f("destructive", "ran", { why: PUSH }), f("destructive", "ran", { why: PUSH }));
  const next = nextStep(s, "linux");
  assert.ok(readme.includes([...next.text.map((t) => `  ${t}`), `  ${next.link}`, ...next.about.map((t) => `  ${t}`), `    ${next.command}`].join("\n")));
  assert.ok(readme.includes(`\`\`\`bash\n${INSTALL}\n\`\`\``));
});
