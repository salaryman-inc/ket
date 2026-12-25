export function renderFrontierDashboardHtml(initialSnapshot?: {
  frontier: string;
  settledFrontier: string;
  logIntegrity: { ok: boolean; checkedEntries: number };
  warmTypecheckMs: number;
  environments?: import("../core/environments.ts").EnvSnapshotForUI["environments"];
  previews?: import("../core/environments.ts").PreviewEnvironment[];
  selectedPreview?: string;
  timeline?: readonly unknown[];
  nodes: {
    id: string;
    module: string;
    kind: string;
    name: string;
    language?: string;
    previousNames?: string[];
    code?: string;
    signature: string;
    edges: { to: string; kind: string }[];
  }[];
  superpositions: {
    nodeId: string;
    baseCode: string;
    variants: {
      patchId: string;
      author: string;
      intent: string;
      baseFrontier: string | null;
      signatureShort?: string;
      code?: string;
      diffFromBase: string[];
      witnesses: { id: string; description: string }[];
    }[];
  }[];
  events: { seq: number; timestamp: string; kind: string; data: Record<string, unknown> }[];
}): string {
  const embedded = initialSnapshot ? JSON.stringify(initialSnapshot).replace(/</g, "\\u003c") : "null";
  return String.raw`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ket · Semantic Frontier Visualizer</title>
<style>
:root {
  color-scheme: dark;
  --bg: #0d1015;
  --panel: #13171e;
  --line: #292f3a;
  --muted: #99a5b8;
  --ink: #e8edf5;
  --mint: #60dcb5;
  --violet: #baa1ff;
  --red: #ff8996;
  --blue: #82b9ff;
  --mono: Consolas, "SFMono-Regular", monospace;
}
* {
  box-sizing: border-box;
  scrollbar-width: thin;
  scrollbar-color: #384050 transparent;
}
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font:
    14px/1.5 "Segoe UI",
    system-ui,
    sans-serif;
}
header {
  background: #11151b;
  border-bottom: 1px solid var(--line);
}
main,
.bar {
  max-width: 1720px;
  margin: auto;
  padding: 22px clamp(16px, 3vw, 52px);
}
.bar,
.row,
.chip,
.seg,
summary,
button,
h2,
.brand {
  display: flex;
  align-items: center;
  gap: 9px;
}
.bar,
.row {
  flex-wrap: wrap;
}
.bar {
  padding-block: 15px;
  gap: 14px;
  font-size: 12px;
  color: var(--muted);
}
.brand {
  font-size: 24px;
  letter-spacing: -1px;
  color: white;
  margin-right: 6px;
}
.brand svg {
  width: 29px;
  height: 29px;
  color: var(--mint);
}
svg {
  width: 17px;
  height: 17px;
  flex: none;
  vertical-align: middle;
}
button,
summary {
  cursor: pointer;
  color: inherit;
  font: inherit;
  min-width: 0;
  overflow-wrap: anywhere;
}
button {
  background: none;
  border: 0;
  border-radius: 6px;
  text-align: left;
  padding: 6px 10px;
}
button:hover,
summary:hover {
  background: #ffffff09;
  color: white;
}
:focus-visible {
  outline: 2px solid var(--blue);
  outline-offset: -2px;
}
.right {
  margin-left: auto;
}
.mono,
code,
time {
  font-family: var(--mono);
}
.muted,
small,
time {
  color: var(--muted);
}
small,
time {
  font-size: 12px;
}
.chip,
.seg {
  font-size: 12px;
  border: 1px solid var(--line);
  padding: 4px 9px;
  background: #1a2029;
  border-radius: 7px;
  gap: 7px;
}
.mint,
.plus {
  color: var(--mint);
}
.purple {
  color: var(--violet);
}
.blue {
  color: var(--blue);
}
.red,
.minus {
  color: var(--red);
}
.dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  display: inline-block;
  margin-right: 6px;
}
section,
.panel {
  border: 1px solid var(--line);
  background: var(--panel);
  border-radius: 12px;
  min-width: 0;
  overflow: hidden;
}
h2 {
  font-size: 15px;
  letter-spacing: -0.25px;
  margin: 0;
  font-weight: 600;
}
h2 svg {
  color: var(--muted);
}
.head {
  padding: 15px 19px;
}
.count {
  font: 12px var(--mono);
  color: var(--muted);
  background: #222833;
  border-radius: 5px;
  padding: 2px 6px;
}
.track {
  display: flex;
  overflow: auto;
  padding: 0 12px 14px;
  scroll-snap-type: x proximity;
}
.stop {
  position: relative;
  flex: 1 0 151px;
  display: block;
  padding: 10px 12px;
  scroll-snap-align: center;
  border: 1px solid transparent;
  border-radius: 9px;
  --tone: var(--blue);
}
.stop.selected {
  background: color-mix(in srgb, var(--tone) 9%, transparent);
  border-color: color-mix(in srgb, var(--tone) 46%, transparent);
}
.stop:before,
.stop:after {
  content: "";
  position: absolute;
  top: 29px;
  height: 2px;
  background: #3a4351;
  left: -1px;
  width: 20px;
}
.stop:after {
  left: 36px;
  width: calc(100% - 35px);
}
.stop:first-child:before,
.stop:last-child:after {
  display: none;
}
.marker {
  height: 40px;
  display: flex;
  align-items: center;
  gap: 9px;
  position: relative;
  z-index: 1;
  color: var(--tone);
}
.marker i {
  border: 2px solid;
  border-radius: 50%;
  width: 26px;
  height: 26px;
  background: var(--panel);
  display: grid;
  place-items: center;
  font: 600 15px var(--mono);
}
.selected i {
  box-shadow: 0 0 0 5px color-mix(in srgb, var(--tone) 13%, transparent);
}
.marker svg {
  width: 68px;
  height: 40px;
  background: var(--panel);
  border-radius: 7px;
}
.stop strong,
.stop small {
  display: block;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 185px;
}
.stop strong {
  font-size: 13px;
  font-weight: 600;
  margin: 6px 0 3px;
}
.stop b {
  color: var(--tone);
  font: 600 13px var(--mono);
  margin-right: 6px;
}
.grid {
  display: grid;
  grid-template-columns: clamp(260px, 23vw, 345px) minmax(0, 1fr);
  gap: 18px;
  align-items: start;
  margin: 18px 0;
}
summary {
  list-style: none;
  padding: 10px 15px;
}
summary::-webkit-details-marker {
  display: none;
}
summary:before {
  content: "";
  width: 6px;
  height: 6px;
  border-right: 1.5px solid;
  border-bottom: 1.5px solid;
  transform: rotate(-45deg);
  color: var(--muted);
  margin-right: 3px;
  flex: none;
}
details[open] > summary:before {
  transform: rotate(45deg);
}
.tree {
  padding: 0 9px 12px;
  max-height: 720px;
  overflow: auto;
}
.tree summary {
  font-weight: 500;
  padding: 9px;
  border-radius: 6px;
}
.entity {
  width: calc(100% - 14px);
  margin-left: 14px;
  font-size: 13px;
  padding: 7px 9px;
  color: #b5c0d0;
  gap: 8px;
}
.entity.selected,
.seg .selected,
.chip.selected {
  background: #293446;
  color: white;
}
.entity.selected {
  box-shadow: inset 2px 0 var(--blue);
}
.entity.live {
  color: var(--violet);
  background: #28223c;
  box-shadow: inset 2px 0 var(--violet);
}
.entity em {
  font: 12px var(--mono);
  color: var(--blue);
}
.entity small {
  font: 10px var(--mono);
  text-transform: uppercase;
}
.inspect {
  padding: 18px 20px;
  overflow-wrap: anywhere;
}
.inspect h2 {
  font-size: 18px;
}
.inspect .row + .row {
  margin-top: 13px;
}
.seg {
  padding: 3px;
  gap: 2px;
  background: #0e1218;
  width: fit-content;
  flex-wrap: wrap;
}
.seg button {
  padding: 5px 11px;
  color: var(--muted);
  font-weight: 500;
}
.seg .selected.variant {
  color: #dfd1ff;
  background: #3a2e55;
}
.file {
  border-block: 1px solid var(--line);
  background: #191e26;
  padding: 9px 18px;
  font-size: 13px;
}
.source {
  background: #0f1319;
  overflow: auto;
  max-height: 495px;
  padding: 13px 0;
  font: 13px/23px var(--mono);
  tab-size: 2;
}
.lines {
  width: max-content;
  min-width: 100%;
}
.line {
  display: flex;
  white-space: pre;
  padding-right: 20px;
}
.line:hover {
  box-shadow: inset 0 0 0 99px #ffffff05;
}
.num,
.sign {
  color: #707e93;
  text-align: right;
  width: 4ch;
  flex: none;
  user-select: none;
}
.sign {
  width: 4ch;
  text-align: center;
}
.add {
  background: #15342c;
}
.del {
  background: #3d212a;
}
.add .sign,
.add .num {
  color: var(--mint);
}
.del .sign,
.del .num {
  color: var(--red);
}
.kw {
  color: #c4a5ff;
}
.lit {
  color: #eac08e;
}
.fn {
  color: #85c5ff;
}
.type {
  color: #70d7c5;
}
.links,
.meta,
.audit {
  border-top: 1px solid var(--line);
  padding: 14px 19px;
  overflow-wrap: anywhere;
}
.links .row + .row {
  margin-top: 9px;
}
.links small {
  min-width: 86px;
}
.meta {
  padding: 0;
}
.meta .body,
.audit .body {
  padding: 0 20px 16px;
  line-height: 1.9;
  font-size: 13px;
}
.audit {
  padding: 0;
}
.audit summary {
  flex-wrap: wrap;
}
.audit pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-size: 12px;
}
.empty {
  padding: 24px;
  color: var(--muted);
}
.releases {
  margin-bottom: 18px;
  padding: 15px 18px 17px;
}
.releases h2 { margin-bottom: 12px }
.rail, .previews {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px 28px;
}
.release, .preview {
  position: relative;
  padding: 12px 14px;
  border: 1px solid var(--line);
  border-radius: 9px;
  background: #10141a;
  overflow-wrap: anywhere;
}
.release + .release:before {
  content: "\u2192";
  position: absolute;
  left: -29px;
  top: calc(50% - 13px);
  width: 28px;
  text-align: center;
  color: var(--muted);
  font-size: 17px;
}
.release small, .preview small { display: block; margin: 3px 0 10px }
.previews { margin-top: 10px }
.preview {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 0;
  font-size: 13px;
}
.preview:hover { border-color: #536176 }
.preview.selected {
  background: #162234;
  border-color: #588ac8;
}
.preview .row, .release .row { gap: 6px }
.preview .chip, .release .chip { padding: 2px 6px; font-size: 11px }
.pill {
  border-radius: 20px;
  padding: 2px 8px;
  background: color-mix(in srgb, currentColor 10%, transparent);
  font: 500 12px/1.5 "Segoe UI", sans-serif;
}
.amber { color: #f2bd67 }
.gates {
  display: flex;
  flex-wrap: wrap;
  gap: 5px 12px;
  font-size: 12px;
  margin-top: auto;
  padding-top: 11px;
}
.gates .dot { width: 6px; height: 6px; margin-right: 4px }
.releases .subhead { margin: 16px 0 0 }
#notice:not(:empty) { padding: 10px 14px; font-size: 13px; overflow-wrap: anywhere }
button:disabled { opacity: .55; cursor: default }
#viewer { scroll-margin-top: 14px }
@media (max-width: 1080px) {
  .releases { padding: 12px }
  .release, .preview { padding: 10px }
  .preview .pill { margin-left: 0 }
  .preview strong { width: 100% }
  .gates { display: grid; grid-template-columns: auto auto; gap: 4px }
}
@media (max-width: 700px) {
  .rail, .previews { grid-template-columns: 1fr }
  .rail { gap: 24px }
  .release + .release:before { left: calc(50% - 14px); top: -26px; transform: rotate(90deg) }
  .preview strong { width: auto }
  .gates { display: flex; gap: 5px 10px }
}
@media (max-width: 1020px) {
  .grid {
    grid-template-columns: 225px minmax(0, 1fr);
    gap: 12px;
  }
  .bar {
    gap: 10px;
  }
  .inspect {
    padding: 14px;
  }
  .entity {
    margin-left: 4px;
    width: calc(100% - 4px);
  }
  .source {
    font-size: 12px;
  }
  .bar .right {
    margin-left: 0;
  }
}
@media (max-width: 727px) {
  .grid {
    display: flex;
    flex-direction: column-reverse;
  }
  .grid > section {
    width: 100%;
  }
  .bar {
    font-size: 11px;
  }
  .tree {
    max-height: 370px;
  }
  .stop {
    flex-basis: 155px;
  }
}
</style></head>
<body><header><div class="bar"><strong class="brand"><svg viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="3.8" stroke-linecap="round"><path d="M6 5v22M7 17L23 5M13 13l12 14"/><circle cx="24" cy="5" r="2"/><circle cx="25" cy="27" r="2"/></svg>ket</strong>
<div class="row" id="stats"></div><div id="health" class="row right"></div><span id="connection"></span></div></header>
<main>
<section class="releases" id="releases" hidden>
<h2>Environments</h2><div class="rail" id="rail"></div>
<h2 class="subhead" id="previewTitle"></h2><div class="previews" id="previews"></div>
<div id="notice" role="status"></div></section>
<section><div class="row head"><h2 id="heading"></h2><span class="count" id="steps"></span><div class="row right" id="nav"></div></div><div class="track" id="track"></div></section>
<div class="grid"><section><div class="row head"><h2 id="explorer"></h2><span class="count right" id="total"></span></div><div class="tree" id="tree"></div></section>
<section id="inspector" aria-label="Source inspector"><div id="viewer"></div></section></div>
<details class="panel"><summary class="head" id="auditTitle"></summary><div id="audit"></div></details></main>
<script>
const EMBEDDED = ${embedded};

const $ = (id) => document.getElementById(id);
const esc = (value) =>
  String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
const icons = {
  rail: "M3 12h5m8 0h5M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0",
  tree: "M4 4h6v6H4zM14 14h6v6h-6zM7 10v7h7M14 4h6v6h-6z",
  file: "M5 3h9l5 5v13H5zM14 3v6h5M8 13h8M8 17h5",
  folder: "M3 6h7l2 2h9v12H3z",
  shield: "M12 2l9 4v5c0 5-4 9-9 11-5-2-9-6-9-11V6zM8 12l3 3 5-6",
  clock: "M12 7v5l3 2M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0",
  back: "M15 5l-7 7 7 7",
  next: "M9 5l7 7-7 7",
};
const icon = (name) =>
  '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="' +
  icons[name] +
  '"/></svg>';
const fork =
  '<svg viewBox="0 0 68 40" fill="none" stroke="currentColor" stroke-width="2"><path d="M0 20h12c13 0 11-11 24-11h12M12 20c13 0 11 11 24 11h12"/><g fill="currentColor" stroke="none" font-family="monospace" font-size="14"><circle cx="12" cy="20" r="4"/><text x="52" y="14">A</text><text x="52" y="36">B</text></g></svg>';
const parallel =
  '<svg viewBox="0 0 68 40" fill="none" stroke="currentColor" stroke-width="2"><path d="M0 20h6c10 0 9-10 18-10h20c9 0 8 10 18 10h6M6 20c10 0 9 10 18 10h20c9 0 8-10 18-10"/><circle cx="34" cy="10" r="4"/><circle cx="34" cy="30" r="4"/></svg>';
const button = (action, value, label, cls = "", selected = false) =>
  "<button data-" +
  action +
  '="' +
  esc(value) +
  '" class="' +
  cls +
  (selected ? " selected" : "") +
  '">' +
  label +
  "</button>";
const stamp = (date) => '<time title="' + esc(date) + '">' + esc(date?.slice(11, 19)) + " UTC</time>";
let state,
  steps = [],
  nodes,
  active,
  stepId,
  entityId,
  changeIndex = 0,
  variant = 0,
  full = false;
const labels = {
  seed: "Seed",
  collapsed: "Edit",
  resolved: "Resolved",
  decoherence: "Excision",
  loop2_settled: "Settled",
  superposition: "Superposition",
  security_rejected: "Rejected",
};
function stepTitle(t) {
  return t.kind === "collapsed" && t.changes.some((c) => c.opKind === "RenameSymbol")
    ? "Rename"
    : labels[t.kind];
}
let previewSlug = EMBEDDED?.selectedPreview, busy = false, es;
function previewStatus(p) {
  const [color, label] = {
    ready: ["mint", "Ready"],
    needs_approval: ["amber", "Needs approval"],
    superposition: ["purple", "A \u2295 B"],
    causal_conflict: ["red", "Causal conflict"],
    failed: ["red", "Failed"],
    promoted: ["mint", "Promoted \u2192 " + p.promotedTo],
  }[p.status];
  return '<span class="pill right ' + color + '">' + esc(label) + '</span>';
}
function renderReleases() {
  const envs = state.environments || [], previews = state.previews || [];
  $("releases").hidden = !envs.length && !previews.length;
  $("rail").innerHTML = envs.map((env, i) => {
    const next = envs[i + 1];
    const delta = next && env.patchIds.some(id => !next.patchIds.includes(id));
    const action = !EMBEDDED && next
      ? '<button class="chip right blue" data-release="' + esc(env.name) + '" aria-label="Promote to ' +
        esc(next.name) + '"' + (busy || !delta ? " disabled" : "") + '>Promote \u2192</button>' : "";
    return '<div class="release"><div class="row"><strong class="mono"><i class="dot mint"></i>' +
      esc(env.frontierLabel) + '</strong><span class="count">' + env.patchCount +
      (env.patchCount === 1 ? ' patch' : ' patches') + '</span>' + action +
      '</div><small>' + esc(env.url) + '</small><div class="row">' +
      (env.gatesPassed.some(g => g.startsWith("hotfix:")) ? '<span class="chip amber">Hotfix</span>' : '') +
      env.gatesPassed.map(g => '<span class="chip mint" title="' + esc(g) + '">\u2713 ' +
        esc(g.split(":").at(-1)) + '</span>').join("") + '</div></div>';
  }).join("");
  $("previewTitle").innerHTML = icon("tree") + ' Preview environments <span class="count">' + previews.length + '</span>';
  $("previews").innerHTML = previews.map(p => {
    const gates = [["Algebra", p.gates.algebraClean], ["tsc", p.gates.typecheckOk],
      ["Witnesses", p.gates.witnessesOk], ["Approval", p.gates.humanApproved]];
    return button("preview", p.slug,
      '<span class="row"><strong class="mono">preview:' + esc(p.slug) + '</strong>' + previewStatus(p) +
      '</span><small>' + esc(p.url.replace(/^https?:\/\//, "")) + '</small>' +
      '<span class="row"><span class="chip mono muted">base ' + esc(p.baseFrontierAtBuild) + '</span>' +
      (p.autoRefreshCount ? '<span class="chip blue">auto-rebased \u00d7' + p.autoRefreshCount + '</span>' : '') +
      (p.patchIds.length > 1 ? '<span class="chip purple">' + p.patchIds.length + ' patches</span>' : '') +
      '</span><span class="gates muted">' + gates.map(([name, passed], i) => {
        const pending = i === 3 || (i > 0 && !p.gates.algebraClean);
        const result = passed ? "Passed" : pending ? "Pending" : "Failed";
        return '<span title="' + result + '"><i class="dot ' + (passed ? "mint" : pending ? "amber" : "red") +
          '"></i>' + name + '</span>';
      }).join("") + '</span>', "preview", previewSlug === p.slug);
  }).join("") || '<small>No previews yet</small>';
}
function previewInfo(p) {
  const eligible = !EMBEDDED && (p.status === "ready" || p.status === "needs_approval");
  const approve = !p.gates.humanApproved;
  const control = eligible ? '<button class="chip blue" data-' + (approve ? 'approve' : 'promote') +
    '="' + esc(p.slug) + '"' + (busy ? ' disabled' : '') + '>' +
    (approve ? 'Approve' : 'Promote \u2192 prod') + '</button>' : '';
  return '<div class="row"><strong class="mono blue">preview:' + esc(p.slug) +
    '</strong><small>vs ' + esc(p.baseFrontierAtBuild) + ' \u00b7 ' + esc(p.author) + '</small>' +
    previewStatus(p) + control + '</div>' +
    (p.changes.length ? '' : '<div class="row muted">No changes against this base</div>') +
    p.typeErrors.map(error => '<div class="red">' + esc(error) + '</div>').join("") +
    '<div class="row">' + p.witnessResults.map(w =>
      '<span class="chip ' + (w.passed ? 'mint' : 'red') + '" title="' + esc(w.description) + '">' +
      (w.passed ? '\u2713 ' : '\u2717 ') + esc(w.witnessId) + (w.error ? ' \u00b7 ' + esc(w.error) : '') + '</span>'
    ).join("") + '</div>';
}
async function act(d) {
  if (busy || EMBEDDED) return;
  const tool = d.approve ? "ket_preview_approve" : "ket_promote";
  const args = d.approve ? {slug: d.approve} : d.promote ? {previewSlug: d.promote, toEnv: "prod"} :
    {fromEnv: d.release, toEnv: d.release === "dev" ? "staging" : "prod"};
  busy = true;
  render();
  const notice = $("notice");
  (d.release ? $("releases") : $("inspector")).prepend(notice);
  notice.className = "muted";
  notice.textContent = "Updating\u2026";
  try {
    const res = await fetch("/api/action", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({tool, args})
    });
    const result = await res.json();
    if (!res.ok || !result.ok) throw Error(result.message || result.error || "Action failed");
    notice.className = "mint";
    notice.textContent = d.approve ? "Approved " + d.approve : "Promoted " + (d.promote || d.release) + " \u2192 " + args.toEnv;
  } catch (error) {
    notice.className = "red";
    notice.textContent = error.message;
  } finally {
    await refresh();
    busy = false;
    render();
  }
}
function selectStep(i) {
  const t = steps[i];
  if (!t) return;
  previewSlug = null;
  stepId = t.id;
  entityId = null;
  changeIndex = variant = 0;
  full = false;
  render();
}
function render() {
  renderReleases();
  const preview = state.previews?.find(p => p.slug === previewSlug);
  const t = preview || steps.find((s) => s.id === stepId);
  if (preview && !preview.changes[changeIndex]) changeIndex = 0;
  const change = t?.changes[changeIndex];
  const focus = entityId || change?.nodeId;
  const sp = t?.comparison || (entityId && active.get(entityId));
  const n = nodes.get(focus);
  $("stats").innerHTML =
    '<span class="chip">Tentative <b class="mono blue">' +
    esc(state.frontier) +
    '</b> · Settled <b class="mono mint">' +
    esc(state.settledFrontier) +
    "</b></span>" +
    (active.size
      ? button(
          "branch",
          "",
          "⊕ " + active.size + " superposition" + (active.size === 1 ? "" : "s"),
          "chip purple",
        )
      : '<span class="chip">⊕ 0 superpositions</span>');
  const ok = state.logIntegrity.ok;
  $("health").innerHTML =
    '<span class="' +
    (ok ? "mint" : "red") +
    '">' +
    icon("shield") +
    " CNSA 2.0 · " +
    (ok ? "ML-DSA-87 + SHA-512" : "Audit failed") +
    '</span><span class="mono">warm tsc ' +
    esc(state.warmTypecheckMs) +
    " ms</span>";
  $("heading").innerHTML = icon("rail") + " Frontier timeline";
  $("steps").textContent = steps.length;
  const pos = steps.indexOf(t);
  $("nav").innerHTML =
    button("step", Math.max(0, pos - 1), icon("back"), "chip") +
    button("step", Math.min(steps.length - 1, pos + 1), icon("next"), "chip") +
    button("step", steps.length - 1, "Latest", "chip");
  $("nav").children[0].ariaLabel = "Previous change";
  $("nav").children[1].ariaLabel = "Next change";
  const counts = new Map();
  for (const s of steps)
    if (s.kind === "collapsed") counts.set(s.frontier, (counts.get(s.frontier) || 0) + 1);
  const removed = new Set(steps.filter((s) => s.kind === "decoherence").map((s) => s.patchId));
  $("track").innerHTML = steps
    .map((s, i) => {
      const cut = s.kind === "collapsed" && removed.has(s.patchId);
      const concurrent = s.kind === "collapsed" && counts.get(s.frontier) > 1;
      const [tone, glyph] = {
        seed: ["muted", "•"],
        loop2_settled: ["mint", "✓"],
        resolved: ["mint", "✓"],
        decoherence: ["red", "×"],
        security_rejected: ["red", "!"],
        superposition: ["violet", "⊕"],
      }[s.kind] || [cut ? "red" : "blue", "+"];
      const title = "<b>" + esc(s.frontier) + "</b>" + stepTitle(s);
      return (
        '<button data-step="' +
        i +
        '" class="stop ' +
        (t === s ? "selected" : "") +
        '" style="--tone:var(--' +
        tone +
        ')" title="' +
        esc(s.intent) +
        '"><span class="marker">' +
        (s.comparison ? fork : concurrent ? parallel : "<i>" + glyph + "</i>") +
        "</span><strong>" +
        (cut ? "<s>" + title + "</s>" : title) +
        "</strong><small>" +
        esc(
          s.kind === "decoherence" ? "Loop 2 · rollback" : s.comparison ? s.changes[0].nodeName : s.author,
        ) +
        "</small></button>"
      );
    })
    .join("");
  const current = $("track").querySelector(".selected");
  if (current)
    $("track").scrollLeft +=
      current.getBoundingClientRect().left -
      $("track").getBoundingClientRect().left -
      ($("track").clientWidth - current.offsetWidth) / 2;
  $("explorer").innerHTML = icon("tree") + " Entities";
  $("total").textContent = nodes.size;
  const groups = Map.groupBy(state.nodes, (n) => n.module);
  const closed = new Set([...$("tree").querySelectorAll("details:not([open])")].map((d) => d.dataset.module));
  $("tree").innerHTML = [...groups]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(
      ([mod, list]) =>
        '<details data-module="' +
        esc(mod) +
        '" ' +
        (!closed.has(mod) || mod === n?.module ? "open" : "") +
        "><summary>" +
        icon("folder") +
        esc(mod) +
        '<small class="right">' +
        list.length +
        "</small></summary>" +
        list
          .map((x) =>
            button(
              "node",
              x.id,
              "<em>" +
                esc({ function: "ƒ", type: "T", interface: "I", const: "C" }[x.kind] || x.kind) +
                "</em><span>" +
                esc(x.name) +
                "</span>" +
                (active.has(x.id) ? "⊕" : "") +
                (x.previousNames?.length ? '<span class="mint" title="Renamed">↻</span>' : "") +
                '<small class="right">' +
                esc(x.language) +
                "</small>",
              "entity" + (active.has(x.id) ? " live" : ""),
              x.id === focus,
            ),
          )
          .join("") +
        "</details>",
    )
    .join("");
  inspect(t, n, change, sp, preview);
}
function relations(n) {
  if (!n) return "";
  const groups = new Map();
  function link(label, id) {
    if (!groups.has(label)) groups.set(label, new Set());
    groups.get(label).add(id);
  }
  for (const e of n.edges)
    link(
      (e.kind === "calls" ? "Calls" : e.kind === "uses_type" ? "Uses type" : e.kind.replaceAll("_", " ")) +
        " →",
      e.to,
    );
  for (const x of state.nodes)
    for (const e of x.edges)
      if (e.to === n.id)
        link(
          e.kind === "calls"
            ? "Called by ←"
            : e.kind === "uses_type"
              ? "Used by ←"
              : "← " + e.kind.replaceAll("_", " "),
          x.id,
        );
  return groups.size
    ? '<div class="links">' +
        [...groups]
          .map(
            ([label, ids]) =>
              '<div class="row"><small>' +
              esc(label) +
              "</small>" +
              [...ids]
                .map((id) =>
                  nodes.has(id)
                    ? button("node", id, esc(nodes.get(id).name), "chip mono blue")
                    : '<span class="chip">' + esc(id) + "</span>",
                )
                .join("") +
              "</div>",
          )
          .join("") +
        "</div>"
    : "";
}

// Longest common subsequence retains repeated lines and whitespace. Bound memory on large bodies.
function diff(a, b) {
  const left = a === undefined ? [] : a.split(/\r?\n/),
    right = b === undefined ? [] : b.split(/\r?\n/);
  const m = left.length,
    n = right.length,
    rows = [];
  let i = 0,
    j = 0;
  function take(op) {
    const text = op === "-" ? left[i] : right[j];
    rows.push([op, op === "+" ? "" : ++i, op === "-" ? "" : ++j, text]);
  }
  while (i < m && j < n && left[i] === right[j]) take(" ");
  let end = m,
    last = n;
  while (end > i && last > j && left[end - 1] === right[last - 1]) {
    end--;
    last--;
  }
  const width = last - j + 1,
    start = i,
    offset = j;
  const lcs = (end - i + 1) * width <= 4000000 ? new Uint32Array((end - i + 1) * width) : null;
  const at = (x, y) => (x - start) * width + y - offset;
  if (lcs)
    for (let x = end - 1; x >= i; x--)
      for (let y = last - 1; y >= j; y--)
        lcs[at(x, y)] =
          left[x] === right[y] ? 1 + lcs[at(x + 1, y + 1)] : Math.max(lcs[at(x + 1, y)], lcs[at(x, y + 1)]);
  while (i < end || j < last) {
    if (i < end && j < last && left[i] === right[j]) take(" ");
    else if (j === last || (i < end && (!lcs || lcs[at(i + 1, j)] >= lcs[at(i, j + 1)]))) take("-");
    else take("+");
  }
  while (i < m) take(" ");
  return rows;
}
function highlight(line) {
  const pattern =
    /(\/\/.*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60|\b(?:export|interface|type|class|function|if|else|const|let|for|of|return|throw|new|def|import|from|true|false|null)\b|\b[A-Za-z_]\w*(?=\()|\b(?:[A-Z]\w*|string|number|boolean)\b|\b\d+(?:\.\d+)?\b)/g;
  return line
    .split(pattern)
    .map((part, i) => {
      if (i % 2 === 0) return esc(part);
      const cls = part.startsWith("//")
        ? "muted"
        : /^["'\x60\d]/.test(part)
          ? "lit"
          : /^[A-Z]|^(string|number|boolean)$/.test(part)
            ? "type"
            : line.includes(part + "(")
              ? "fn"
              : "kw";
      return '<span class="' + cls + '">' + esc(part) + "</span>";
    })
    .join("");
}

function inspect(t, n, c, sp, preview) {
  const v = sp?.variants[variant];
  const historical =
    t || [...steps].reverse().find((s) => s.nodeIds.includes(n?.id) && s.kind !== "superposition");
  const historyChange = historical?.changes.find((x) => x.nodeId === n?.id);
  const title = c?.nodeName ?? preview?.slug ?? n?.name ?? (t ? stepTitle(t) : "No selection");
  const id = c?.nodeId ?? n?.id;
  const signature = v?.signatureShort ?? historical?.signatureShort;
  const details =
    '<details class="meta"><summary>Provenance &amp; verification</summary><div class="body">' +
    (id ? '<div class="mono">' + esc(id) + " · " + esc(n?.kind) + "</div>" : "") +
    (n?.previousNames?.length
      ? "<div>Renamed · " + esc([...n.previousNames, n.name].join(" → ")) + "</div>"
      : "") +
    (v ? "<div>Proposal · " + esc(v.patchId) + " from " + esc(v.baseFrontier) + "</div>" : "") +
    (preview ? "<div>Preview patches \u00b7 " + esc(preview.patchIds.join(", ")) + "</div>" +
      (preview.approvedBy ? "<div>Approved by " + esc(preview.approvedBy) + "</div>" : "") : "") +
    (historical?.patchId ? "<div>Patch · " + esc(historical.patchId) + "</div>" : "") +
    (historical?.parents?.length ? "<div>Parents · " + esc(historical.parents.join(", ")) + "</div>" : "") +
    (signature ? "<div>ML-DSA-87 · <code>" + esc(signature) + "…</code></div>" : "") +
    (historical?.entryHash ? "<div>SHA-512 · <code>" + esc(historical.entryHash) + "</code></div>" : "") +
    "<div>" +
    esc(state.logIntegrity.checkedEntries) +
    " log entries checked · " +
    (state.logIntegrity.ok ? "Integrity verified" : esc(state.logIntegrity.errors?.join(" · "))) +
    "</div></div></details>";
  const variants = sp
    ? '<div class="row"><div class="seg">' +
      button("variant", -1, "Base", "", variant === -1) +
      sp.variants
        .map((x, i) =>
          button(
            "variant",
            i,
            "Variant " + String.fromCharCode(65 + i) + " · " + esc(x.author),
            "variant",
            i === variant,
          ),
        )
        .join("") +
      "</div></div>"
    : "";
  const choices =
    !sp && t?.changes.length > 1
      ? '<div class="row">' +
        t.changes
          .map((x, i) => button("change", i, esc(x.nodeName), "chip mono", i === changeIndex))
          .join("") +
        "</div>"
      : "";
  const witnesses = v ? v.witnesses.map((w) => w.id) : sp ? [] : historical?.witnessIds || [];
  const caption = sp ? (v?.intent ?? "Common base") : (t?.intent ?? n?.signature);
  const intro =
    '<div class="inspect"><div class="row"><h2 class="mono">' +
    esc(title) +
    "</h2>" +
    (sp
      ? '<span class="chip purple">A ⊕ B</span>'
      : t && !preview
        ? '<span class="chip">' + esc(t.frontier) + " · " + stepTitle(t) + "</span>"
        : "") +
    '<span class="right">' +
    (preview ? stamp(preview.refreshedAt) : t ? stamp(t.timestamp) : "") +
    "</span></div>" +
    variants +
    choices +
    (preview ? previewInfo(preview) :
    '<div class="row"><span class="muted">' +
    esc(caption) +
    "</span>" +
    witnesses.map((w) => '<span class="chip mint">◇ ' + esc(w) + "</span>").join("") +
    "</div>") + "</div>";
  if (!id) {
    $("viewer").innerHTML = intro + details;
    return;
  }
  const before = sp ? sp.baseCode : (c ?? historyChange)?.beforeCode;
  const after = sp ? (v?.code ?? sp.baseCode) : c ? c.afterCode : n?.code;
  const rows = diff(before, after);
  const added = rows.filter((r) => r[0] === "+").length,
    deleted = rows.filter((r) => r[0] === "-").length;
  const showFull = full || (!added && !deleted);
  const display = showFull ? diff(after ?? before, after ?? before) : rows;
  const code = display
    .map(
      ([op, old, no, text]) =>
        '<div class="line ' +
        (op === "+" ? "add" : op === "-" ? "del" : "") +
        '">' +
        (showFull ? "" : '<span class="num">' + old + "</span>") +
        '<span class="num">' +
        no +
        '</span><span class="sign">' +
        op +
        '</span><span class="code-text">' +
        highlight(text) +
        "</span></div>",
    )
    .join("");
  $("viewer").innerHTML =
    intro +
    '<div class="row file">' +
    icon("file") +
    '<span class="mono">' +
    esc(c?.module ?? n?.module) +
    "." +
    esc(n?.language ?? "ts") +
    "</span>" +
    (added || deleted
      ? '<span class="plus mono">+' +
        added +
        '</span><span class="minus mono">−' +
        deleted +
        '</span><div class="seg right">' +
        button("mode", "diff", "Diff", "", !showFull) +
        button("mode", "full", after === undefined ? "Deleted source" : "Full source", "", showFull) +
        "</div>"
      : "<small>Full source</small>") +
    '</div><div class="source"><div class="lines">' +
    code +
    "</div></div>" +
    relations(n) +
    details;
  const firstIdx = rows.findIndex((r) => r[0] !== " ");
  if (firstIdx > 12) {
    const first = document.querySelector(".add,.del");
    if (first) first.parentElement.parentElement.scrollTop = (firstIdx - 4) * 23;
  }
}
function audit() {
  $("auditTitle").innerHTML =
    icon("clock") + ' Activity &amp; audit log <span class="count">' + state.events.length + "</span>";
  $("audit").innerHTML =
    state.events
      .slice()
      .reverse()
      .map((ev, i) => {
        const d = ev.data;
        const info = [
          d.actorId || d.author,
          d.nodeId || d.culpritNodeId,
          d.patchId || d.excisedPatchId || d.patchIds?.join(", "),
          d.reason,
          d.inputsTested != null ? d.inputsTested + " inputs checked" : null,
          d.variants?.join(" + "),
          d.error,
        ].filter(Boolean);
        return (
          '<details class="audit"><summary>' +
          stamp(ev.timestamp) +
          " <strong>" +
          esc(ev.kind.replaceAll("_", " ")) +
          '</strong> <span class="muted">' +
          esc(d.newFrontier || d.frontier) +
          '</span></summary><div class="body">' +
          esc(info.join(" · ")) +
          '<details><summary>Inspect JSON</summary><pre data-json="' +
          i +
          '"></pre></details></div></details>'
        );
      })
      .join("") || '<div class="empty">No activity recorded.</div>';
}
document.addEventListener(
  "toggle",
  (e) => {
    const pre = e.target.querySelector("pre[data-json]");
    if (pre && pre.parentElement === e.target && e.target.open)
      pre.textContent = JSON.stringify(state.events.at(-1 - Number(pre.dataset.json)), null, 2);
  },
  true,
);
document.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset;
  if (d.approve || d.promote || d.release) return act(d);
  if ("preview" in d) {
    previewSlug = d.preview;
    stepId = entityId = null;
    variant = changeIndex = 0;
    full = false;
    render();
    $("inspector").scrollIntoView({block: "nearest"});
    return;
  }
  if ("step" in d) return selectStep(+d.step);
  if ("node" in d) {
    stepId = null;
    previewSlug = null;
    entityId = d.node;
    variant = changeIndex = 0;
    full = !active.has(entityId);
  }
  if ("branch" in d) {
    const ids = [...active.keys()];
    const next =
      ids[(ids.indexOf(entityId ?? steps.find((s) => s.id === stepId)?.comparison?.nodeId) + 1) % ids.length];
    const i = steps.findLastIndex((s) => s.comparison?.nodeId === next);
    if (i >= 0) return selectStep(i);
  }
  if ("variant" in d) {
    variant = +d.variant;
    full = false;
  }
  if ("mode" in d) full = d.mode === "full";
  if ("change" in d) {
    changeIndex = +d.change;
    full = false;
  }
  render();
  if (("node" in d || "change" in d) && $("viewer").getBoundingClientRect().top < 0)
    $("viewer").scrollIntoView();
});
function update(data) {
  const follow = !entityId && (!stepId || stepId === steps.at(-1)?.id);
  state = data;
  nodes = new Map(state.nodes.map((n) => [n.id, n]));
  active = new Map(state.superpositions.map((s) => [s.nodeId, s]));
  steps = state.timeline || [];
  audit();
  if (state.previews?.some(p => p.slug === previewSlug)) return render();
  previewSlug = null;
  if (follow || (!nodes.has(entityId) && !steps.some((s) => s.id === stepId))) {
    if (steps.length) return selectStep(steps.length - 1);
    entityId = state.nodes[0]?.id;
    full = true;
  }
  render();
}
function status(label, cls = "muted") {
  $("connection").innerHTML = '<span class="' + cls + '"><i class="dot"></i>' + label + "</span>";
}
let request = 0;
async function refresh() {
  const id = ++request;
  try {
    const response = await fetch("/api/graph");
    if (!response.ok) throw Error();
    const data = await response.json();
    if (id === request) {
      update(data);
      if (es.readyState === 1) status("Live", "mint");
    }
  } catch {
    if (id === request) {
      status("Refresh failed", "red");
      setTimeout(() => {
        if (id === request) refresh();
      }, 4000);
    }
  }
}
if (EMBEDDED) {
  status("Snapshot");
  update(EMBEDDED);
} else {
  status("Connecting");
  refresh();
  es = new EventSource("/events");
  es.onmessage = refresh;
  es.onopen = () => {
    status("Live", "mint");
    refresh();
  };
  es.onerror = () => status("Reconnecting", "red");
}
</script></body></html>`;
}
