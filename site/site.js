const choices = document.querySelector("#choices");
const changes = document.querySelector("#changes");

function show(state, lines, result, actions) {
  document.querySelector("#state").textContent = state;
  document.querySelector("#result").textContent = result;
  changes.replaceChildren();
  for (const line of lines) {
    const row = document.createElement("div");
    row.textContent = line;
    changes.append(row);
  }
  const retainFocus = choices.contains(document.activeElement);
  choices.replaceChildren();
  for (const [label, action] of Object.entries(actions)) {
    const button = document.createElement("button");
    button.textContent = label;
    button.onclick = action;
    choices.append(button);
  }
  if (retainFocus) choices.firstChild.focus({ preventScroll: true });
}

function payment(name, limit) {
  const guard = limit ? "  if (n > " + limit + ") return false;\n" : "";
  return "function " + name + "(n: number) {\n" + guard + "  return charge(n);\n}";
}
function start() {
  show(
    "Original",
    [payment("pay")],
    "Agent A wants to rename pay. Agent B wants to cap payments at $500.",
    {
      "Combine edits →": combine,
    },
  );
}
function combine() {
  show(
    "Combined",
    [payment("authorize", 500)],
    "The rename and the limit both land. Next, each agent proposes a different limit.",
    {
      "Compare limits →": conflict,
      Reset: start,
    },
  );
}
function conflict() {
  show(
    "Superposition",
    ["A   if (n > 750) return false;", "B   if (n > 900) return false;"],
    "Both edits replace the same logic. Which limit should the team keep?",
    {
      "A · $750": () => resolve(750),
      "B · $900": () => resolve(900),
      Reset: start,
    },
  );
}
function resolve(limit) {
  show(
    "Resolved",
    [payment("authorize", limit)],
    "You chose $" +
      limit +
      ". In a workspace, ket resolve signs the resolution. Run ket sync to update your files.",
    {
      "Replay example": start,
    },
  );
}
start();

for (const block of document.querySelectorAll("pre")) {
  const button = document.createElement("button");
  button.className = "copy";
  button.textContent = "Copy";
  button.onclick = async () => {
    const code = block.querySelector("code");
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(code);
      button.textContent = "Selected";
    }
    setTimeout(() => (button.textContent = "Copy"), 1800);
  };
  block.append(button);
}

// Illustrative traces only. No signing keys, daemon or project commands are used.
const scenarios = {
  verification: [
    [
      ["Reject $501 on base", "Fails", "expected"],
      ["Reject $501 with fix", "Passes", "ok"],
      ["Integration probe", "Passes", "ok"],
      "Settled. The test reproduced the bug, the fix corrected it and the background check passed.",
    ],
    [
      ["Accept $100 on base", "Passes", "bad"],
      ["Accept $100 with fix", "Passes", "ok"],
      ["Integration probe", "Skipped", "off"],
      "Blocked. Both versions accept $100. This test tells us nothing about the $500 limit.",
    ],
    [
      ["Red-to-green check", "Passes", "ok"],
      ["Payment fix", "Tentative", "expected"],
      ["Integration probe", "Failed", "bad"],
      "Rolled back. A nonzero exit removes the fix. ket replays unrelated work and drops later tentative changes only if they can’t replay.",
    ],
    [
      ["Red-to-green check", "Passes", "ok"],
      ["Payment fix", "Tentative", "expected"],
      ["Integration probe", "Timed out", "expected"],
      "Still tentative. A timeout or missing executable leaves the result unknown. ket retries when the workspace next opens with trusted runners.",
    ],
  ],
  permissions: [
    [
      ["Pricing agent", "Signed", "ok"],
      ["Edit pricing", "In scope", "ok"],
      ["New database access", "None", "ok"],
      "Authorized. The rounding fix can proceed to verification without a second signature.",
    ],
    [
      ["Edit pricing", "In scope", "ok"],
      ["Add database write", "Review", "expected"],
      ["Author co-signs", "Denied", "bad"],
      "Blocked. Even an agent that can review other patches cannot approve its own escalation.",
    ],
    [
      ["Edit pricing", "In scope", "ok"],
      ["Add database write", "Review", "expected"],
      ["Database reviewer", "Co-signed", "ok"],
      "Authorized. A different signer with canApproveEffects and scope over pricing approves this change. The agent’s standing permissions stay the same.",
    ],
    [
      ["Pricing agent", "Signed", "ok"],
      ["Edit login in auth", "Denied", "bad"],
      ["Reviewer approval", "Insufficient", "off"],
      "Blocked. The author can only edit pricing. A second signature cannot grant access to the auth module.",
    ],
  ],
  recovery: [
    [
      ["A · Change fee()", "Landed", "ok"],
      ["B · Use fee() in total()", "Landed", "ok"],
      ["C · Fix receipt typo", "Landed", "ok"],
      "Agent A’s key is compromised. B built on A’s fee calculation. C edited independent text.",
    ],
    [
      ["A · Change fee()", "Compromised", "bad"],
      ["B · Use fee() in total()", "Depends on A", "expected"],
      ["C · Fix receipt typo", "Independent", "ok"],
      "The patch history connects B to A through a recorded read of fee(). C has no dependency on either patch.",
    ],
    [
      ["A · Change fee()", "Removed", "bad"],
      ["B · Use fee() in total()", "Removed", "bad"],
      ["C · Fix receipt typo", "Replayed", "ok"],
      "The original fee calculation returns. B’s dependent change is gone, and the receipt still has C’s correction.",
    ],
  ],
};

for (const panel of document.querySelectorAll(".experiment")) {
  const buttons = panel.querySelectorAll("button");
  const trace = panel.querySelector(".trace");
  function select(index) {
    buttons.forEach((button, i) => button.setAttribute("aria-pressed", String(i === index)));
    const example = scenarios[panel.id][index];
    const rows = example.slice(0, -1).map(([label, status, tone]) => {
      const row = document.createElement("div");
      row.className = tone;
      const value = document.createElement("strong");
      value.textContent = status;
      row.append(label, value);
      return row;
    });
    const outcome = document.createElement("p");
    outcome.textContent = example.at(-1);
    trace.replaceChildren(...rows, outcome);
  }
  buttons.forEach((button, index) => button.addEventListener("click", () => select(index)));
  select(0);
}
