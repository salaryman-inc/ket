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
