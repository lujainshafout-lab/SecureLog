// Runs the three tools on the tools page.
const byId = (id) => document.getElementById(id);
const lang = document.documentElement.lang;

function say(id, text, kind = "") {
  byId(id).textContent = text;
  byId(id).className = "message " + kind;
}

async function call(path, options) {
  let reply;
  try {
    reply = await fetch(path + "?lang=" + lang, options);
  } catch {
    throw new Error(byId("offline").textContent);
  }
  const result = await reply.json();
  if (!reply.ok) throw new Error(result.error);
  return result;
}

// Practice log
byId("practice").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector("button");
  button.disabled = true;
  say("practice-message", form.dataset.busy);
  try {
    const body = JSON.stringify({ days: form.days.value, accounts: form.accounts.value });
    location.href = (await call("/practice", { method: "POST", body })).url;
  } catch (error) {
    say("practice-message", error.message, "error");
  }
  button.disabled = false;
});

// Model training
async function changeModel(path, body) {
  byId("train-file").disabled = true;
  say("train-message", byId("train").dataset.busy);
  try {
    const result = await call(path, { method: "POST", body });
    // Reload so the page shows which model is in use now.
    sessionStorage.setItem("model-message", result.message);
    location.reload();
  } catch (error) {
    say("train-message", error.message, "error");
  }
  byId("train-file").disabled = false;
  byId("train-file").value = "";
}

byId("train-file").addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > 50 * 1024 * 1024) {
    say("train-message", byId("train").dataset.tooBig, "error");
    return;
  }
  changeModel("/train", file);
});
byId("train-reset")?.addEventListener("click", () => changeModel("/train/reset", ""));
const saved = sessionStorage.getItem("model-message");
if (saved) {
  sessionStorage.removeItem("model-message");
  say("train-message", saved, "good");
}

// Self-test
const run = byId("test-run");

function showTests(status) {
  const rows = status.files.map((file) => {
    const row = document.createElement("tr");
    row.insertCell().textContent = file.name;
    row.insertCell().textContent = run.dataset[file.state].replace("{n}", file.passed);
    return row;
  });
  byId("tests").replaceChildren(...rows);
  run.disabled = status.running;
  const done = status.files.filter((file) => file.state !== "waiting").length;
  const sum = (key) => status.files.reduce((total, file) => total + file[key], 0);
  if (status.running) {
    const text = run.dataset.busy.replace("{done}", done).replace("{total}", status.files.length);
    say("test-message", text);
  } else if (status.files.some((file) => file.state === "failed")) {
    say("test-message", run.dataset.bad.replace("{n}", sum("failed")), "error");
  } else if (status.files.length) {
    say("test-message", run.dataset.ok.replace("{n}", sum("passed")), "good");
  }
}

async function follow(options) {
  try {
    let status = await call("/selftest", options);
    showTests(status);
    while (status.running) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      status = await call("/selftest");
      showTests(status);
    }
  } catch (error) {
    run.disabled = false;
    say("test-message", error.message, "error");
  }
}

run.addEventListener("click", () => follow({ method: "POST" }));
follow(); // Shows a run that is still going, or the last result
