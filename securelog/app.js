// Sends the chosen file to the local server and opens the result.
const zone = document.getElementById("drop");
const input = document.getElementById("file");
const status = document.getElementById("status");
const maxBytes = 50 * 1024 * 1024;

function show(text, isError) {
  status.textContent = text;
  status.classList.toggle("error", isError);
}

async function check(file) {
  if (!file || zone.classList.contains("busy")) return;
  if (file.size > maxBytes) {
    show(zone.dataset.tooBig, true);
    return;
  }
  zone.classList.add("busy");
  input.disabled = true;
  show(zone.dataset.checking, false);
  try {
    const reply = await fetch("/check?lang=" + document.documentElement.lang, {
      method: "POST",
      body: file,
    });
    const result = await reply.json();
    if (reply.ok) {
      location.href = result.url;
      return;
    }
    show(result.error, true);
  } catch {
    show(zone.dataset.offline, true);
  }
  zone.classList.remove("busy");
  input.disabled = false;
  input.value = "";
}

input.addEventListener("change", () => check(input.files[0]));
for (const name of ["dragenter", "dragover"]) {
  zone.addEventListener(name, (event) => {
    event.preventDefault();
    zone.classList.add("over");
  });
}
zone.addEventListener("dragleave", () => zone.classList.remove("over"));
zone.addEventListener("drop", (event) => {
  event.preventDefault();
  zone.classList.remove("over");
  check(event.dataTransfer.files[0]);
});
// Coming back with the browser's Back button must not leave the page stuck.
window.addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});
