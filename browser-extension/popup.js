const baseUrlEl = document.getElementById("baseUrl");
const tokenEl = document.getElementById("token");
const vaultPasswordEl = document.getElementById("vaultPassword");
const listEl = document.getElementById("credentialList");

document.getElementById("load").addEventListener("click", async () => {
  const baseUrl = baseUrlEl.value.trim();
  const token = tokenEl.value.trim();
  chrome.storage.local.set({ baseUrl, token });
  const r = await fetch(`${baseUrl}/credentials/api/v1/credentials`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const data = await r.json();
  listEl.innerHTML = "";
  (data.items || []).forEach((item) => {
    const opt = document.createElement("option");
    opt.value = item.id;
    opt.textContent = item.site_name;
    listEl.appendChild(opt);
  });
});

document.getElementById("fill").addEventListener("click", async () => {
  const baseUrl = baseUrlEl.value.trim();
  const token = tokenEl.value.trim();
  const vaultPassword = vaultPasswordEl.value;
  const id = listEl.value;
  if (!id) return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const revealRes = await fetch(`${baseUrl}/credentials/api/v1/reveal/${id}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "X-Master-Password": vaultPassword
    }
  });
  if (!revealRes.ok) {
    alert("Reveal failed. Check token and vault password.");
    return;
  }
  const cred = await revealRes.json();
  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: (username, password) => {
      const userField = document.querySelector("input[type='email'], input[name*='user'], input[name*='email']");
      const passField = document.querySelector("input[type='password']");
      if (userField) userField.value = username;
      if (passField) passField.value = password;
    },
    args: [cred.username || "", cred.password || ""]
  });
});

chrome.storage.local.get(["baseUrl", "token"], (data) => {
  if (data.baseUrl) baseUrlEl.value = data.baseUrl;
  if (data.token) tokenEl.value = data.token;
});
