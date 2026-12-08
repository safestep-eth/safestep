// Point this to a local Flask/Node route that holds your API key safely
// (avoid hardcoding secret API keys directly inside public extension code)
const CHECK_ENDPOINT = "http://127.0.0.1:5000/api/check-email";

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "ANALYZE_EMAIL") return;

  fetch(CHECK_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      subject: msg.payload.subject || "",
      sender: msg.payload.sender || "",
      body: (msg.payload.body || "").slice(0, 4000),
      links: msg.payload.links || []
    })
  })
    .then((res) => res.json())
    .then((data) => sendResponse({ ok: true, data }))
    .catch((err) => sendResponse({ ok: false, error: err.message }));

  return true; // keeps sendResponse open for async fetch
});