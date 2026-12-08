let lastSignature = "";

function getOpenEmailData() {
  // Gmail's main message body container; adjust selectors if testing another webmail UI
  const bodyEl = document.querySelector("div.a3s.aiL") || document.querySelector("[role='main']");
  if (!bodyEl) return null;

  const bodyText = (bodyEl.innerText || "").trim();
  if (bodyText.length < 25) return null;

  const subjectEl = document.querySelector("h2.hP");
  const senderEl = document.querySelector("span.gD");
  const links = Array.from(bodyEl.querySelectorAll("a[href]"))
    .map((a) => a.href)
    .slice(0, 15);

  return {
    subject: subjectEl ? subjectEl.innerText.trim() : "",
    sender: senderEl ? (senderEl.getAttribute("email") || senderEl.innerText.trim()) : "",
    body: bodyText,
    links
  };
}

function renderBanner(emailContainer, result) {
  const existing = document.getElementById("live-scam-guard-banner");
  if (existing) existing.remove();

  const isHigh = result.risk === "high";
  const isMed = result.risk === "medium";

  const banner = document.createElement("div");
  banner.id = "live-scam-guard-banner";
  banner.style.cssText = [
    "margin: 10px 0 14px 0",
    "padding: 12px 14px",
    "border-radius: 8px",
    "font-family: system-ui, sans-serif",
    "font-size: 13px",
    "line-height: 1.45",
    `border: 1px solid ${isHigh ? "#e2a39b" : isMed ? "#e5c68b" : "#a8d3ba"}`,
    `background: ${isHigh ? "#fdf2f1" : isMed ? "#fef9ee" : "#eff8f3"}`,
    `color: ${isHigh ? "#842016" : isMed ? "#6e4709" : "#14452b"}`
  ].join(";");

  const reasons = Array.isArray(result.reasons) ? result.reasons : [];
  const listHtml = reasons.map((r) => `<li>${escapeText(r)}</li>`).join("");

  banner.innerHTML = `
    <div style="font-weight:700;margin-bottom:4px;">
      ${escapeText(result.headline || "Email Scam Check")} (${escapeText((result.risk || "low").toUpperCase())})
    </div>
    ${listHtml ? `<ul style="margin:4px 0 0 18px;padding:0;">${listHtml}</ul>` : ""}
  `;

  emailContainer.prepend(banner);
}

function escapeText(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function scanCurrentEmail() {
  const payload = getOpenEmailData();
  if (!payload) return;

  const signature = `${payload.subject}|${payload.sender}|${payload.body.slice(0, 200)}`;
  if (signature === lastSignature) return;
  lastSignature = signature;

  chrome.runtime.sendMessage({ type: "ANALYZE_EMAIL", payload }, (response) => {
    if (!response || !response.ok || !response.data) return;
    const container = document.querySelector("div.nH.hx") || document.querySelector("[role='main']");
    if (container) {
      renderBanner(container, response.data);
    }
  });
}

const observer = new MutationObserver(() => {
  clearTimeout(window.__scamGuardTimer);
  window.__scamGuardTimer = setTimeout(scanCurrentEmail, 400);
});

observer.observe(document.body, { childList: true, subtree: true });
scanCurrentEmail();