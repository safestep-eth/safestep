const smsInput = document.getElementById("smsInput");
const scanSmsBtn = document.getElementById("scanSmsBtn");
const clearSmsBtn = document.getElementById("clearSmsBtn");
const scanResult = document.getElementById("scanResult");

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderScanResult(data) {
  if (!scanResult) return;

  const tone = String(data.tone || data.risk_level || "warn").toLowerCase();
  const mappedTone =
    tone === "danger" || tone === "high"
      ? "danger"
      : tone === "safe" || tone === "low"
        ? "safe"
        : "warn";

  const headline =
    data.headline ||
    data.status_label ||
    (mappedTone === "danger"
      ? "Scam Warning — Do Not Click Links or Share Details"
      : mappedTone === "safe"
        ? "No Scam Traps or Database Matches Found"
        : "Caution — Check Carefully");

  const reasons =
    Array.isArray(data.reasons) && data.reasons.length > 0
      ? data.reasons
      : ["Verify your real balance in your official app before acting."];

  scanResult.classList.remove("hidden", "result-danger", "result-warn", "result-safe");
  scanResult.classList.add(`result-${mappedTone}`);

  const listItems = reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
  scanResult.innerHTML = `
    <strong>${escapeHtml(headline)}:</strong>
    <ul>${listItems}</ul>
  `;
}

if (scanSmsBtn && smsInput) {
  scanSmsBtn.addEventListener("click", async function () {
    const message = smsInput.value.trim();
    if (!message) {
      renderScanResult({
        tone: "warn",
        headline: "Incomplete Input",
        reasons: ["Please paste an SMS message or link before clicking Verify Message."]
      });
      return;
    }

    try {
      const res = await fetch("/api/verify-sms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message })
      });

      const data = await res.json();
      if (!res.ok) {
        renderScanResult({
          tone: "warn",
          headline: "Verification Notice",
          reasons: [data.error || "Could not verify the message."]
        });
        return;
      }

      renderScanResult(data);
    } catch (err) {
      renderScanResult({
        tone: "warn",
        headline: "Connection Error",
        reasons: ["Could not reach the verification service. Make sure the server is running."]
      });
    }
  });
}

if (clearSmsBtn && smsInput && scanResult) {
  clearSmsBtn.addEventListener("click", function () {
    smsInput.value = "";
    scanResult.classList.add("hidden");
    scanResult.innerHTML = "";
  });
}