const dedicatedReportForm = document.getElementById("dedicatedReportForm");
const targetInput = document.getElementById("targetInput");
const categoryInput = document.getElementById("categoryInput");
const descInput = document.getElementById("descInput");
const submitStatus = document.getElementById("submitStatus");

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

if (dedicatedReportForm) {
  dedicatedReportForm.addEventListener("submit", async function (event) {
    event.preventDefault();

    const target = targetInput ? targetInput.value.trim() : "";
    const category = categoryInput ? categoryInput.value : "Other Scam";
    const description = descInput ? descInput.value.trim() : "";

    if (!target || !description || !submitStatus) return;

    try {
      const res = await fetch("/api/alerts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, category, description })
      });

      if (res.ok) {
        if (targetInput) targetInput.value = "";
        if (descInput) descInput.value = "";
        submitStatus.className = "result-box result-warn";
        submitStatus.innerHTML =
          "<strong>Alert Published:</strong> Your report is now saved in the SafeStep database. <a href='/database'>View it in the community database</a>.";
      } else {
        const errData = await res.json().catch(function () { return {}; });
        submitStatus.className = "result-box result-danger";
        submitStatus.innerHTML = `<strong>Could not publish:</strong> ${escapeHtml(errData.error || "Please check your inputs.")}`;
      }
    } catch (err) {
      submitStatus.className = "result-box result-danger";
      submitStatus.innerHTML = "<strong>Connection Error:</strong> Make sure your Python Flask server is running.";
    }
  });
}