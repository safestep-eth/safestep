const dbReportForm = document.getElementById("dbReportForm");
const targetInput = document.getElementById("targetInput");
const categoryInput = document.getElementById("categoryInput");
const descInput = document.getElementById("descInput");
const searchInput = document.getElementById("searchInput");
const alertsList = document.getElementById("alertsList");

let allEntries = [];
let statusBannerText = "";
let statusBannerError = false;

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function showStatusMessage(msg, isError) {
  statusBannerText = msg;
  statusBannerError = Boolean(isError);
  applySearchAndRender();
}

function applySearchAndRender() {
  if (!alertsList) return;
  const query = (searchInput ? searchInput.value : "").trim().toLowerCase();

  const statusHtml = statusBannerText
    ? `<p class="subtext" style="color:${statusBannerError ? "#8c2d20" : "#14362d"};font-weight:600;margin-bottom:8px;">${escapeHtml(statusBannerText)}</p>`
    : "";

  const visibleItems = !query
    ? allEntries
    : allEntries.filter(function (item) {
        return (
          String(item.target || "").toLowerCase().includes(query) ||
          String(item.category || "").toLowerCase().includes(query) ||
          String(item.description || "").toLowerCase().includes(query)
        );
      });

  if (!visibleItems || visibleItems.length === 0) {
    const emptyMsg = query
      ? "No matching scams found for your search."
      : "No scam reports in the database yet.";
    alertsList.innerHTML = `${statusHtml}<p class='subtext'>${escapeHtml(emptyMsg)}</p>`;
    return;
  }

  const cardsHtml = visibleItems
    .map(function (item) {
      const safeId = Number(item.id);
      const safeConfirmations = Number(item.confirmations) || 0;
      const shortDesc = String(item.description || "").slice(0, 140);
      return `
        <div class="alert-item">
          <div class="alert-top">
            <span class="alert-target">${escapeHtml(item.target)}</span>
            <span class="alert-tag">${escapeHtml(item.category)}</span>
          </div>
          <p class="alert-desc">${escapeHtml(shortDesc)}</p>
          <button type="button" class="btn-confirm" onclick="confirmAlert(${safeId})">
            Confirm (${safeConfirmations})
          </button>
        </div>
      `;
    })
    .join("");

  alertsList.innerHTML = `${statusHtml}${cardsHtml}`;
}

async function loadDatabase() {
  try {
    const res = await fetch("/api/alerts");
    if (!res.ok) {
      showStatusMessage("Could not load database entries.", true);
      return;
    }
    allEntries = await res.json();
    applySearchAndRender();
  } catch (err) {
    showStatusMessage("Network error loading database.", true);
  }
}

async function confirmAlert(id) {
  try {
    const res = await fetch(`/api/alerts/${id}/confirm`, { method: "POST" });
    if (res.ok) {
      allEntries = await res.json();
      statusBannerText = "";
      applySearchAndRender();
    }
  } catch (err) {
    showStatusMessage("Could not confirm report.", true);
  }
}

if (dbReportForm) {
  dbReportForm.addEventListener("submit", async function (event) {
    event.preventDefault();

    const target = targetInput ? targetInput.value.trim() : "";
    const category = categoryInput ? categoryInput.value : "Other Scam";
    const description = descInput ? descInput.value.trim() : "";

    if (!target || !description) {
      showStatusMessage("Please enter both a number/link/agency and a short note.", true);
      return;
    }

    try {
      const res = await fetch("/api/alerts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, category, description })
      });

      const data = await res.json();
      if (!res.ok) {
        showStatusMessage(data.error || "Failed to save to database.", true);
        return;
      }

      allEntries = data;
      if (targetInput) targetInput.value = "";
      if (descInput) descInput.value = "";
      statusBannerText = "Saved to database.";
      statusBannerError = false;
      applySearchAndRender();
    } catch (err) {
      showStatusMessage("Error saving report to server.", true);
    }
  });
}

if (searchInput) {
  searchInput.addEventListener("input", applySearchAndRender);
}

loadDatabase();