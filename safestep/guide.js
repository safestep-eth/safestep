const steps = [
  {
    counter: "Step 1 of 4",
    title: "Step 1: Copy the Suspicious SMS or Link",
    text: "Copy the suspicious message, link, or payment claim from your phone or chat. Never type your PIN, OTP, or password into any link."
  },
  {
    counter: "Step 2 of 4",
    title: "Step 2: Paste & Click 'Verify Message'",
    text: "Go to the SMS Verifier home page, paste the message into the box, and click Verify Message to check for suspicious links, scam words, or database matches."
  },
  {
    counter: "Step 3 of 4",
    title: "Step 3: Check the Database",
    text: "Click Database in the top menu to browse reported phone numbers, fake receipts, and agencies—or use the search bar when many reports are stored."
  },
  {
    counter: "Step 4 of 4",
    title: "Step 4: Report New Scams",
    text: "On the Database page, fill out a short note on a new scam you spotted or experienced and click Save to Database so others stay protected."
  }
];

let index = 0;

const stepCounter = document.getElementById("stepCounter");
const stepTitle = document.getElementById("stepTitle");
const stepText = document.getElementById("stepText");
const prevBtn = document.getElementById("prevBtn");
const nextBtn = document.getElementById("nextBtn");

function showStep() {
  if (!stepCounter || !stepTitle || !stepText || !prevBtn || !nextBtn) return;
  const s = steps[index];
  stepCounter.textContent = s.counter;
  stepTitle.textContent = s.title;
  stepText.textContent = s.text;
  prevBtn.disabled = index === 0;
  nextBtn.textContent = index === steps.length - 1 ? "Start Over" : "Next Step";
}

if (prevBtn && nextBtn) {
  prevBtn.addEventListener("click", function () {
    if (index > 0) {
      index -= 1;
      showStep();
    }
  });

  nextBtn.addEventListener("click", function () {
    if (index < steps.length - 1) {
      index += 1;
    } else {
      index = 0;
    }
    showStep();
  });
}

showStep();