// Changing language re-submits the form, keeping typed values and results.
const select = document.getElementById("lang");
if (select) {
  select.addEventListener("change", () => {
    select.form.action = select.dataset.action;
    select.form.submit();
  });
}

// WhatsApp review-and-confirm + Copy Warning controls on result.html
const waMsg = document.getElementById("wa-message");
const waConfirm = document.getElementById("wa-confirm");
const waShareBtn = document.getElementById("wa-share-btn");
const waConfirmedBox = document.getElementById("wa-confirmed-box");
const waStatus = document.getElementById("wa-status");
const copyBtn = document.getElementById("copy-warning-btn");

if (waConfirm && waConfirmedBox) {
  waConfirm.addEventListener("change", () => {
    waConfirmedBox.hidden = !waConfirm.checked;
    if (waStatus) waStatus.textContent = "";
  });
}

if (waShareBtn && waConfirm && waConfirmedBox) {
  waShareBtn.addEventListener("click", () => {
    if (!waConfirm.checked) {
      if (waStatus) waStatus.textContent = waShareBtn.dataset.needConfirm || "Please confirm first.";
      waConfirm.focus();
      return;
    }
    waConfirmedBox.hidden = false;
    const openLink = document.getElementById("wa-open-link");
    if (openLink) {
      openLink.click();
    }
  });
}

if (copyBtn && waMsg) {
  copyBtn.addEventListener("click", async () => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(waMsg.value);
      } else {
        waMsg.select();
        document.execCommand("copy");
      }
      if (waStatus) waStatus.textContent = copyBtn.dataset.copied || "Copied!";
    } catch {
      waMsg.select();
      document.execCommand("copy");
      if (waStatus) waStatus.textContent = copyBtn.dataset.copied || "Copied!";
    }
  });
}
