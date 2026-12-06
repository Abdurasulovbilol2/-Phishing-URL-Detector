const scanForm = document.querySelector("#scan-form");

if (scanForm) {
  scanForm.addEventListener("submit", () => {
    const button = document.querySelector("#scan-button");
    const progress = document.querySelector("#scan-progress");
    button.disabled = true;
    button.textContent = "Scanning";
    progress.hidden = false;
  });
}

const navToggle = document.querySelector(".nav-toggle");
const navLinks = document.querySelector(".nav-links");

if (navToggle && navLinks) {
  navToggle.addEventListener("click", () => {
    const isOpen = navLinks.classList.toggle("open");
    navToggle.setAttribute("aria-expanded", String(isOpen));
  });
}
