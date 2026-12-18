(() => {
  let theme = "system";
  let size = 100;
  try {
    theme = localStorage.getItem("orca_theme") || "system";
    const stored = Number(localStorage.getItem("orca_text_size"));
    if ([90, 100, 112.5, 125, 150].includes(stored)) size = stored;
  } catch {
    // ignore storage access errors
  }
  const dark =
    theme === "dark" ||
    (theme !== "light" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
  document.documentElement.style.fontSize = size + "%";
})();
