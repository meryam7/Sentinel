// Runs before first paint to avoid a flash. A separate file, so the CSP can forbid inline scripts.
(function () {
  var t = localStorage.getItem("sentinel-theme");
  var dark = t === "dark" || (t !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
})();
