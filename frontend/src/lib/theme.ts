import type { UserSettings } from "./types";

export type Theme = UserSettings["theme"];

export function applyTheme(theme: Theme): void {
  localStorage.setItem("sentinel-theme", theme);
  const dark = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}
