import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";

/*
  Theme state.

  Three states, not two: "system" is the default and stamps nothing, so the OS
  preference decides; "dark" and "light" stamp `data-theme` on <html> and win
  over it in both directions. Anything else and a person whose OS is light but
  who chose dark here gets whichever rule happens to be more specific.

  The choice is stored in localStorage — unlike the session token, which stays
  in memory deliberately, a theme preference is not worth anything to an
  attacker and is annoying to lose on every refresh. Reads and writes are
  wrapped because storage throws outright in some contexts (a private window
  with site data blocked), and a theme preference is never worth a blank page.
*/

export type Theme = "light" | "dark" | "system";

const KEY = "clara-theme";

function stored(): Theme {
  try {
    const value = localStorage.getItem(KEY);
    if (value === "light" || value === "dark" || value === "system") return value;
  } catch {
    /* storage unavailable — fall through to system */
  }
  return "system";
}

function stamp(theme: Theme) {
  const root = document.documentElement;
  if (theme === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", theme);
}

interface ThemeValue {
  theme: Theme;
  /** What is actually on screen right now, with "system" resolved. */
  resolved: "light" | "dark";
  setTheme: (theme: Theme) => void;
  toggle: () => void;
}

const ThemeContext = createContext<ThemeValue | null>(null);

function systemIsDark(): boolean {
  return !window.matchMedia?.("(prefers-color-scheme: light)").matches;
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(() => stored());
  const [systemDark, setSystemDark] = useState<boolean>(() => systemIsDark());

  useEffect(() => stamp(theme), [theme]);

  useEffect(() => {
    const query = window.matchMedia?.("(prefers-color-scheme: light)");
    if (!query) return;
    const onChange = () => setSystemDark(!query.matches);
    query.addEventListener("change", onChange);
    return () => query.removeEventListener("change", onChange);
  }, []);

  const setTheme = useCallback((next: Theme) => {
    setThemeState(next);
    try {
      localStorage.setItem(KEY, next);
    } catch {
      /* the theme still applies for this session */
    }
  }, []);

  const resolved: "light" | "dark" = theme === "system" ? (systemDark ? "dark" : "light") : theme;

  const toggle = useCallback(
    () => setTheme(resolved === "dark" ? "light" : "dark"),
    [resolved, setTheme],
  );

  return (
    <ThemeContext.Provider value={{ theme, resolved, setTheme, toggle }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeValue {
  const value = useContext(ThemeContext);
  if (!value) throw new Error("useTheme must be used inside ThemeProvider");
  return value;
}
