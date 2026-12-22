"use client";

import { useId, useSyncExternalStore } from "react";
import { useTheme } from "fumadocs-ui/provider/base";

const never = () => () => {};

/** System, light or dark. The choice is stored in this browser and shared by the landing page and the docs. */
export function ThemeChoice() {
  const { theme, setTheme } = useTheme();
  const name = useId();
  const ready = useSyncExternalStore(never, () => true, () => false);
  return (
    <fieldset className="segments theme-choice">
      <legend className="sr-only">Color theme</legend>
      {["System", "Light", "Dark"].map((label) => {
        const value = label.toLowerCase();
        return (
          <label key={value}>
            <input type="radio" name={name} value={value} checked={ready && theme === value} onChange={() => setTheme(value)} />
            <span>{label}</span>
          </label>
        );
      })}
    </fieldset>
  );
}
