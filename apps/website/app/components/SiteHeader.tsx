"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Brand } from "./Brand";

const LINKS = [
  ["Docs", "/docs/"],
  ["Benchmarks", "/docs/benchmarks/"],
  ["GitHub", "https://github.com/sigee-min/gamja"],
] as const;

export function SiteHeader() {
  const toggle = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    // Let the CSS breakpoint decide when the menu button disappears.
    const onResize = () => {
      if (toggle.current?.getClientRects().length === 0) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setOpen(false);
      toggle.current?.focus();
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("resize", onResize);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const links = LINKS.map(([text, href]) => (
    <Link key={href} href={href} prefetch={false} onClick={() => setOpen(false)}>{text}</Link>
  ));

  return (
    <header className="site-header">
      <div className="wrap">
        <Link href="/" prefetch={false} className="site-brand"><Brand /></Link>
        <nav className="site-links" aria-label="Main">{links}</nav>
        <button
          ref={toggle}
          type="button"
          className="site-toggle"
          aria-expanded={open}
          aria-controls="site-menu"
          onClick={() => setOpen(!open)}
        >
          {open ? "Close" : "Menu"}
        </button>
      </div>
      {open && <nav id="site-menu" className="site-menu wrap" aria-label="Main">{links}</nav>}
    </header>
  );
}
