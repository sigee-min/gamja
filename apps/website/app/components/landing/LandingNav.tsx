"use client";

import { WebsiteMark } from "../WebsiteMark";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";

export function LandingNav() {
  const toggle = useRef<HTMLButtonElement>(null);
  const [atTop, setAtTop] = useState(true);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    function syncNav() {
      const hero = document.getElementById("landing-hero");
      const threshold = hero ? Math.max(24, hero.offsetHeight - 60) : 24;
      setAtTop(window.scrollY < threshold);
    }

    function onResize() {
      syncNav();
      // Let the CSS breakpoint decide when the mobile toggle disappears.
      if (toggle.current?.getClientRects().length === 0) setMenuOpen(false);
    }

    syncNav();
    window.addEventListener("scroll", syncNav, { passive: true });
    window.addEventListener("resize", onResize, { passive: true });
    return () => {
      window.removeEventListener("scroll", syncNav);
      window.removeEventListener("resize", onResize);
    };
  }, []);

  return (
    <header className={`g-nav${atTop ? " is-at-top" : ""}`}>
      <div className="g-nav-inner">
        <Link className="g-brand-mark" href="/" onClick={() => setMenuOpen(false)}>
          <WebsiteMark className="g-nav-mark" />
          <span>Gamja</span>
        </Link>

        <nav className="g-nav-links" aria-label="Primary">
          <Link href="/" aria-current="page">
            Overview
          </Link>
          <Link href="/docs/">Documentation</Link>
        </nav>

        <div className="g-nav-right">
          <Link className="g-nav-cta" href="/docs/quickstart/">
            Get Started
          </Link>
          <button
            type="button"
            ref={toggle}
            className="g-nav-toggle"
            aria-expanded={menuOpen}
            aria-controls="g-mobile-menu"
            aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            <svg viewBox="0 0 20 20" aria-hidden="true">
              {menuOpen ? <path d="M5 5l10 10M15 5L5 15" /> : <path d="M3 6h14M3 10h14M3 14h14" />}
            </svg>
          </button>
        </div>
      </div>

      {menuOpen && (
        <div id="g-mobile-menu" className="g-mobile-menu">
          <nav aria-label="Mobile navigation">
            <Link href="/" aria-current="page" onClick={() => setMenuOpen(false)}>
              Overview
            </Link>
            <Link href="/docs/" onClick={() => setMenuOpen(false)}>
              Documentation
            </Link>
            <Link className="g-mobile-cta" href="/docs/quickstart/" onClick={() => setMenuOpen(false)}>
              Get Started
            </Link>
          </nav>
        </div>
      )}
    </header>
  );
}
