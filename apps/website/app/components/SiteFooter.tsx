import Link from "next/link";
import { ThemeChoice } from "./ThemeChoice";

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="wrap">
        <p>gamja is open source under the MIT license.</p>
        <nav aria-label="Footer">
          <Link href="/docs/quickstart/" prefetch={false}>Install</Link>
          <Link href="/docs/architecture/" prefetch={false}>Architecture</Link>
          <Link href="/docs/security-ransomware/" prefetch={false}>Security</Link>
          <a href="https://github.com/sigee-min/gamja">GitHub</a>
        </nav>
        <ThemeChoice />
      </div>
    </footer>
  );
}
