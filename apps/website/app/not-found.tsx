import type { Metadata } from "next";
import Link from "next/link";
import { SiteFooter } from "./components/SiteFooter";
import { SiteHeader } from "./components/SiteHeader";

export const metadata: Metadata = {
  title: "Page not found",
  description: "There is no page at this address. Go to the docs, the install guide or the start page.",
};

export default function NotFound() {
  return (
    <>
      <SiteHeader />
      <main className="site wrap missing">
        <h1>Page not found</h1>
        <p>There is no page at this address. It may have moved, or the link has a typo.</p>
        <ul>
          <li><Link href="/docs/" prefetch={false}>Documentation</Link></li>
          <li><Link href="/docs/quickstart/" prefetch={false}>Install guide</Link></li>
          <li><Link href="/" prefetch={false}>Start page</Link></li>
        </ul>
      </main>
      <SiteFooter />
    </>
  );
}
