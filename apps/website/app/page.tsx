import Link from "next/link";
import { CopyButton } from "./components/CopyButton";
import { InstallTabs } from "./components/docs/InstallTabs";
import { Branching } from "./components/landing/Branching";
import { ConsoleView } from "./components/landing/ConsoleView";
import { Numbers } from "./components/landing/Numbers";
import { Refusals } from "./components/landing/Refusals";
import { Services } from "./components/landing/Services";
import { SiteFooter } from "./components/SiteFooter";
import { SiteHeader } from "./components/SiteHeader";

export default function Home() {
  return (
    <>
      <SiteHeader />
      <main className="site">
        <section className="hero wrap" aria-labelledby="hero-title">
          <h1 id="hero-title">Storage that branches.</h1>
          <p>
            S3 buckets, files, volumes, tables and vectors on one pool of blocks. A branch shares those
            blocks and stores only what you change.
          </p>
          <div className="hero-start">
            <Link className="button-main" href="/docs/quickstart/" prefetch={false}>Install guide</Link>
            <Link href="/docs/" prefetch={false}>Documentation</Link>
            <div className="command-line">
              <code>gamja up</code>
              <CopyButton text="gamja up" failure="Copy failed" />
            </div>
          </div>
          <ConsoleView />
        </section>
        <Branching />
        <Services />
        <Numbers />
        <Refusals />
        <section className="section wrap start" aria-labelledby="start-title">
          <div className="section-head">
            <h2 id="start-title">Start on one machine.</h2>
            <p>
              Docker Compose runs every service on one host. For a cluster there is a Helm chart. You do
              not need an external database.
            </p>
            <p><Link href="/docs/quickstart/" prefetch={false}>Read the install guide first</Link></p>
          </div>
          <InstallTabs />
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
