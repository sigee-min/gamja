// Run after npm run build with playwright-core and Chrome available.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const { buildSync } = require("esbuild");
const { chromium } = require("playwright-core");

const out = process.env.WEBSITE_OUT || "out";

test("landing and docs components", async (t) => {
  const browser = await chromium.launch({ channel: "chrome" });
  t.after(() => browser.close());
  const page = await browser.newPage({ reducedMotion: "reduce", viewport: { width: 640, height: 800 } });
  page.on("pageerror", (error) => console.error(error.message));
  page.setDefaultTimeout(3000);
  // Use exported styles and artwork without running the Next router.
  await page.route("**/*", (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith(".js")) return route.abort();
    return route.fulfill({ path: join(out, path.endsWith("/") ? `${path}index.html` : path) });
  });

  await t.test("both exported headers use the public mark", async () => {
    for (const path of ["/docs/", "/"]) {
      await page.goto(`http://website.test${path}`);
      const mark = page.locator('span[style*="mark.svg"]:visible').first();
      assert.equal(await mark.getAttribute("aria-hidden"), "true");
      assert.ok((await mark.boundingBox()).width > 0);
      assert.equal(
        await page.evaluate(async () => (await fetch("/mark.svg")).text()),
        readFileSync("public/mark.svg", "utf8"),
      );
    }
  });

  const bundle = buildSync({
    stdin: {
      resolveDir: process.cwd(),
      loader: "jsx",
      contents: `
        import { createRoot } from "react-dom/client";
        import { LandingNav } from "./app/components/landing/LandingNav";
        import { HeroSection } from "./app/components/landing/HeroSection";
        import { BranchStage, BRANCH_STATES } from "./app/components/landing/BranchStage";
        import { CycleFrame, WriteReplicationCycle } from "./app/components/docs/cycles";

        const root = createRoot(document.body);
        const [prod, exp, past] = BRANCH_STATES;
        const extra = { ...prod, id: "extra", label: "new", stat: "inserted" };
        window.render = (ids, reorder) => root.render(
          <div className="landing-page">
            <LandingNav /><HeroSection />
            <BranchStage states={reorder ? [past, extra, exp, prod] : BRANCH_STATES} />
            <section id="fixture">
              <CycleFrame title="Test" diagramLabel="Fixture"
                steps={ids.map(id => ({id, title:id, headline:id, summary:""}))}
                renderDiagram={step => <text>{step.id}</text>} />
            </section>
            <section id="write"><WriteReplicationCycle /></section>
          </div>
        );
        window.render(["a", "b"], false);
      `,
    },
    jsx: "automatic",
    define: { "process.env": "{}", "process.env.NODE_ENV": '"production"' },
    bundle: true,
    write: false,
  });
  await page.evaluate(() => document.body.replaceChildren());
  await page.addScriptTag({ content: bundle.outputFiles[0].text });

  await t.test("open mobile, widen to desktop, return to mobile", async () => {
    const toggle = page.locator(".g-nav-toggle");
    await toggle.click();
    assert.equal(await toggle.getAttribute("aria-expanded"), "true");
    assert.equal(await toggle.getAttribute("aria-label"), "Close navigation menu");
    await page.locator("#g-mobile-menu").waitFor();
    await page.setViewportSize({ width: 641, height: 800 });
    await page.locator(".g-nav-links").waitFor();
    await page.locator("#g-mobile-menu").waitFor({ state: "detached" });
    assert.equal(await toggle.isVisible(), false);
    await page.setViewportSize({ width: 640, height: 800 });
    await toggle.waitFor();
    assert.equal(await toggle.getAttribute("aria-expanded"), "false");
    assert.equal(await toggle.getAttribute("aria-label"), "Open navigation menu");
    assert.equal(await page.locator("#g-mobile-menu").count(), 0);
  });

  await t.test("initial and live reduced motion", async () => {
    for (const reducedMotion of ["reduce", "no-preference", "reduce"]) {
      await page.emulateMedia({ reducedMotion });
      const moving = await page
        .locator(".g-hero")
        .evaluate((hero) =>
          hero.getAnimations({ subtree: true }).some((a) => a.effect.getTiming().iterations === Infinity),
        );
      assert.equal(moving, reducedMotion === "no-preference");
      if (!moving)
        assert.ok(
          await page
            .locator(".g-h-word, .g-hero-sub, .g-hero-actions")
            .evaluateAll((nodes) => nodes.length > 0 && nodes.every((node) => getComputedStyle(node).opacity === "1")),
        );
    }
  });

  await t.test("branch insertion preserves selected ID", async () => {
    const controls = page.locator(".g-light-segment button");
    await controls.nth(1).click();
    await page.evaluate(() => window.render(["a", "b"], true));
    await controls.nth(3).waitFor();
    assert.deepEqual(await controls.allTextContents(), ["t - 3 min", "new", "exp-rag", "prod"]);
    assert.equal(await controls.nth(2).getAttribute("aria-pressed"), "true");
    await controls.nth(1).click();
    assert.equal(await page.locator(".g-branch-stat-line").textContent(), "inserted");
  });

  await t.test("cycle selectors, numbering, diagrams and wraparound", async () => {
    const frame = page.locator("#fixture");
    for (const ids of [
      ["a", "b"],
      ["b", "e", "a", "d", "c"],
      ["d", "c", "b", "a"],
    ]) {
      await page.evaluate((ids) => window.render(ids, true), ids);
      await frame.getByText(`1. ${ids[0]}`, { exact: true }).click();
      for (const [index, id] of ids.entries()) {
        await frame.getByText(`Step ${index + 1}/${ids.length} · ${id}`, { exact: true }).waitFor();
        assert.equal(await frame.locator("svg text").textContent(), id);
        await frame.getByText("Next ›").click();
      }
      assert.equal(await frame.locator("svg text").textContent(), ids[0]);
      await frame.getByText("‹ Prev").click();
      assert.equal(await frame.locator("svg text").textContent(), ids.at(-1));
    }
    const write = page.locator("#write");
    for (const packet of ["PUT 4 MB", "WAL SYNC", "200 OK", "LRC 1.33x", "PUT 4 MB"]) {
      await write.locator("svg").getByText(packet, { exact: true }).waitFor();
      await write.getByText("Next ›").click();
    }
  });
});
