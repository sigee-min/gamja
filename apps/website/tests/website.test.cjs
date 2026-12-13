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

  await t.test("retrieval table, chart, diagrams and landing previews agree", async () => {
    const go = (path) => page.goto("http://website.test" + path);
    await go("/docs/benchmarks/");
    for (const [label, value] of [
      ["Selective Payload Pre-Filter", "25.0 µs p99"],
      ["Hybrid Dense + BM25", "242.9 µs p99"],
      ["Multi-Partition Pushdown", "330.8 µs p99"],
    ]) {
      const row = page.locator("tr").filter({ hasText: label });
      assert.ok((await row.locator("td").nth(2).textContent()).includes(value));
      assert.ok(
        (await page.locator("svg g").filter({ hasText: label }).first().textContent()).includes(value),
      );
    }
    await go("/docs/tables-vector-rag/");
    await page.locator("svg").getByText("Hybrid · 242.9 µs p99").waitFor();
    await go("/docs/architecture/");
    await page.getByText("Hybrid · 242.9 µs p99").waitFor();
    await page.getByText("Pushdown · 330.8 µs p99").waitFor();
    await go("/");
    assert.equal(await page.locator(".g-spotlight-ms").textContent(), "242.9 µs p99");
    await page.locator(".g-keynote-band").getByText("25.0 µs p99").waitFor();
  });

  const bundle = buildSync({
    stdin: {
      resolveDir: process.cwd(),
      loader: "jsx",
      contents: `
        import { createRoot } from "react-dom/client";
        import { InstallTabs, INSTALL_TARGETS } from "./app/components/docs/InstallTabs";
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
            <section id="install">
              <InstallTabs targets={reorder
                ? [{id:"new", label:"Extra", code:"example", title:"Added"}, ...INSTALL_TARGETS.slice().reverse()]
                : INSTALL_TARGETS} />
            </section>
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
            .evaluateAll(
              (nodes) => nodes.length > 0 && nodes.every((node) => getComputedStyle(node).opacity === "1"),
            ),
        );
    }
  });

  await t.test("fresh Compose enrollment precedes startup and covers both portals", async () => {
    const code = await page.locator("#install code").textContent();
    const steps = code.split("\n");
    const start = steps.indexOf("compose up -d --wait gamja-controller");
    const end = steps.indexOf("compose up -d --wait");
    assert.ok(start > steps.indexOf("compose --profile init run --rm init-controller") && end > start);
    assert.deepEqual(
      steps.slice(start + 1, end).filter((line) => line.startsWith("enroll ")),
      [
        "enroll GAMJA_AGENT_JOIN_TOKEN agent gamja-agent-1",
        "enroll GAMJA_CONSOLE_USER_JOIN_TOKEN console gamja-console-user-1",
        "enroll GAMJA_CONSOLE_ADMIN_JOIN_TOKEN console gamja-console-admin-1",
        "enroll GAMJA_GW_S3_JOIN_TOKEN gateway-s3 gamja-gw-s3-1",
        "enroll GAMJA_EDGE_DATA_JOIN_TOKEN edge gamja-edge-data-1",
        "enroll GAMJA_EDGE_CONTROL_JOIN_TOKEN edge gamja-edge-control-1",
      ],
    );
    const guide = readFileSync("content/docs/quickstart.mdx", "utf8");
    for (const [role, host] of [
      ["data", "localhost"],
      ["control", "admin.localhost:8445"],
    ]) {
      assert.ok(
        guide.includes(
          "gamja-edge-" + role + ":/run/gamja/pki/edge-tls/edge.crt ./local-" + role + "-ca.crt",
        ),
      );
      assert.ok(guide.includes("--cacert ./local-" + role + "-ca.crt https://" + host + "/console/"));
    }
  });

  await t.test("clipboard feedback belongs to the latest write and selected command", async () => {
    const panel = page.locator("#install");
    const copy = panel.locator("button:not([role])");
    await page.evaluate(() =>
      Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true }),
    );
    await copy.click();
    assert.match(await copy.textContent(), /failed.*manually/);
    await page.evaluate(() =>
      Object.defineProperty(navigator, "clipboard", {
        value: { writeText: () => Promise.reject(new Error("denied")) },
      }),
    );
    await copy.click();
    assert.match(await copy.textContent(), /failed.*manually/);
    await page.evaluate(
      () =>
        (navigator.clipboard.writeText = async (text) => {
          window.copied = text;
        }),
    );
    await copy.click();
    await copy.getByText("Copied").waitFor();
    assert.equal(await page.evaluate(() => window.copied), await panel.locator("code").textContent());
    await page.evaluate(() => {
      navigator.clipboard.writeText = () =>
        new Promise((resolve) => {
          window.finish = resolve;
        });
    });
    await copy.click();
    assert.equal(await copy.textContent(), "Copying…");
    await panel.getByText("Kubernetes Helm", { exact: true }).click();
    await page.evaluate(() => window.finish());
    assert.equal(await copy.textContent(), "Copy");
  });

  await t.test("install records reorder and insert without losing selection", async () => {
    const panel = page.locator("#install");
    const tabs = panel.getByRole("tab");
    const labels = await tabs.allTextContents();
    const selected = await panel.locator("code").textContent();
    await page.evaluate(() => window.render(["a", "b"], true));
    await panel.getByText("Extra").waitFor();
    assert.deepEqual(await tabs.allTextContents(), ["Extra", ...labels.reverse()]);
    assert.equal(await panel.locator('[aria-selected="true"]').textContent(), "Kubernetes Helm");
    assert.equal(await panel.locator("code").textContent(), selected);
    await tabs.first().click();
    assert.equal(await panel.locator("code").textContent(), "example");
    await page.evaluate(() => window.render(["a", "b"], false));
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

test("both Auto-RAG policies address the published table and hybrid query", () => {
  const guide = readFileSync("content/docs/tables-vector-rag.mdx", "utf8");
  const [table, query] = [...guide.matchAll(/-d '([^']+)'/g)].map((match) => JSON.parse(match[1]));
  assert.deepEqual(table.KeySchema, [
    { AttributeName: "pk", KeyType: "HASH" },
    { AttributeName: "sk", KeyType: "RANGE" },
  ]);
  for (const { AttributeName } of table.KeySchema)
    assert.equal(
      table.AttributeDefinitions.find((attr) => attr.AttributeName === AttributeName)?.AttributeType,
      "S",
    );
  assert.match(guide, /--pk pk:string --sk sk:string/);
  const [dense] = table.VectorIndexes;
  const [sparse] = table.SparseIndexes;
  assert.equal(sparse.IndexName, "rag_bm25_idx");
  assert.equal(sparse.Metric, "BM25");
  assert.deepEqual([sparse.K1Millis, sparse.BMillis], [1200, 750]);
  assert.equal(dense.IndexName, "rag_dense_idx");
  assert.equal(dense.DistanceMetric, "COSINE");
  assert.ok(
    guide.includes(
      "--dense " + dense.IndexName + ":" + dense.VectorAttribute + ":" + dense.Dimension + ":cosine",
    ),
  );
  assert.ok(guide.includes("--sparse " + sparse.IndexName + ":" + sparse.Attribute + ":bm25:unicode"));
  const commands = guide.replace(/\\\n\s*/g, " ").match(/^gamja rag create .+$/gm);
  assert.equal(commands.length, 2);
  for (const command of commands) assert.ok(command.includes("--table " + table.TableName));
  assert.doesNotMatch(commands[0], /--embed/);
  assert.equal(Number(commands[1].match(/--embed-dims (\d+)/)[1]), dense.Dimension);
  assert.equal(query.TableName, table.TableName);
  assert.equal(query.DenseIndex, dense.IndexName);
  assert.equal(query.SparseIndex, sparse.IndexName);
  assert.equal(query.DenseVector.length, dense.Dimension);
  assert.equal(query.PayloadFilter.Eq.attribute, table.PayloadIndexes[0].Attribute);
});
