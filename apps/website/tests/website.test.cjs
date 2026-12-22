// Run after npm run build with playwright-core and Chrome available.
const assert = require("node:assert/strict");
const { existsSync, globSync, readFileSync } = require("node:fs");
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
      const mark = page.getByRole("link", { name: "gamja", exact: true }).first().locator('[aria-hidden="true"]');
      assert.match(await mark.evaluate((node) => getComputedStyle(node).maskImage), /mark\.svg/);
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
    for (const [label, value, speedup] of [
      ["Selective Payload Pre-Filter", "25.0 µs p99", "4.59x QPS"],
      ["Hybrid Dense + BM25", "242.9 µs p99", "4.68x QPS"],
      ["Multi-Partition Pushdown", "330.8 µs p99", "2.05x QPS"],
    ]) {
      const row = page.locator("tr").filter({ hasText: label });
      assert.ok((await row.locator("td").nth(2).textContent()).includes(value));
      assert.ok((await row.locator("td").nth(3).textContent()).includes(speedup));
      const chart = page.locator("figure li").filter({ hasText: label }).first();
      assert.ok((await chart.textContent()).includes(speedup + " · " + value));
    }
    for (const [rowLabel, chartLabel, speedup] of [
      ["Dense Cascade", "Cascade Early-Stop ANN", "2.89x QPS"],
      ["Dense SPFresh", "Dense RaBitQ4 + FastScan32", "2.18x QPS"],
      ["MaxSim (RaBitQ4)", "Multi-Vector MaxSim (RaBitQ4)", "1.31x QPS"],
    ]) {
      const row = page.locator("tr").filter({ hasText: rowLabel });
      assert.ok((await row.locator("td").nth(3).textContent()).includes(speedup));
      const chart = page.locator("figure li").filter({ hasText: chartLabel });
      assert.ok((await chart.textContent()).includes(speedup));
    }
    const conditions = await page.locator("figure").filter({ hasText: "Recall@10" }).locator("figcaption").textContent();
    await go("/docs/tables-vector-rag/");
    await page.locator("figure").getByText("Hybrid · 242.9 µs p99").waitFor();
    await go("/docs/architecture/");
    await page.getByText("Hybrid · 242.9 µs p99").waitFor();
    await page.getByText("Pushdown · 330.8 µs p99").waitFor();
    await go("/");
    const measured = page.getByRole("region", { name: /measured/ });
    for (const [label, value] of [["Hybrid Dense + BM25", "242.9 µs p99"], ["Selective Payload Pre-Filter", "25.0 µs p99"]])
      await measured.getByRole("listitem").filter({ hasText: label }).getByText(value, { exact: true }).waitFor();
    assert.ok((await measured.textContent()).includes(conditions));
    assert.equal(await measured.getByRole("link").getAttribute("href"), "/docs/benchmarks/");
  });

  const guides = [...globSync("content/docs/*.mdx"), "../../tools/deploy/helm/charts/csi/README.md", "../../tools/deploy/docker/README.md"]
    .map((file) => readFileSync(file, "utf8")).join("\n");

  await t.test("every command on the landing page is one from the documentation, and none is there twice", async () => {
    await page.goto("http://website.test/");
    const commands = await page.locator(".hero code, #branch pre, dd pre").allTextContents();
    assert.equal(commands.length, 7);
    const words = await page.getByRole("region", { name: /second name/ }).locator("li code").allTextContents();
    assert.equal(words.length, 5);
    for (const command of [...commands, ...words]) assert.ok(guides.includes(command), command);
    const lines = commands.flatMap((command) => command.replaceAll("\\\n", "").split("\n"));
    assert.equal(new Set(lines).size, lines.length);
  });

  await t.test("the console comes first, then the switch with the maps, then the four steps", async () => {
    const [hero, branch] = [/^Storage that branches/, /second name/].map((name) => page.getByRole("region", { name }));
    assert.equal(await hero.getByRole("radio").count(), 0);
    assert.match(await hero.locator("figcaption").textContent(), /example data/);
    assert.deepEqual(await branch.getByRole("radio").evaluateAll((all) => all.map((one) => one.value)), ["prod", "exp", "past"]);
    assert.deepEqual(await branch.locator("li h3").allTextContents(), ["Fork", "Write and compare", "Merge", "Start from the past"]);
    assert.ok(await page.evaluate(() => {
      const order = ["#hero-title", ".hero img", "#branch-title", "#branch input", "#branch li"].map((part) => document.querySelector(part));
      return order.every((part, at) => !at || order[at - 1].compareDocumentPosition(part) & Node.DOCUMENT_POSITION_FOLLOWING);
    }));
  });

  await t.test("only the console picture of the active theme and size loads", async () => {
    for (const [width, colorScheme, stored, expected] of [
      [1440, "light", null, "desktop-light"],
      [1440, "light", "dark", "desktop-dark"],
      [390, "dark", null, "phone-dark"],
      [390, "dark", "light", "phone-light"],
    ]) {
      const visitor = await browser.newPage({ colorScheme, viewport: { width, height: 844 } });
      const loaded = [];
      visitor.on("request", (request) => request.url().includes("/console/") && loaded.push(new URL(request.url()).pathname));
      await visitor.route("http://website.test/**", (route) => {
        const path = new URL(route.request().url()).pathname;
        return route.fulfill({ path: join(out, path === "/" ? "index.html" : path) });
      });
      if (stored) await visitor.addInitScript((theme) => localStorage.setItem("theme", theme), stored);
      await visitor.goto("http://website.test/", { waitUntil: "networkidle" });
      assert.deepEqual(loaded, [`/console/status-${expected}.avif`]);
      const picture = visitor.getByRole("img", { name: /admin console.*example data/ });
      const [drawn, reserved] = await picture.evaluate((node) => {
        const part = [...node.parentElement.children].find((one) => one === node || matchMedia(one.media).matches);
        return [node.naturalHeight / node.naturalWidth, part.getAttribute("height") / part.getAttribute("width")];
      });
      assert.ok(Math.abs(drawn - reserved) < 0.001);
      await visitor.close();
    }
  });

  await t.test("a missing page has navigation, and shared links have a picture", async () => {
    await page.goto("http://website.test/404.html");
    await page.getByRole("heading", { level: 1 }).waitFor();
    assert.ok(await page.getByRole("banner").getByRole("link", { name: "gamja", exact: true }).isVisible());
    assert.equal(await page.getByRole("main").getByRole("link", { name: "Documentation" }).getAttribute("href"), "/docs/");
    for (const path of ["/", "/docs/", "/404.html"]) {
      await page.goto("http://website.test" + path);
      const meta = (name) => page.locator(`meta[property="og:${name}"]`).getAttribute("content");
      assert.ok(existsSync(join(out, await meta("image"))));
      assert.ok((await meta("title")) && (await meta("description")));
    }
  });

  const bundle = buildSync({
    stdin: {
      resolveDir: process.cwd(),
      loader: "jsx",
      contents: `
        import { BenchmarkCompareChart, RetrievalMetric } from "./app/components/docs/DocDiagrams";
        import { retrieval } from "./lib/retrieval";
        import { createRoot } from "react-dom/client";
        import { InstallTabs, INSTALL_TARGETS } from "./app/components/docs/InstallTabs";
        import { SiteHeader } from "./app/components/SiteHeader";
        import { BranchMap, VIEWS } from "./app/components/landing/BranchMap";
        import { CycleFrame, WriteReplicationCycle } from "./app/components/docs/cycles";

        // Only this isolated browser bundle sees the changed measurement.
        retrieval.pushdown.after = 4226;
        const root = createRoot(document.body);
        const [prod, exp, past] = VIEWS;
        const extra = { ...prod, id: "extra", label: "new", words: "inserted" };
        window.render = (ids, reorder) => root.render(
          <div>
            <SiteHeader />
            <section id="install">
              <InstallTabs targets={reorder
                ? [{id:"new", label:"Extra", code:"example", title:"Added"}, ...INSTALL_TARGETS.slice().reverse()]
                : INSTALL_TARGETS} />
            </section>
            <section id="branch-map"><BranchMap views={reorder ? [past, extra, exp, prod] : VIEWS} /></section>
            <section id="fixture">
              <CycleFrame diagramLabel="Fixture"
                steps={ids.map(id => ({id, title:id, headline:id, summary:""}))}
                renderDiagram={step => <output>{step.id}</output>} />
            </section>
            <section id="write"><WriteReplicationCycle /></section>
            <section id="retrieval-fixture">
              <RetrievalMetric workload="pushdown" field="speedup" />
              <BenchmarkCompareChart />
            </section>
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

  await t.test("changed pushdown QPS updates both the MDX metric and chart", async () => {
    const fixture = page.locator("#retrieval-fixture");
    assert.equal(await fixture.locator("code").textContent(), "2.00x");
    const chart = fixture.locator("li").filter({ hasText: "Multi-Partition Pushdown" });
    assert.ok((await chart.textContent()).includes("2.00x QPS"));
  });

  await t.test("open mobile, widen to desktop, return to mobile", async () => {
    const menu = page.getByRole("button", { name: "Menu" });
    const links = page.getByRole("navigation", { name: "Main" });
    assert.equal(await links.count(), 0);
    await menu.click();
    const close = page.getByRole("button", { name: "Close" });
    assert.equal(await close.getAttribute("aria-expanded"), "true");
    await links.getByRole("link", { name: "Benchmarks" }).waitFor();
    await page.setViewportSize({ width: 721, height: 800 });
    await page.locator("#site-menu").waitFor({ state: "detached" });
    await links.getByRole("link", { name: "Benchmarks" }).waitFor();
    assert.equal(await page.locator("[aria-controls=site-menu]").isVisible(), false);
    await page.setViewportSize({ width: 720, height: 800 });
    await menu.waitFor();
    assert.equal(await menu.getAttribute("aria-expanded"), "false");
    await menu.click();
    await page.keyboard.press("Escape");
    assert.equal(await menu.evaluate((node) => node === document.activeElement), true);
    assert.equal(await links.count(), 0);
  });

  await t.test("the branch switch changes maps, words, numbers and command by keyboard and by pointer", async () => {
    const map = page.locator("#branch-map");
    const read = async () => {
      const cells = await map.locator(".map-side").evaluateAll((sides) => sides.map((side) =>
        [...side.querySelectorAll("[data-kind]")].map((cell) => [cell.dataset.kind, cell.textContent])));
      const [left, right = []] = cells;
      return {
        words: await map.locator("[aria-live=polite]").textContent(),
        numbers: (await map.locator("dd").allTextContents()).map(Number),
        command: await map.locator("pre").textContent(),
        // Counted from the drawn cells, so the numbers cannot drift from the picture.
        drawn: [
          left.filter(([kind]) => kind === "shared").length,
          cells.flat().filter(([kind]) => kind === "written").length,
          new Set(cells.flat().map(([, block]) => block)).size,
        ],
        shared: right.every(([kind, block], at) => (kind === "shared") === (left[at][1] === block)),
      };
    };
    const motion = () => map.evaluate((node) => node.getAnimations({ subtree: true })
      .filter((a) => a instanceof CSSAnimation).map((a) => a.effect.getTiming().iterations));
    const exp = await read();
    assert.match(exp.words, /second root pointer/);
    assert.match(exp.command, /branch create exp-rag/);
    await map.getByRole("radio", { name: "branch: exp" }).focus();
    await page.keyboard.press("ArrowRight");
    assert.equal(await map.getByRole("radio", { name: "5 minutes ago" }).isChecked(), true);
    const past = await read();
    assert.match(past.words, /five minutes ago, read-only/);
    assert.match(past.command, /x-gamja-as-of/);
    await map.getByRole("radio", { name: "prod only" }).click();
    const prod = await read();
    assert.match(prod.words, /no branch yet/);
    for (const view of [exp, past, prod]) {
      assert.ok(guides.includes(view.command), view.command);
      assert.deepEqual(view.numbers, view.drawn);
      assert.ok(view.shared);
    }
    assert.ok(exp.numbers[1] > 0 && prod.numbers[1] === 0);
    // The maps move once after a change, and not at all with reduced motion.
    for (const reducedMotion of ["reduce", "no-preference", "reduce"]) {
      await map.getByRole("radio", { name: "prod only" }).click();
      await page.emulateMedia({ reducedMotion });
      assert.deepEqual(await motion(), []);
      await map.getByRole("radio", { name: "branch: exp" }).click();
      const moving = await motion();
      if (reducedMotion === "reduce") assert.deepEqual(moving, []);
      else assert.ok(moving.length > 0 && moving.every((count) => count === 1));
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
    await panel.getByRole("tab", { name: "Docker Compose" }).focus();
    await page.keyboard.press("ArrowRight");
    assert.equal(await panel.getByRole("tab", { selected: true }).textContent(), "Kubernetes Helm");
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
    const cut = page.locator("#branch-map");
    await cut.getByRole("radio", { name: "branch: exp" }).click();
    await page.evaluate(() => window.render(["a", "b"], true));
    await cut.getByText("new", { exact: true }).waitFor();
    assert.deepEqual(await cut.locator("label").allTextContents(), ["5 minutes ago", "new", "branch: exp", "prod only"]);
    assert.equal(await cut.getByRole("radio", { name: "branch: exp" }).isChecked(), true);
    await cut.getByRole("radio", { name: "new" }).click();
    assert.equal(await cut.locator("[aria-live=polite]").textContent(), "inserted");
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
        assert.equal(await frame.locator("output").textContent(), id);
        await frame.getByText("Next ›").click();
      }
      assert.equal(await frame.locator("output").textContent(), ids[0]);
      await frame.getByText("‹ Prev").click();
      assert.equal(await frame.locator("output").textContent(), ids.at(-1));
    }
    const write = page.locator("#write");
    for (const packet of ["PUT 4 MB", "WAL SYNC", "200 OK", "LRC 1.33x", "PUT 4 MB"]) {
      await write.getByText(packet, { exact: true }).waitFor();
      await write.getByText("Next ›").click();
    }
  });
});

test("every internal link and anchor in the export has a target", () => {
  const read = (file) => readFileSync(file, "utf8");
  for (const file of globSync(join(out, "**/*.html"))) {
    for (const [, href] of read(file).matchAll(/<a [^>]*?href="([^"]+)"/g)) {
      const { host, pathname, hash } = new URL(href, "http://site/" + file.slice(out.length).replace(/^\/|index\.html$/g, ""));
      if (host !== "site") continue;
      const target = join(out, pathname.endsWith("/") ? pathname + "index.html" : pathname);
      assert.ok(existsSync(target), file + " -> " + href);
      if (hash) assert.ok(read(target).includes('id="' + decodeURIComponent(hash.slice(1)) + '"'), file + " -> " + href);
    }
  }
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
  const provider = JSON.parse(guide.match(/rag provider create --spec '([^']+)'/)[1]);
  assert.ok(commands[1].includes("--provider-id " + provider.provider_id));
  assert.equal(provider.dims, dense.Dimension);
  assert.equal(query.TableName, table.TableName);
  assert.equal(query.DenseIndex, dense.IndexName);
  assert.equal(query.SparseIndex, sparse.IndexName);
  assert.equal(query.DenseVector.length, dense.Dimension);
  assert.equal(query.PayloadFilter.Eq.attribute, table.PayloadIndexes[0].Attribute);
});

test("Compose examples use published Edge listeners, profiles and separate sessions", () => {
  const deploy = (file) => readFileSync(join(__dirname, "../../../tools/deploy/docker", file), "utf8");
  const compose = deploy("compose.yaml");
  const routing = deploy("README.md").split("\n");
  const service = (name, yaml = compose) => {
    const block = yaml.split("\n  " + name + ":\n")[1];
    assert.ok(block, name);
    return block.split(/\n  \S/)[0];
  };
  const portal = (role, hostKey, portKey, upstream) => {
    const edge = service("gamja-edge-" + role);
    const row = routing.find((line) => line.startsWith("| ") && line.includes(portKey));
    assert.ok(row.includes("gamja-edge-" + role) && row.includes(upstream), row);
    const url = new URL(row.match(/default `(https:\/\/[\w.]+:\d+)/)[1]);
    assert.ok(edge.includes("--role, " + role));
    assert.ok(edge.includes("${" + hostKey + ":-" + url.hostname + "}"));
    assert.ok(edge.includes(":${" + portKey + ":-" + (url.port || 443) + "}:8443"));
    const ca = "./local-" + role + "-ca.crt";
    assert.ok(routing.some((line) => line.includes("--cacert " + ca + " " + url.origin + "/console/")));
    return url.origin;
  };
  const data = portal("data", "GAMJA_PUBLIC_HOST", "GAMJA_HTTPS_PORT", "gamja-console-user");
  const control = portal("control", "GAMJA_ADMIN_HOST", "GAMJA_EDGE_CONTROL_HTTPS_PORT", "gamja-console-admin");
  for (const gateway of ["gamja-gw-table", "gamja-gw-s3", "gamja-gw-registry", "gamja-id"]) {
    assert.ok(
      routing.some((row) => row.startsWith("| Data port |") && row.includes("gamja-edge-data") && row.includes(gateway + ":")),
      gateway,
    );
  }

  const guide = (name) => {
    const text = readFileSync("content/docs/" + name + ".mdx", "utf8").replace(/\\\n\s*/g, " ");
    assert.doesNotMatch(text, /http:\/\/|:(?:8000|8080|8082|8084|9000|5000)\b|\.\/local-ca\.crt/);
    return text;
  };
  const profile = (text, gateway) => {
    const block = service(gateway);
    const name = block.match(/profiles: \[([\w-]+)\]/)[1];
    assert.ok(text.includes("--profile " + name), name);
    assert.ok(text.includes(block.match(/GAMJA_JOIN_TOKEN: .*?\{(\w+)/)[1]), gateway);
  };

  const tables = guide("tables-vector-rag");
  const branches = guide("branching-time-travel");
  for (const [text, services] of [
    [tables, ["dynamodb", "gamjavector"]],
    [branches, ["s3", "s3", "gamjavector"]],
  ]) {
    profile(text, "gamja-gw-table");
    const requests = text.match(/^curl .+$/gm);
    assert.equal(requests.length, services.length);
    requests.forEach((request, i) => {
      const scope = services[i];
      const path = scope === "s3" ? "/docs/dr-runbook.pdf" : "/";
      assert.equal(request.match(/https?:\/\/\S+/)[0], data + path);
      assert.ok(request.includes("--cacert ./local-data-ca.crt"));
      assert.ok(request.includes('--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY"'));
      assert.ok(request.includes("--aws-sigv4 aws:amz:us-east-1:" + scope));
      if (scope === "dynamodb") assert.ok(request.includes("X-Amz-Target: DynamoDB_20120810.CreateTable"));
      if (scope === "gamjavector") assert.ok(request.includes("X-Amz-Target: GamjaVector_20260101.HybridSearch"));
    });
  }

  const [current, history] = branches.match(/^curl .+$/gm);
  assert.ok(current.includes('x-gamja-branch: main'));
  assert.ok(history.includes('x-gamja-branch: main'));
  assert.ok(history.includes('x-gamja-as-of: $AS_OF_MS'));

  const mount = guide("s3-gpu-mount");
  profile(mount, "gamja-gw-nfs");
  profile(mount, "gamja-gw-registry");
  assert.ok(mount.includes("User Portal at `" + data + "/console/`"));
  assert.ok(mount.includes("/console/api/user/projections/create"));
  const uploads = mount.match(/^aws .+$/gm);
  assert.equal(uploads.length, 2);
  for (const upload of uploads) assert.ok(upload.includes("--endpoint-url " + data + " --ca-bundle ./local-data-ca.crt"));
  assert.ok(mount.includes("repo=" + data + "/v2/models/llama"));
  assert.equal(mount.match(/--netrc --cacert \.\/local-data-ca\.crt/g).length, 2);
  assert.ok(service("gamja-gw-nfs").includes("GAMJA_NFS_PORT:-2049}:2049"));
  assert.ok(mount.includes("port=2049 127.0.0.1:/proj/train-s3"));

  const security = guide("security-ransomware");
  profile(security, "gamja-id");
  assert.ok(security.includes("`" + data + "/sts` using `./local-data-ca.crt`"));
  assert.ok(security.includes("Admin Console at `" + control + "/console/`"));
  assert.equal(security.match(/^admin=(\S+)$/m)[1], control);
  const overlay = deploy("compose.autopilot.yaml");
  assert.ok(service("gamja-console-admin", overlay).includes("GAMJA_AUTOPILOT_URL: https://gamja-autopilot:"));
  assert.ok(security.includes("-f compose.yaml -f compose.autopilot.yaml"));
  assert.ok(security.includes("GAMJA_AUTOPILOT_JOIN_TOKEN"));
  assert.match(security, /csrf=\$\(jq .*?\.csrf_token/s);
  assert.ok(security.includes("expected_policy_revision: .policy_revision"));
  const calls = security.match(/curl .+$/gm);
  const paths = calls.map((call) => call.match(/"\$admin([^"]+)"/)[1]);
  assert.deepEqual(paths, [
    "/auth/local/login",
    "/console/api/admin/shield/status",
    "/console/api/admin/shield/policy",
    "/console/api/autopilot/mode",
    "/console/api/autopilot/ask",
  ]);
  calls.forEach((call, i) => {
    const login = paths[i] === "/auth/local/login";
    assert.ok(call.includes("--cacert ./local-control-ca.crt"));
    assert.ok(call.includes(login ? '-c "$jar"' : '-b "$jar"'));
    if (paths[i] === "/console/api/admin/shield/status") return;
    assert.ok(call.includes('-H "Origin: $admin"'));
    assert.match(call, / (--data-binary|-d) /);
    if (!login) assert.ok(call.includes('-H "X-CSRF-Token: $csrf"'));
  });
});

test("branch guide selects a single pinned S3 timestamp before releasing the fork", () => {
  const branches = readFileSync("content/docs/branching-time-travel.mdx", "utf8");
  const data = "https://localhost";
  const bucket = new URL(branches.match(/https:\/\/localhost\/\S+/)[0]).pathname.split("/")[1];
  const script = branches.split("### 2.")[1].split("```sh\n")[1].split("```")[0];
  const run = (members, failRead = "") => require("node:child_process").spawnSync("sh", ["-c", `
    gamja() {
      echo "$*" >&2
      printf '%s\\n' "$SNAPSHOT"
    }
    curl() {
      echo "$*" >&2
      case "$*" in *x-gamja-as-of*) [ -z "$FAIL_READ" ] ;; esac
    }
    ${script}
  `], {
    encoding: "utf8",
    env: { PATH: process.env.PATH, GAMJA_ADDR: data, SNAPSHOT: JSON.stringify({ members }), FAIL_READ: failRead },
  });
  const member = { service: "s3", resource: bucket, base_timestamp_ms: 123 };
  const other = { ...member, resource: "other", base_timestamp_ms: 456 };
  const table = { ...member, service: "table", base_timestamp_ms: 789 };
  const result = run([other, member, table]);
  assert.equal(result.status, 0, result.stderr);
  const calls = result.stderr.trim().split("\n");
  assert.equal(calls.length, 4);
  assert.ok(calls[0].includes("--include s3:" + bucket));
  assert.ok(calls[0].includes("--addr " + data));
  assert.ok(!calls[1].includes("x-gamja-as-of"));
  assert.ok(calls[2].includes("x-gamja-as-of: 123 "));
  assert.ok(calls[3].includes("branch delete runbook-snapshot"));
  for (const members of [[], [other, table], [member, member], ...[null, 0, -1, 1.5, "123"].map(
    (base_timestamp_ms) => [{ ...member, base_timestamp_ms }],
  )]) {
    const invalid = run(members);
    assert.notEqual(invalid.status, 0);
    assert.doesNotMatch(invalid.stderr, /aws-sigv4|branch delete/);
  }
  const failed = run([member], "yes");
  assert.notEqual(failed.status, 0);
  assert.match(failed.stderr, /x-gamja-as-of: 123 /);
  assert.doesNotMatch(failed.stderr, /branch delete/);
});
