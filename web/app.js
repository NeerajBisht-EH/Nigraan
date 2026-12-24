"use strict";

// Everything from the feeds is untrusted text. It is only ever added with
// textContent / createTextNode, never as HTML.

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== ""));
  return node;
}

function svg(tag, attrs = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

async function api(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    // the browser's own words ("Failed to fetch") don't tell anyone what to do
    throw new Error("Cannot reach Nigraan. Check that the terminal running it is still open.");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

const number = (n) => Number(n || 0).toLocaleString();

function ago(seconds) {
  if (!seconds) return "not yet";
  const gap = Math.max(0, Math.round(Date.now() / 1000 - seconds));
  if (gap < 60) return `${gap}s ago`;
  if (gap < 3600) return `${Math.floor(gap / 60)} min ago`;
  if (gap < 86400) return `${Math.floor(gap / 3600)} h ago`;
  return `${Math.floor(gap / 86400)} d ago`;
}

let toastTimer;
function toast(message) {
  const box = $("#toast");
  box.textContent = message;
  box.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.remove("show"), 2600);
}

const PINK_SOURCES = new Set(["OpenPhish", "Phishing Army", "URLhaus"]);
const tag = (source) => el("span", {
  class: `tag${PINK_SOURCES.has(source) ? " pink" : source === "CISA KEV" ? " plain" : ""}`,
}, source);

// ---------- navigation ----------

const VIEWS = ["overview", "investigate", "feeds", "sources"];

function showView() {
  const name = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  for (const view of VIEWS) $(`#view-${view}`).hidden = view !== name;
  for (const link of $$("nav a")) {
    if (link.dataset.view === name) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (name === "investigate") loadHistory();
  if (name === "feeds") loadFeed();
  if (name === "sources") loadSources();
  window.scrollTo(0, 0);
}

// ---------- overview ----------

let examplePhish = "";
let seenNewest = null;

function renderStats(data) {
  const t = data.by_type;
  const cards = [
    ["Indicators watched", data.total, `from ${data.online} live lists`],
    ["Phishing addresses", (t.domain || 0) + (t.url || 0), "bad domains and links"],
    ["Attacking IPs", (t.ipv4 || 0) + (t.cidr || 0), "addresses and networks"],
    ["Flaws under attack", t.cve || 0, "CVEs exploited for real"],
  ];
  $("#stats").replaceChildren(...cards.map(([label, value, note]) =>
    el("div", { class: "stat" }, el("span", {}, label), el("b", {}, number(value)), el("small", {}, note))));
}

function renderNewest(rows) {
  const list = $("#newest");
  if (!rows.length) {
    list.replaceChildren(el("li", { class: "placeholder" },
      "Downloading the live lists for the first time…"));
    return;
  }
  list.replaceChildren(...rows.map((row) => {
    const fresh = seenNewest && !seenNewest.has(row.value);
    return el("li", fresh ? { class: "fresh" } : {},
      el("button", { class: "entry", type: "button", title: "Investigate", onclick: () => investigate(row.value, row.type) },
        tag(row.feed),
        el("span", { class: "ioc" }, row.shown),
        el("span", { class: "what" }, row.seen ? `${row.label} · ${row.seen}` : row.label)));
  }));
  seenNewest = new Set(rows.map((r) => r.value));
}

function renderDonut(data) {
  const t = data.by_type;
  const parts = [
    ["Phishing domains", t.domain || 0, "#EE9BB5"],
    ["Bad links", t.url || 0, "#C2487A"],
    ["IPs and networks", (t.ipv4 || 0) + (t.cidr || 0), "#7E9BE6"],
    ["Exploited CVEs", t.cve || 0, "#2F4C9C"],
    ["Malware files", (t.md5 || 0) + (t.sha1 || 0) + (t.sha256 || 0), "#C9B6E8"],
  ].filter((p) => p[1]);
  const total = parts.reduce((sum, p) => sum + p[1], 0) || 1;
  const radius = 66;
  const length = 2 * Math.PI * radius;
  let offset = 0;
  const chart = $("#donut");
  chart.replaceChildren(svg("circle", { cx: 80, cy: 80, r: radius, fill: "none", stroke: "#F1EAE3", "stroke-width": 20 }));
  for (const [, value, color] of parts) {
    // every slice stays visible, however small
    const slice = Math.max(3, (value / total) * length);
    chart.append(svg("circle", {
      cx: 80, cy: 80, r: radius, fill: "none", stroke: color, "stroke-width": 20,
      "stroke-dasharray": `${slice} ${length - slice}`, "stroke-dashoffset": -offset,
      transform: "rotate(-90 80 80)",
    }));
    offset += (value / total) * length;
  }
  const big = svg("text", { x: 80, y: 82, class: "big" });
  big.textContent = total >= 1000 ? `${Math.round(total / 1000)}k` : String(total);
  const small = svg("text", { x: 80, y: 99, class: "small" });
  small.textContent = "indicators";
  chart.append(big, small);
  $("#legend").replaceChildren(...parts.map(([label, value, color]) => {
    const dot = el("i");
    dot.style.background = color;
    return el("li", {}, dot, label, el("b", {}, number(value)));
  }));
}

function renderBrands(brands) {
  const top = brands.length ? brands[0][1] : 1;
  $("#brands").replaceChildren(...brands.map(([name, count]) => {
    const fill = el("i");
    fill.style.width = `${Math.max(4, (count / top) * 100)}%`;
    return el("li", {}, el("span", {}, name), el("span", { class: "bar" }, fill), el("span", {}, number(count)));
  }));
}

function renderFlaws(flaws) {
  $("#flaws").replaceChildren(...flaws.map((flaw) =>
    el("button", { class: "flaw", type: "button", onclick: () => investigate(flaw.value) },
      el("b", {}, flaw.value),
      el("p", {}, flaw.name || flaw.label),
      el("small", {}, `Added ${flaw.seen}`,
        flaw.ransomware === "yes" ? el("span", { class: "tag pink" }, "Used by ransomware") : null))));
}

const EXAMPLES = [
  ["EICAR test file", () => "44d88612fea8a8f36de82e1278abb02f"],
  ["Log4Shell", () => "CVE-2021-44228"],
  ["A live phishing link", () => examplePhish],
  ["Google DNS", () => "8.8.8.8"],
];

function renderExamples() {
  for (const box of $$("[data-examples]")) {
    box.replaceChildren("Try:", ...EXAMPLES.filter(([, value]) => value()).map(([label, value]) =>
      el("button", { type: "button", onclick: () => investigate(value()) }, label)));
  }
}

function renderLive(feeds) {
  const online = feeds.filter((f) => f.state === "online").length;
  const failing = feeds.filter((f) => f.state === "error").length;
  const newest = Math.max(0, ...feeds.map((f) => f.updated));
  const pill = $("#live");
  pill.className = `live ${online ? "on" : failing ? "off" : ""}`;
  $("#live-text").textContent = online
    ? `${online} lists live · ${ago(newest)}`
    : failing ? "Lists unreachable" : "Downloading lists…";
}

let overviewTimer;
let listStamp = "";

async function loadOverview() {
  clearTimeout(overviewTimer);
  let wait = 30000;
  try {
    const data = await api("/api/overview");
    renderLive(data.feeds);
    renderStats(data);
    renderNewest(data.newest);
    renderDonut(data);
    renderBrands(data.brands);
    renderFlaws(data.flaws);
    fillSourceFilter(data.feeds);
    const stamp = data.feeds.map((f) => f.updated).join();
    if (listStamp && stamp !== listStamp) { // new lists arrived: update the open page too
      if (!$("#view-feeds").hidden) loadFeed();
      if (!$("#view-sources").hidden) loadSources();
    }
    listStamp = stamp;
    if (!data.total) wait = 3000;
    if (!examplePhish) {
      const phish = await api("/api/feed?feed=openphish&limit=1");
      if (phish.rows.length) examplePhish = phish.rows[0].value;
      renderExamples();
    }
  } catch {
    $("#live").className = "live off";
    $("#live-text").textContent = "Server not reachable";
    wait = 5000;
  }
  overviewTimer = setTimeout(loadOverview, wait);
}

// ---------- investigate ----------

const STATES = { listed: "Flagged", clean: "Not listed", info: "Context", unknown: "No data", error: "Failed", skipped: "Not asked" };
const slug = (verdict) => `v-${verdict.toLowerCase().replace(" ", "-")}`;
let checking = false;

async function investigate(value, type) {
  value = String(value || "").trim();
  if (!value || checking) return;
  if (type === "cidr") value = value.split("/")[0];
  checking = true;
  for (const input of $$("[data-ask] input")) input.value = value;
  for (const button of $$("[data-ask] button")) button.disabled = true;
  if (location.hash !== "#investigate") location.hash = "#investigate";
  $("#result").replaceChildren(el("div", { class: "empty loading" },
    eyeIcon(), el("h2", {}, "Nigraan is looking…"), el("p", {}, "Asking every source that understands this.")));
  try {
    const report = await api("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nigraan": "1" },
      body: JSON.stringify({ ioc: value }),
    });
    renderReport(report);
    // show the safe, unclickable spelling once we have the answer
    for (const input of $$("[data-ask] input")) input.value = report.defanged;
    loadHistory();
  } catch (error) {
    $("#result").replaceChildren(el("div", { class: "empty" },
      el("h2", {}, "Could not check that"), el("p", {}, error.message)));
  } finally {
    checking = false;
    for (const button of $$("[data-ask] button")) button.disabled = false;
  }
}

function eyeIcon() {
  return svg("svg", { viewBox: "0 0 48 48", class: "eye-blink", "aria-hidden": "true" },
    svg("path", { d: "M4 24q20-24 40 0q-20 24-40 0z", fill: "#FFFCF7", stroke: "#3B5DBB", "stroke-width": 3 }),
    svg("circle", { cx: 24, cy: 24, r: 8, fill: "#E77FA3" }));
}

function gauge(score) {
  const length = 2 * Math.PI * 66;
  const value = svg("circle", { class: "value", cx: 80, cy: 80, r: 66, "stroke-dasharray": `${(score / 100) * length} ${length}` });
  if (!score) value.style.display = "none";
  const big = svg("text", { x: 80, y: 90, class: "number" });
  big.textContent = score;
  const of = svg("text", { x: 80, y: 109, class: "of" });
  of.textContent = "risk out of 100";
  return svg("svg", { viewBox: "0 0 160 160", class: "gauge", role: "img", "aria-label": `Risk ${score} out of 100` },
    svg("circle", { class: "track", cx: 80, cy: 80, r: 66 }), value, big, of);
}

function asText(report) {
  return [
    `Nigraan report, ${report.timestamp.replace("T", " ").replace("+00:00", " UTC")}`,
    `Indicator: ${report.defanged} (${report.ioc_type})`,
    `Verdict: ${report.verdict} (risk ${report.risk_score}/100), flagged by ${report.flagged} of ${report.answered} source(s)`,
    `Action: ${report.advice}`,
    "Evidence:",
    ...report.findings.map((f) => ` - ${f.source} [${STATES[f.status]}${f.score ? `, ${f.score}` : ""}]: ${f.summary}`),
  ].join("\n");
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = el("textarea", {});
    area.value = text;
    document.body.append(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    if (!copied) return toast("Your browser blocked copying. Use Download instead.");
  }
  toast("Report copied. Paste it into your ticket.");
}

function download(report) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  el("a", { href: url, download: `nigraan-${report.ioc_type}-report.json` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function findingCard(found) {
  const details = Object.entries(found.details).flatMap(([name, value]) => [
    el("dt", {}, name.replaceAll("_", " ")),
    el("dd", {}, Array.isArray(value) ? value.join(", ") : value),
  ]);
  const link = found.link && found.link.startsWith("https://")
    ? el("a", { href: found.link, target: "_blank", rel: "noopener noreferrer" }, `${found.link_label} ↗`)
    : null;
  return el("article", { class: `card finding ${found.status}` },
    el("header", {},
      el("h3", {}, found.source),
      el("span", { class: "state" }, STATES[found.status]),
      found.score ? el("span", { class: "score" }, String(found.score)) : null),
    el("p", {}, found.summary),
    details.length ? el("dl", {}, ...details) : null,
    link);
}

function renderReport(report) {
  const counted = report.answered
    ? `flagged by ${report.flagged} of ${report.answered} source${report.answered > 1 ? "s" : ""}`
    : "no source answered";
  $("#result").replaceChildren(
    el("article", { class: `verdict ${slug(report.verdict)}` },
      gauge(report.risk_score),
      el("div", {},
        el("span", { class: "badge" }, report.verdict),
        el("h2", {}, report.defanged),
        el("p", { class: "meta" }, `${report.ioc_type.toUpperCase()} · ${counted} · ${new Date(report.timestamp).toLocaleString()}`),
        el("p", { class: "advice" }, report.advice),
        el("div", { class: "actions" },
          el("button", { type: "button", onclick: () => copyText(asText(report)) }, "Copy report"),
          el("button", { type: "button", class: "ghost", onclick: () => download(report) }, "Download JSON")))),
    el("div", { class: "findings" }, ...report.findings.map(findingCard)));
}

async function loadHistory() {
  let reports = [];
  try { reports = await api("/api/history"); } catch { return; }
  $("#history").replaceChildren(...(reports.length
    ? reports.map((report) => el("li", {},
      el("button", { type: "button", onclick: () => renderReport(report) },
        el("span", { class: "ioc" }, report.defanged),
        el("span", { class: `badge ${slug(report.verdict)}` }, report.verdict),
        el("small", {}, ago(Date.parse(report.timestamp) / 1000)))))
    : [el("li", { class: "placeholder" }, "Your checks will appear here.")]));
}

// ---------- live feeds ----------

const filters = { kind: "", feed: "", q: "", limit: 50 };
let feedRequest = 0;

function fillSourceFilter(feeds) {
  const select = $("#source");
  if (select.options.length > 1) return;
  select.append(...feeds.filter((f) => f.state !== "needs-key").map((f) => el("option", { value: f.key }, f.name)));
}

async function loadFeed() {
  const request = ++feedRequest;
  let data;
  try {
    data = await api(`/api/feed?${new URLSearchParams(filters)}`);
  } catch { return; }
  if (request !== feedRequest) return; // a newer search has started
  $("#feed-count").textContent = `${number(data.total)} list entries match, new arrivals first.`;
  $("#rows").replaceChildren(...(data.rows.length
    ? data.rows.map((row) => el("tr", {},
      el("td", {}, tag(row.feed)),
      el("td", { class: "ioc" }, row.shown),
      el("td", {}, row.label),
      el("td", { class: "date" }, row.seen || "–"),
      el("td", {}, el("button", { type: "button", class: "ghost", onclick: () => investigate(row.value, row.type) }, "Check"))))
    : [el("tr", {}, el("td", { colspan: 5, class: "placeholder" },
      filters.kind === "hash" ? "File hashes come from ThreatFox, which needs a free abuse.ch key (see Sources)." : "Nothing matches."))]));
  $("#more").hidden = data.rows.length >= data.total || filters.limit >= 1000;
}

// ---------- sources ----------

async function loadSources() {
  let data;
  try { data = await api("/api/sources"); } catch { return; }
  const labels = { online: "Live", error: "Failing", "needs-key": "Needs free key", waiting: "Waiting" };
  $("#feed-cards").replaceChildren(...data.feeds.map((feed) => {
    const every = feed.every < 3600 ? `${feed.every / 60} min` : `${feed.every / 3600} h`;
    return el("article", { class: "card source" },
      el("header", {}, el("h3", {}, feed.name), el("span", { class: `state-pill ${feed.state}` }, labels[feed.state])),
      el("p", {}, feed.meaning),
      el("span", { class: "count" }, feed.count ? number(feed.count) : "–"),
      feed.state === "needs-key" ? el("p", {}, "Add ABUSECH_AUTH_KEY to your .env file.") : null,
      feed.error ? el("p", {}, `${feed.error}. Showing the last good copy.`) : null,
      el("footer", {},
        el("span", {}, `${feed.updated ? `Updated ${ago(feed.updated)}` : "Not downloaded yet"} · every ${every}`),
        el("a", { href: feed.home, target: "_blank", rel: "noopener noreferrer" }, "Provider ↗")));
  }));
  $("#service-cards").replaceChildren(...data.services.map((service) =>
    el("article", { class: "card source" },
      el("header", {}, el("h3", {}, service.name),
        el("span", { class: `state-pill ${service.ready ? "online" : "needs-key"}` }, service.ready ? "Ready" : "Off")),
      el("p", {}, service.meaning),
      service.ready ? null : el("p", {}, `Add ${service.setting} to your .env file.`))));
}

// ---------- start ----------

for (const form of $$("[data-ask]")) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    investigate(form.elements.ioc.value);
  });
}
$("#kind").addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  for (const other of $$("#kind button")) other.classList.toggle("on", other === button);
  Object.assign(filters, { kind: button.dataset.kind, limit: 50 });
  loadFeed();
});
$("#source").addEventListener("change", (event) => {
  Object.assign(filters, { feed: event.target.value, limit: 50 });
  loadFeed();
});
let typing;
$("#search").addEventListener("input", (event) => {
  clearTimeout(typing);
  typing = setTimeout(() => {
    Object.assign(filters, { q: event.target.value.trim(), limit: 50 });
    loadFeed();
  }, 250);
});
$("#more").addEventListener("click", () => {
  filters.limit += 100;
  loadFeed();
});

window.addEventListener("hashchange", showView);
renderExamples();
showView();
loadOverview();
