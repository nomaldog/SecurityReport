"use strict";
const $ = (id) => document.getElementById(id);
const report = JSON.parse($("data").textContent);
const cards = report.cards;
const today = report.at.slice(0, 10);
const dateLabel = (t) => (t ? t.slice(5, 10).replace("-", "/") : "—");
const clock = (t) => (t ? t.slice(11, 16) : "");
const shortTime = (t) => (t.startsWith(today) ? clock(t) : dateLabel(t) + " " + clock(t));
const fullTime = (t) => (t ? t.slice(0, 16).replaceAll("-", "/").replace("T", " ") : "—");
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
const paths = {
  search: "M21 21l-5-5M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0",
  chevron: "m9 5 7 7-7 7",
  prev: "m15 5-7 7 7 7",
  x: "M6 6l12 12M6 18 18 6",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  urgent: "m10.3 4-8 14a2 2 0 0 0 1.7 3h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0ZM12 9v4m0 3.6v.2",
  alert: "M13.5 2 4 14h7l-.5 8L20 10h-7l.5-8Z",
  priority: "M12 3 2 8l10 5 10-5-10-5ZM2 13l10 5 10-5M2 17.5l10 5 10-5",
  daily: "M8 4H5a1 1 0 0 0-1 1v15a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V5a1 1 0 0 0-1-1h-3M8 2h8v4H8zM8 11h8m-8 5h6",
  calendar:
    "M4 5h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1ZM7 3v4m10-4v4M3 10h18M8 14h.5m3.5 0h.5m3.5 0h.5M8 17.5h.5m3.5 0h.5",
  system: "M3 4h18v6H3zM3 14h18v6H3zM6 7h.1M6 17h.1",
  time: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l3 2",
  check: "m5 12 4 4L19 6",
  package: "m12 2 9 5v10l-9 5-9-5V7l9-5ZM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5",
  agenda: "M9 6h12M9 12h12M9 18h12M3 6h1M3 12h1M3 18h1",
};
function icon(name, size = 18) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
}
document.querySelectorAll("[data-icon]").forEach((el) => (el.innerHTML = icon(el.dataset.icon)));
const panels = {
  urgent: ["緊急", "100 点"],
  alert: ["警告", "70〜99点・修正版公開など"],
  priority: ["優先確認", "60〜69 点"],
  daily: ["日次確認", "40〜59 点"],
};
function level(c) {
  if (c.score === 100) return "urgent";
  if (c.score >= 70 || c.highlight === "修正版公開" || c.weekPeak >= 70 || c.followup) return "alert";
  return c.score >= 60 ? "priority" : "daily";
}
const feeds = Object.entries(report.feeds)
  .filter(([id]) => id !== "x")
  .map(([, feed]) => feed);
const failed = [...feeds, report.trends.rss, report.trends.csv].filter((f) => f.error && f.error !== "未接続");
$("demo").hidden = !report.demo;
$("asof").innerHTML = `情報収集 <strong>${esc(fullTime(report.collectedAt))}</strong><small>JST</small>`;
$("status").innerHTML =
  `<b class="dot ${failed.length ? "issue" : ""}"></b>取得状況${failed.length ? " ・欠測 " + failed.length + " 件" : ""} ${icon("chevron", 14)}`;

const state = {
  scope: report.inventory ? "影響あり" : "すべて",
  period: "week",
  review: "",
  kind: 0,
  calendar: false,
  date: "",
  month: today.slice(0, 7),
  search: "",
  pages: {},
};
const scopes = report.inventory ? ["影響あり", "対象外", "未登録", "すべて"] : ["すべて"];
const lookup = new Map();
cards.forEach((c, i) => {
  c.index = i;
  c.ids = c.details.filter((d) => d.id.startsWith("CVE-")).map((d) => d.id);
  c.search = [...c.products, ...c.ids, ...c.systems.map((a) => a.system), ...c.fixed].join(" ").toLowerCase();
  lookup.set(i, c);
});
const eventDate = (c) => (c.planned || c.released).slice(0, 10);
function pager(key, total, capacity) {
  const count = Math.max(1, Math.ceil(total / capacity));
  const page = (state.pages[key] = Math.min(count - 1, Math.max(0, state.pages[key] || 0)));
  if (count < 2) return "";
  return `<div class="pager"><span>${page + 1} / ${count}</span>
    <button aria-label="前のページ" data-page="${key}" data-dir="-1" ${page === 0 ? "disabled" : ""}>${icon("prev", 15)}</button>
    <button aria-label="次のページ" data-page="${key}" data-dir="1" ${page + 1 === count ? "disabled" : ""}>${icon("chevron", 15)}</button></div>`;
}
function sys(c) {
  const targets = c.systems.filter((s) => s.status !== "対象外");
  if (!targets.length) return c.scope;
  const names = [...new Set(targets.map((s) => s.system))];
  return (
    names[0] +
    (names.length > 1 ? " ほか" + (names.length - 1) + "件" : "") +
    (targets[0].status === "要確認" ? "（要確認）" : "")
  );
}
const product = (c) =>
  c.products[0] + (c.products.length > 1 ? " ほか" + (c.products.length - 1) + "製品" : "");
const ids = (c) =>
  c.ids.length
    ? c.ids[0] + (c.ids.length > 1 ? " +" + (c.ids.length - 1) : "")
    : c.planned
      ? "公開予告"
      : "CVE 未確定";
const fix = (c) => c.fixed[0] + (c.fixed.length > 1 ? " ほか" : "");
const revision = (c) => c.followup || c.highlight === "修正版公開";
const since = () =>
  $("comparison").value === "previous"
    ? Date.parse(report.previousAt)
    : Date.parse(report.at) - Number($("comparison").value) * 3600000;

if (!report.previousAt || Date.parse(report.at) - Date.parse(report.previousAt) > 168 * 3600000) {
  $("comparison").options[0].disabled = true;
  $("comparison").value = "24";
}
let changed = [];
function drawChanges(items) {
  const start = since();
  changed = [];
  for (const c of items) {
    c.recent = (c.changes || []).filter((e) => Date.parse(e.at) > start);
    if (c.recent.length) changed.push(c);
  }
  const count = changed.filter((c) => c.recent.some((e) => e.kind === "新規")).length;
  $("changes").innerHTML = `新規 <b>${count}</b> 更新 <b>${changed.length - count}</b> ${icon("chevron", 15)}`;
}
const changeNames = (events) => [...new Set(events.map((e) => e.kind))].join("・");
$("changes").onclick = () => {
  const intro =
    $("comparison").value === "previous"
      ? fullTime(report.previousAt) + " の収集後"
      : $("comparison").selectedOptions[0].text;
  const rows = changed
    .map(
      (c) => `<button class="cross" data-related="${c.index}">
    <strong>${panels[level(c)][0]}　${esc(product(c))}</strong>
    ${esc(changeNames(c.recent))} ${icon("chevron", 16)}</button>`,
    )
    .join("");
  modal(
    "公式情報の変化",
    `<p>${esc(intro)} ・ ${changed.length}件</p>
    <p class="subtle">表示範囲内の全区分が対象です。収集時の記録で比較し、同じ案件の新規と更新は新規にまとめます。初回同期分の取り込み、記録開始前や欠測中の変化は含みません。</p>
    ${rows || "<p>該当する変化の記録はありません。</p>"}`,
  );
};
function dateNote(c) {
  const event = c.recent[0];
  if (event) return "検知 " + shortTime(event.at);
  if (c.planned) return "予定 " + dateLabel(c.planned);
  if (c.released && (revision(c) || c.released === c.activeAt)) return "公開 " + dateLabel(c.released);
  if (c.activeAt) return (c.activeKind || "最終情報") + " " + dateLabel(c.activeAt);
  return c.baseline ? "初回同期" : "検知 " + shortTime(c.detected);
}
function repair(c) {
  const label = revision(c)
    ? "修正版公開"
    : c.fixed.length
      ? "修正版あり"
      : c.planned
        ? "公開予定"
        : "修正版未確認";
  return `<b class="repair ${revision(c) || c.fixed.length ? "ready" : ""}">${label}</b>`;
}
const noRows = `<div class="empty">${icon("check")}該当する案件はありません</div>`;
function cardRow(c, hot) {
  const heading = product(c);
  const score = c.score === 100 ? "" : `<span class="score">${c.score}<small>点</small></span>`;
  const changes = changeNames(c.recent.filter((e) => !(e.kind === "修正版公開" && revision(c))));
  const mark = changes ? `<b class="tag">${esc(changes)}</b>` : "";
  const system = report.inventory ? `<span class="affected">${icon("system", 14)}${esc(sys(c))}</span>` : "";
  const time = `<time class="when">${esc(dateNote(c))}</time>`;
  const name = `<strong>${esc(heading)}</strong>`;
  const why = `<span class="why">${esc(c.reason)}</span>`;
  const version = c.fixed.length ? `<span class="version">${esc(fix(c))}</span>` : "";
  const reference = `<span class="reference">${esc(ids(c))}</span>`;
  const body = hot
    ? `<span class="cardText">
    <span class="headline">${name}${repair(c)}</span>
    <span class="reason">${mark}${c.score < 70 && !revision(c) ? '<b class="tag">週内に警告</b>' : ""}${why}</span>
    <span class="meta">${reference}${version}${system}${time}</span>
    </span>`
    : `<span class="lineName">${name}${system}</span>
    <span>${mark}${why}</span>${reference}
    <span class="fix">${repair(c)}${version}</span>${time}`;
  return `<button class="${hot ? "summary" : "line"}" data-card="${c.index}">
    ${score}${body}<span class="arrow">${icon("chevron", 16)}</span></button>`;
}
function drawHot(key, items) {
  const [title, range] = panels[key];
  $(key).innerHTML = `<div class="section-title">${icon(key, 20)}<h2>${title}</h2>
    <span class="count">${items.length}</span><span class="range">${range}</span></div>
    <div class="rows">${items.map((c) => cardRow(c, true)).join("") || noRows}</div>`;
}
function reviewRows(items, daily) {
  const lines = (array) => array.map((c) => cardRow(c, false)).join("");
  if (!daily) return lines(items);
  const groups = new Map();
  for (const c of items) {
    const key = JSON.stringify([...c.products].sort());
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  return [...groups.values()]
    .map((group) => {
      if (group.length === 1) return lines(group);
      const top = group[0];
      const updates = group.filter((c) => c.recent.length).length;
      const reasons = new Set(group.map((c) => c.reason));
      return `<details class="productGroup"><summary>
      <strong>${esc(product(top))}</strong> <b class="count">${group.length}件</b>
      最高 ${top.score}点　${esc(top.reason)}${reasons.size > 1 ? " ほか" : ""}
      ${updates ? '<b class="tag">変化 ' + updates + "件</b>" : ""}
      </summary>${lines(group)}</details>`;
    })
    .join("");
}
function drawReview(groups) {
  const key =
    state.review ||
    ((state.search || state.date) && !groups.priority.length && groups.daily.length ? "daily" : "priority");
  for (const button of document.querySelectorAll("[data-review]")) {
    const id = button.dataset.review;
    const [title, range] = panels[id];
    button.setAttribute("aria-pressed", key === id);
    button.innerHTML = `${icon(id, 19)}${title}<span class="count">${groups[id].length}</span><span class="range">${range}</span>`;
  }
  $("reviewRows").className = key;
  $("reviewRows").innerHTML = reviewRows(groups[key], key === "daily") || noRows;
}
function drawCalendar(events) {
  const [y, m] = state.month.split("-").map(Number);
  $("month").innerHTML =
    `<button aria-label="前の月" data-month="-1">${icon("prev", 16)}</button><strong>${y}年 ${m}月</strong><button aria-label="次の月" data-month="1">${icon("chevron", 16)}</button>`;
  const start = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();
  const weeks = Math.ceil((start + new Date(Date.UTC(y, m, 0)).getUTCDate()) / 7);
  const grid = $("grid");
  grid.style.setProperty("--weeks", weeks);
  let html = [..."日月火水木金土"].map((l) => " <small>" + l + "</small>").join("");
  const slots = new Map();
  for (const c of events) {
    const d = eventDate(c);
    if (!slots.has(d)) slots.set(d, new Set());
    slots.get(d).add(c.planned ? "plan" : "done");
  }
  for (let n = 0; n < weeks * 7; n++) {
    const day = new Date(Date.UTC(y, m - 1, n - start + 1)).toISOString().slice(0, 10);
    const slot = slots.get(day) || new Set();
    const dots = [...slot].map((kind) => `<b class="dot ${kind}"></b>`).join("");
    const hint = [slot.has("plan") ? "公開予定" : "", slot.has("done") ? "公開済み" : ""].join(" ").trim();
    const cls = day.slice(0, 7) !== state.month ? "other" : n % 7 === 0 ? "sun" : n % 7 === 6 ? "sat" : "";
    html += `<button class="day ${cls}" data-day="${day}" aria-pressed="${state.date === day}" ${today === day ? 'aria-current="date"' : ""} aria-label="${day} ${hint}">${Number(day.slice(-2))}<span class="dots">${dots}</span></button>`;
  }
  grid.innerHTML = html;
}
function drawAgenda(events) {
  const all = events.filter((c) => eventDate(c).startsWith(state.date || state.month));
  all.sort(
    (a, b) =>
      Boolean(b.planned) - Boolean(a.planned) ||
      (a.planned ? a.planned.localeCompare(b.planned) : b.released.localeCompare(a.released)),
  );
  const cap = innerWidth <= 760 ? 4 : Math.max(2, Math.floor(($("agenda").clientHeight - 50) / 57));
  const pages = pager("agenda", all.length, cap);
  const begin = state.pages.agenda * cap;
  const rows = all
    .slice(begin, begin + cap)
    .map((c) => {
      const t = c.planned || c.released;
      return `<button class="event" data-card="${c.index}">
      <span class="dateBlock">${dateLabel(t)}<small>${clock(t) === "00:00" ? "時刻未定" : clock(t)}</small></span>
      <strong>${esc(product(c))}<small>${esc(c.fixed[0] || ids(c))}</small></strong>
      <em class="${c.planned ? "scheduled" : ""}">${c.planned ? "公開予定" : "公開済み"}</em></button>`;
    })
    .join("");
  $("agenda").innerHTML =
    `<div class="section-title">${icon("agenda", 20)}<h2>${state.date ? dateLabel(state.date) : Number(state.month.slice(5)) + "月"}の公開情報</h2>${pages}</div>
    <div class="rows">${rows || '<div class="empty">公開情報はありません</div>'}</div>`;
  if (rows && innerWidth > 760)
    $("agenda").lastElementChild.style.gridAutoRows =
      "minmax(0, min(78px, " + 100 / Math.min(all.length - begin, cap) + "%))";
}
function pickPeriod(c) {
  return state.period === "week"
    ? c.weekly
    : state.period === "new"
      ? !c.baseline
      : state.period === "baseline"
        ? c.baseline
        : true;
}

function draw() {
  const list = cards.filter(pickPeriod);
  $("scopes").innerHTML = scopes
    .map((s) => {
      const total = list.filter((c) => s === "すべて" || c.scope === s).length;
      const title = s === "すべて" ? "全案件" : s === "影響あり" ? "該当・要確認" : s;
      return `<button class="scope" aria-pressed="${state.scope === s}" data-scope="${s}">${title}<small>${total}</small></button>`;
    })
    .join("");
  $("filterDay").hidden = !state.date;
  $("filterDay").innerHTML = dateLabel(state.date) + " 公開 " + icon("x", 14);
  const relevant = list.filter(
    (c) => (state.scope === "すべて" || c.scope === state.scope) && c.search.includes(state.search),
  );
  const events = relevant.filter(eventDate);
  const filtered = state.date ? events.filter((c) => eventDate(c) === state.date) : relevant;
  const groups = { urgent: [], alert: [], priority: [], daily: [] };
  for (const card of filtered) groups[level(card)].push(card);
  groups.alert.sort(
    (a, b) => Number(!!b.highlight) - Number(!!a.highlight) || Number(b.followup) - Number(a.followup),
  );
  drawChanges(filtered);
  document
    .querySelector(".board")
    .classList.toggle("unbalanced", Math.abs(groups.urgent.length - groups.alert.length) > 1);
  drawHot("urgent", groups.urgent);
  drawHot("alert", groups.alert);
  drawReview(groups);
  $("trends").hidden = state.calendar;
  $("calendar").hidden = !state.calendar;
  $("switch").setAttribute("aria-pressed", state.calendar);
  $("switch").innerHTML = state.calendar
    ? icon("pulse", 17) + "検索トレンド"
    : icon("calendar", 17) + "公開カレンダー";
  if (state.calendar) {
    drawCalendar(events);
    drawAgenda(events);
  } else drawTrends();
}

const trends = report.trends;
const topics = [...trends.items].sort((a, b) => Number(!!b.links.length) - Number(!!a.links.length));
const trendError = trends.rss.error || trends.csv.error;
const kindLabels = ["すべて", "脆弱性", "インシデント", "障害"];
const minute = 60000;
const durationLabel = (n) => Math.floor(n / 60) + "時間" + (n % 60 ? (n % 60) + "分" : "");
function timeline(item) {
  const width = Date.parse(report.at) - Date.parse(trends.from);
  const offset = ((Date.parse(item.start) - Date.parse(trends.from)) / width) * 100;
  const span = item.duration ? ((item.duration * minute) / width) * 100 : 0;
  const label = item.duration === null ? "終了不明" : durationLabel(item.duration);
  return `<span class="interval" title="${esc(fullTime(item.start))}　${label}">
    <span class="track"><i style="left:${offset}%;width:${span}%"></i></span>
    <small>${item.persistent ? "継続 " : ""}${label}</small></span>`;
}
function drawTrends() {
  $("kinds").innerHTML = kindLabels
    .map((kind, i) => {
      const count = topics.filter((x) => !i || x.kind === kind).length;
      return `<button aria-pressed="${i === state.kind}" data-kind="${i}">${kind} <b>${count}</b></button>`;
    })
    .join("");
  $("timelineRange").textContent = dateLabel(trends.from) + " – " + dateLabel(report.at);
  const visible = topics
    .map((x, i) => ({ ...x, i }))
    .filter((x) => !state.kind || x.kind === kindLabels[state.kind]);
  const cap = innerHeight < 750 ? 6 : 8;
  const pages = pager("topics", visible.length, cap);
  const start = state.pages.topics * cap;
  const html = visible
    .slice(start, start + cap)
    .map((t) => {
      const index = kindLabels.indexOf(t.kind);
      const related = t.links.length ? '<span class="linked">案件あり</span>' : "";
      return `<button class="topic tone${index}" data-trend="${t.i}">
      <span class="keyword"><strong>${esc(t.title)}</strong>
        <span class="minor"><b>${esc(t.kind)}</b> ${esc(dateLabel(t.start))} ${related}</span></span>
      <span class="volume">${esc(t.volume)}</span>${timeline(t)}
    </button>`;
    })
    .join("");
  $("topics").innerHTML =
    html ||
    '<p class="empty">' + (trendError ? "取得状況を確認してください" : "該当する検索語はありません") + "</p>";
  const source = trends.csv.success
    ? "CSV " + shortTime(trends.csv.success)
    : trends.rss.success
      ? "日本の全カテゴリ RSS"
      : "未取得";
  $("trendFoot").innerHTML = `<div><b>${trendError ? "一部欠測 ・ " : ""}Google トレンド</b>　${esc(source)}
    <p>棒は急上昇の期間、点は終了不明。加点なし</p></div>${pages}`;
}

function showTrend(t) {
  const matches = cards.filter((c) => t.links.includes(c.id));
  const rows = matches
    .map(
      (c) =>
        `<button class="cross" data-related="${c.index}">${esc(product(c))}　${esc(ids(c))} ${icon("chevron", 16)}</button>`,
    )
    .join("");
  const when = t.source === "csv" ? "発生" : "RSS掲載";
  const span =
    t.duration === null ? "終了時刻の記録なし" : "終了 " + fullTime(t.end) + "　" + durationLabel(t.duration);
  modal(
    t.title,
    `<p class="notice">検索語を機械分類しています。検索量から被害や障害の発生は判断できません。</p>
    <h3>${esc(t.kind)}　検索ボリューム ${esc(t.volume)}</h3>
    <p>${when} ${esc(fullTime(t.start))}　${esc(span)}</p>
    <p class="subtle">Google トレンド 日本 ・ ${t.source === "csv" ? "CSV" : "RSS"}　取込 ${esc(fullTime(t.observed))}</p>
    <p>${link(t.url, "Google トレンドで調べる")}</p>
    <h3>${t.source === "csv" ? "検索語の内訳" : "関連見出し"}</h3>
    <p>${t.related.map(esc).join(" ／ ") || "内訳なし"}</p>
    <h3>関連する脆弱性</h3>${rows ? '<p class="subtle">' + esc(t.match) + " で照合。出典と対象版を確認してください。</p>" + rows : "<p>一致する案件を特定できませんでした。</p>"}`,
  );
}
function trendStatus() {
  return `<h3>Google トレンド ・ 日本</h3>
    <p>急上昇した検索語のうち、直近168時間に始まった脆弱性、情報漏洩などのインシデント、障害を表示します。棒は急上昇の期間、点は終了不明、継続は24時間以上です。</p>
    <p>RSS は全カテゴリの一部のみで掲載時刻を使用します。テクノロジー限定の補完には ${link(trends.url, "日本・過去7日間のCSV")} を取り込みます。</p>
    ${["rss", "csv"]
      .map((key) => {
        const row = trends[key];
        return `<p class="source"><b>${key === "csv" ? "CSV ・ 手動" : "RSS ・ 30分"}</b>　${row.error ? "欠測 " + esc(row.error) : ""}
      ${row.success ? "最終成功 " + esc(fullTime(row.success)) + " ・ 元データ " + row.count + "件" : "取込実績なし"}</p>`;
      })
      .join("")}
    <p class="subtle">検索トレンドは案件の期間・台帳フィルターとは独立です。RSS と CSV の検索量は合算しません。</p>`;
}

function link(url, label) {
  try {
    const target = new URL(url);
    if (!report.demo && ["https:", "http:"].includes(target.protocol) && !target.username && !target.password)
      return `<a href="${esc(target.href)}" target="_blank" rel="noreferrer noopener">${esc(label)} ↗</a>`;
  } catch {
    /* malformed feed links remain text */
  }
  return esc(label);
}
function evidence(s) {
  const refs = s.links.length
    ? `<details><summary>参考リンク（${s.links.length}）</summary>${s.links.map((u) => link(u, u)).join("<br>")}</details>`
    : "";
  return `<div class="source"><strong>${esc(s.name)}</strong>　${link(s.url, s.title)}${s.reprint ? "（転載）" : ""}
    <p class="subtle">初回取得 ${esc(fullTime(s.first))}　当該版取得 ${esc(fullTime(s.fetched))}
    ${s.published ? "　発表 " + esc(fullTime(s.published)) : ""}${s.updated ? "　更新 " + esc(fullTime(s.updated)) : ""}</p>
    ${s.evidence ? "<p>" + esc(s.evidence) + "</p>" : ""}
    ${s.metrics.map((m) => `<p>${esc(m.provider)} ${esc(m.score)}　${esc(m.vector)}</p>`).join("")}${refs}</div>`;
}
function modal(title, html) {
  $("dialogTitle").textContent = title;
  $("detail").innerHTML =
    (report.demo
      ? '<p class="notice">デモ用の架空データです。実際の影響や修正版を示すものではありません。</p>'
      : "") + html;
  if (!$("modal").open) $("modal").showModal();
  $("close").focus({ preventScroll: true });
  $("modal").scrollTop = 0;
}
// The collector supplies the rule order, the winning rule and every other match.
const rules = report.scoreRules || [];
$("scoreHelp").hidden = !rules.length;
function drawGuide(subject) {
  const matched = subject?.matches || [];
  const winner = rules[matched[0]];
  if (winner) {
    $("guideDecision").innerHTML = `<strong>${winner.score}点を採用</strong>　${esc(winner.reason)}`;
  }
  const byScore = new Map();
  rules.forEach(({ score, reason }, index) => {
    if (!byScore.has(score)) byScore.set(score, []);
    const tag = matched[0] === index ? "採用" : matched.includes(index) ? "該当" : "";
    byScore
      .get(score)
      .push(
        `<div class="${matched[0] === index ? "adopted" : ""}">${tag ? '<b class="matchTag">' + tag + "</b>" : ""}${esc(reason)}</div>`,
      );
  });
  $("guideRules").innerHTML = [...byScore]
    .map(([score, lines]) => {
      const key = score >= 40 ? level({ score }) : "";
      return `<tr class="${key} ${winner?.score === score ? "winning" : ""}">
      <th scope="row">${score}点</th><td>${key ? panels[key][0] : "通常非表示"}</td>
      <td>${lines.join("")}</td></tr>`;
    })
    .join("");
}
function showGuide(c) {
  const subjects = c ? c.details.filter((d) => d.matches?.length) : [];
  $("guideCase").hidden = !subjects.length;
  $("guideProduct").textContent = c ? product(c) + "　" + panels[level(c)][0] + " " + c.score + "点" : "";
  $("guideException").textContent = c ? alertExplanation(c) : "";
  $("guideChoose").hidden = subjects.length < 2;
  const select = $("guideSubject");
  select.replaceChildren(
    ...subjects.map(
      (d, i) => new Option((d.id.startsWith("CVE-") ? d.id : "公開情報 " + (i + 1)) + "　" + d.score + "点", i),
    ),
  );
  select.onchange = () => drawGuide(subjects[select.selectedIndex]);
  drawGuide(subjects[0]);
  $("scoreGuide").showModal();
  $("scoreGuide").scrollTop = 0;
  $("closeGuide").focus({ preventScroll: true });
}
$("closeGuide").onclick = () => $("scoreGuide").close();
$("scoreGuide").onclick = (e) => {
  if (e.target === $("scoreGuide")) $("scoreGuide").close();
};
function alertExplanation(c) {
  if (c.score >= 70 || level(c) !== "alert") return "";
  return revision(c)
    ? "重要な公開予告に対応する修正版が公開されたため、現在の点数が70点未満でも警告に掲載しています。"
    : "直近7日間に70点以上の判定があったため、警告に掲載しています。";
}
function showCard(c) {
  const alertReason = alertExplanation(c);
  const systems = c.systems.length
    ? `<table><thead><tr><th>システム</th><th>重要度</th><th>外部公開</th><th>使用版</th><th>判定</th></tr></thead>
    <tbody>${c.systems.map((s) => `<tr><td>${esc(s.system)}</td><td>${esc(s.importance)}</td><td>${s.public ? "あり" : "なし"}</td><td>${esc(s.version || "不明")}</td><td>${esc(s.status)}</td></tr>`).join("")}</tbody></table>`
    : esc(c.scope);
  const info = c.details
    .map((d) => {
      const history = d.history
        .map((h) => `<div>${esc(fullTime(h.at))}　<b>${h.points}点</b>　${esc(h.reason)}</div>`)
        .join("");
      return `<h3>${d.id.startsWith("CVE-") ? esc(d.id) : "公開情報"}　${d.score === undefined ? "" : d.score + "点"}</h3>
      <p>${esc(d.reason)}</p>${d.affected?.length ? "<p>対象版　" + esc(d.affected.join(" / ")) + "</p>" : ""}
      ${d.proof?.length ? '<p class="subtle">一致した根拠　' + esc(d.proof.join(" / ")) + "</p>" : ""}
      ${history ? "<details><summary>採点履歴（" + d.history.length + "）</summary>" + history + "</details>" : ""}
      ${d.sources.map(evidence).join("")}`;
    })
    .join("");
  modal(
    c.products.join(" / "),
    `<div class="decision ${level(c)}"><b>${c.score}点</b>${esc(c.reason)}
    ${rules.length ? `<button class="guideButton" data-guide="${c.index}" aria-haspopup="dialog" aria-controls="scoreGuide"><span aria-hidden="true">?</span>算出根拠</button>` : ""}
    <time>${c.baseline ? "初回同期分" : "検知 " + esc(fullTime(c.detected))}</time></div>
    ${alertReason ? '<p class="notice">' + alertReason + "</p>" : ""}
    ${c.highlight ? "<p>" + esc(c.highlight === "速報" ? "警告" : c.highlight) + "　" + esc(fullTime(c.highlight_at)) + "</p>" : ""}
    ${c.changes?.length ? `<h3>直近7日の変化</h3>${c.changes.map((e) => `<p>${esc(fullTime(e.at))}　${esc(e.kind)}</p>`).join("")}` : ""}
    <p>修正版　${esc(c.fixed.join(" / ") || "未確認")}</p>
    ${c.planned || c.released ? "<p>" + (c.planned ? "公開予定" : "公開済み") + "　" + esc(fullTime(c.planned || c.released)) + "</p>" : ""}
    <p class="subtle">直近の動き　${esc(c.activeKind)} ${esc(fullTime(c.activeAt))}　${c.weekPeak > c.score ? "直近7日の最高 " + c.weekPeak + "点" : ""}</p>
    ${topics.map((topic, i) => (topic.links.includes(c.id) ? `<button class="cross" data-topic="${i}">関連トレンド　${esc(topic.title)} ${icon("chevron", 16)}</button>` : "")).join("")}
    <h3>影響先</h3>${systems}<h3>判定根拠と出典</h3>${info}`,
  );
}
function showStatus() {
  const rows = feeds
    .map((f) => {
      const interval = f.interval === 1440 ? "毎日 0時" : f.interval + "分";
      const status = f.error || (f.success ? "正常" : "待機中");
      return `<tr><td>${esc(f.name)}</td><td>${interval}</td>
      <td><span class="health"><b class="dot ${status === "正常" ? "" : status === "待機中" || status === "未接続" ? "off" : "issue"}"></b>${esc(status)}</span></td>
      <td>${esc(fullTime(f.success))}</td></tr>`;
    })
    .join("");
  modal(
    "取得状況",
    `<p class="subtle">更新時刻は日本時間です。欠測時は直前の成功データを保持します。報道は参考資料として扱います。</p>
    <table><thead><tr><th>取得先</th><th>周期</th><th>状態</th><th>最終成功</th></tr></thead><tbody>${rows}</tbody></table>
    ${trendStatus()}<h3>照合保留　${report.pending.length} 件</h3>${report.pending.map(evidence).join("")}
    <p class="subtle">初回同期分は過去の参考情報です。新規には含めません。</p>`,
  );
}
$("comparison").onchange = draw;
$("period").onchange = (e) => {
  state.period = e.target.value;
  state.date = "";
  state.pages = {};
  draw();
};
$("trendInfo").onclick = () => modal("検索トレンドの見方", trendStatus());
$("detail").addEventListener("click", (e) => {
  const guide = e.target.closest("[data-guide]");
  if (guide) return showGuide(lookup.get(Number(guide.dataset.guide)));
  const button = e.target.closest("[data-related]");
  if (button) showCard(lookup.get(Number(button.dataset.related)));
  const topic = e.target.closest("[data-topic]");
  if (topic) showTrend(topics[Number(topic.dataset.topic)]);
});
$("status").onclick = showStatus;
$("close").onclick = () => $("modal").close();
$("modal").addEventListener("click", (e) => {
  if (e.target === $("modal")) $("modal").close();
});
$("query").oninput = (e) => {
  state.review = "";
  state.search = e.target.value.trim().toLowerCase();
  state.pages = {};
  draw();
};
document.querySelector("main").addEventListener("click", (e) => {
  const button = e.target.closest("button");
  if (!button) return;
  const d = button.dataset;
  if (d.trend !== undefined) return showTrend(topics[Number(d.trend)]);
  if (d.card !== undefined) return showCard(lookup.get(Number(d.card)));
  if (button.id === "scoreHelp") return showGuide();
  if (button.id === "trendInfo") return;
  if (d.page) state.pages[d.page] += Number(d.dir);
  else {
    state.pages = {};
    if (d.review) state.review = d.review;
    if (d.day || button.id === "filterDay") state.review = "";
    if (d.kind !== undefined) state.kind = Number(d.kind);
    if (d.scope) state.scope = d.scope;
    if (button.id === "switch") {
      state.calendar = !state.calendar;
      state.date = "";
    }
    if (d.day) {
      state.date = state.date === d.day ? "" : d.day;
      state.month = d.day.slice(0, 7);
    }
    if (d.month) {
      const [year, month] = state.month.split("-").map(Number);
      state.month = new Date(Date.UTC(year, month - 1 + Number(d.month), 1)).toISOString().slice(0, 7);
      state.date = "";
    }
    if (button.id === "filterDay") state.date = "";
    if (button.id === "today") {
      state.month = today.slice(0, 7);
      state.date = "";
    }
  }
  draw();
  if (e.detail === 0) {
    const replacement = [...document.querySelectorAll("main button")].find(
      (b) =>
        b.outerHTML === button.outerHTML ||
        (b.dataset.review && b.dataset.review === d.review) ||
        (b.dataset.scope && b.dataset.scope === d.scope) ||
        (b.dataset.day && b.dataset.day === d.day) ||
        (b.dataset.kind && b.dataset.kind === d.kind),
    );
    replacement?.focus({ preventScroll: true });
  }
});
window.addEventListener("resize", () => {
  if (state.calendar) draw();
  else drawTrends();
});
draw();
