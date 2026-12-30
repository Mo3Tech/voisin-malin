"use strict";
const $ = id => document.getElementById(id);

// Tout texte du réseau passe par h(), donc par textContent : jamais par du HTML.
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter(k => k != null && k !== false).map(k => k.nodeType ? k : String(k)));
  return el;
}
function s(tag, props) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const k in props) el.setAttribute(k, props[k]);
  return el;
}
const store = {
  get(k) { try { return sessionStorage.getItem(k) || localStorage.getItem(k); } catch { return null; } },
  set(k, v, keep) { try { (keep ? localStorage : sessionStorage).setItem(k, v); } catch { /* stockage bloqué */ } },
};
if (location.hash.length > 1) { store.set("jeton", location.hash.slice(1)); history.replaceState(null, "", "/"); }
const token = store.get("jeton") || "";

async function call(path, body, raw) {
  let r;
  try {
    r = await fetch("/api/" + path, {
      method: body === undefined ? "GET" : "POST", headers: { "X-Jeton": token },
      body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
    });
  } catch { throw new Error("Voisin Malin est arrêté. Fermez cette page, puis rouvrez-le."); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "Erreur " + r.status);
  return r;
}
const get = async path => (await call(path)).json();
let noticeFrom = "";
function notice(text, from) {
  if (!text && noticeFrom !== from) return;
  noticeFrom = from; $("notice").textContent = text; $("notice").hidden = !text;
}
async function act(fn, button) {
  if (button) button.disabled = true;
  try { notice("", "action"); return await fn(); } catch (e) { notice(e.message, "action"); }
  finally { if (button) button.disabled = false; }
}

const size = n => {
  if (n < 1000) return n + " o";
  for (const u of ["ko", "Mo", "Go", "To"]) { n /= 1000; if (n < 999.5) return n.toLocaleString("fr-CA", { maximumFractionDigits: n < 10 ? 1 : 0 }) + " " + u; }
  return Math.round(n) + " To";
};
const ms = n => n == null ? "" : (n < 10 ? n.toFixed(1).replace(".", ",") : Math.round(n)) + " ms";
const date = t => { const d = new Date(t * 1000); return isNaN(d) ? "" : d.toLocaleString("fr-CA", { dateStyle: "short", timeStyle: "short" }); };
const clock = t => { const d = new Date(t * 1000); return isNaN(d) ? "" : d.toTimeString().slice(0, 8) + "," + String(d.getMilliseconds()).padStart(3, "0"); };
const title = d => d.label || d.name || "Sans nom";

let view = "reseau", state = null, devices = [], chosen = null, last = 0, filter = "", following = true, picked = null, flows = [], generation = 0;

function show(name) {
  if (name !== view) scrollTo(0, 0);
  view = name; store.set("vue", name);
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== name;
  for (const b of $("tabs").children) b.dataset.view === name ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current");
  tick();
}
$("tabs").addEventListener("click", e => { const b = e.target.closest("button"); if (b) show(b.dataset.view); });

function setClarity(v) { document.documentElement.style.setProperty("--glass", v + "%"); $("clarity-out").textContent = v + " %"; }
$("clarity").value = store.get("verre") || 50; setClarity($("clarity").value);
$("clarity").addEventListener("input", e => { setClarity(e.target.value); store.set("verre", e.target.value, true); });

// ---- Réseau ----
const status = d => !d.trusted || (d.ports || []).some(p => p.level === "grave") ? "watch" : d.online ? "known" : "away";
const statusText = d => !d.trusted ? "Nouveau" : status(d) === "watch" ? "Port à risque" : d.online ? "Connu" : "Absent";
const num = ip => ip.split(".").reduce((a, b) => a * 256 + +b, 0);
const dotted = n => [24, 16, 8, 0].map(b => Math.floor(n / 2 ** b) % 256).join(".");
let drawn = "", only = "";

function drawNetwork() {
  const net = state.net, key = JSON.stringify([devices.map(d => [d.key, d.ip, title(d), d.kind, statusText(d), d.ports?.length]), chosen, only, net.subnet]);
  if (key === drawn) return;
  drawn = key;
  const by = new Map(devices.map(d => [d.ip, d])), focus = document.activeElement?.dataset?.ip;
  // Un grand réseau ne tient pas en 256 cases : on montre le bloc de cet ordinateur.
  const bits = Math.max(24, +net.subnet.split("/")[1]), count = 2 ** (32 - bits), base = Math.floor(num(net.ip) / count) * count;
  $("subnet").textContent = "Réseau " + net.subnet;
  $("grid").replaceChildren(...Array.from({ length: count }, (_, i) => i).flatMap(i => {
    const ip = dotted(base + i), d = by.get(ip);
    const floor = i % 16 ? [] : [h("small", { "aria-hidden": "true" }, (base + i) % 256)];
    return floor.concat(d ? h("button", { class: status(d), "data-ip": ip, "aria-pressed": String(chosen === d.key), title: title(d) + ", " + ip, "aria-label": title(d) + ", " + ip + ", " + statusText(d), onclick: () => choose(d.key) }, (base + i) % 256) : h("span", { title: ip }));
  }));
  if (focus) $("grid").querySelector(`[data-ip="${focus}"]`)?.focus();
  $("device-title").textContent = devices.length === 1 ? "1 appareil" : devices.length + " appareils";
  const tally = kind => devices.filter(d => !kind || status(d) === kind).length, rows = devices.filter(d => !only || status(d) === only);
  for (const b of $("pick").children) { b.setAttribute("aria-pressed", String(b.dataset.pick === only)); b.textContent = { "": "Tous", watch: "À vérifier", away: "Absents" }[b.dataset.pick] + " " + tally(b.dataset.pick); }
  $("devices-empty").hidden = rows.length > 0;
  $("devices-empty").textContent = devices.length ? "Aucun appareil dans cette liste." : "Aucun appareil pour l'instant. Lancez une analyse du réseau.";
  $("devices").tBodies[0].replaceChildren(...rows.map(d => h("tr", { tabindex: 0, "aria-selected": String(chosen === d.key), onclick: () => choose(d.key), onkeydown: e => e.key === "Enter" && choose(d.key) },
    h("td", {}, h("strong", {}, title(d))), h("td", {}, d.ip), h("td", {}, h("span", { class: "state " + status(d) }, statusText(d))), h("td", {}, d.kind), h("td", { class: "maker", title: d.maker }, d.maker),
    h("td", {}, d.ports ? d.ports.length : "Non testés"), h("td", {}, d.mac || "Inconnue"))));
}
$("pick").addEventListener("click", e => { const b = e.target.closest("button"); if (b) { only = b.dataset.pick; drawNetwork(); } });
function choose(key) { chosen = key; drawNetwork(); drawDevice(); }
function drawDevice() {
  const d = devices.find(x => x.key === chosen), box = $("device");
  box.hidden = !d;
  if (!d) return;
  const name = h("input", { value: d.label, maxlength: 80, placeholder: d.name || "Donnez-lui un nom" });
  const refresh = async () => { devices = await get("devices"); drawNetwork(); drawDevice(); };
  const testing = h("button", { type: "button", onclick: e => act(async () => { e.target.textContent = "Test en cours"; await call("ports", { key: d.key }); await refresh(); }, e.target).then(() => { if (e.target.isConnected) e.target.textContent = "Tester les ports"; }) }, "Tester les ports");
  box.replaceChildren(
    h("div", { class: "head" }, h("h3", { class: "big" }, title(d), " ", h("span", { class: "state " + status(d) }, statusText(d))), h("button", { onclick: () => choose(null) }, "Fermer")),
    h("dl", { class: "card" }, [["Adresse IP", d.ip], ["Adresse MAC", d.mac ? d.mac + (d.private ? " (aléatoire)" : "") : "Inconnue"], ["Fabricant", d.maker || "Inconnu"], ["Première apparition", date(d.first)]].map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))),
    h("form", { onsubmit: e => { e.preventDefault(); act(async () => { await call("device", { key: d.key, label: name.value.trim() }); await refresh(); }); } },
      h("label", {}, "Nom", name), h("button", {}, "Enregistrer le nom"), testing,
      h("button", { type: "button", onclick: () => act(async () => { await call("device", { key: d.key, trusted: !d.trusted }); await refresh(); }) }, d.trusted ? "Marquer à vérifier" : "Marquer comme connu"),
      h("button", { type: "button", onclick: () => { useFilter("ip == " + d.ip); show("trafic"); } }, "Voir son trafic")),
    d.ports && (d.ports.length ? h("ul", { class: "facts ports" }, d.ports.map(p => h("li", {},
      h("strong", {}, p.service + ", port " + p.port), " ", p.level !== "info" && h("span", { class: "tag " + (p.level === "grave" ? "watch" : "") }, p.level === "grave" ? "Grave" : "À revoir"),
      h("p", {}, p.why + " " + p.todo), p.banner && h("p", { class: "note" }, "Réponse : " + p.banner)))) : h("p", {}, "Aucun des ports testés n'est ouvert.")) || "");
}
$("scan").addEventListener("click", e => act(() => call("scan", {}), e.target).then(tick));

$("auto").addEventListener("change", e => act(() => call("auto", { on: e.target.checked })));

// ---- Trafic ----
function bars(svg, rows, wide, top) {      // rows : [haut, bas, classe]
  svg.setAttribute("viewBox", `0 0 ${rows.length * wide} 100`);
  const mid = rows.some(r => r[1]) ? 64 : 100;
  svg.replaceChildren(...rows.flatMap(([up, down, kind], i) => {
    const a = up / top * mid, b = down / top * mid, x = i * wide, w = wide - 1;
    return [up > 0 && s("rect", { x, y: mid - a, width: w, height: a, class: kind || "in" }), down > 0 && s("rect", { x, y: mid + 1, width: w, height: Math.min(b, 99 - mid), class: "out" })].filter(Boolean);
  }));
}
function meter(id, rows, empty) {
  const top = Math.max(1, ...rows.map(r => r[1]));
  $(id).replaceChildren(...(rows.length ? rows.map(([name, value, hint]) => { const i = h("i"); i.style.width = value / top * 100 + "%"; return h("li", { title: hint }, h("span", {}, name), h("span", {}, size(value)), i); }) : [h("li", {}, empty)]));
}
function drawTraffic() {
  const t = state.traffic, c = state.capture;
  $("capture").textContent = c.on ? "Arrêter la capture" : "Démarrer la capture"; $("capture").classList.toggle("on", c.on);
  $("iface").disabled = c.on; $("one-way").hidden = !c.one_way;
  $("source").textContent = c.error || (c.source ? (c.on ? "En direct sur " : "Source : ") + c.source + ", " : "") + t.packets.toLocaleString("fr-CA") + " paquets, " + size(t.bytes) + (t.kept < t.packets ? " (les " + t.kept.toLocaleString("fr-CA") + " derniers gardés)" : "") + (c.lost ? ", " + c.lost.toLocaleString("fr-CA") + " perdus, trop rapides pour être lus" : "") + (c.on && c.limit ? ". " + c.limit : "");
  const peak = Math.max(1, ...t.series.map(r => Math.max(r[1], r[2]))), now = t.series.at(-2) || [0, 0, 0];
  bars($("chart"), t.series.map(r => [r[1], r[2]]), 6, peak);
  $("rate").textContent = t.series.length ? `Reçu ${size(now[1])}/s vers le haut, envoyé ${size(now[2])}/s vers le bas. Sommet : ${size(peak)}/s.` : "Le graphique commence avec la capture.";
  meter("protos", t.protos.slice(0, 6), "Rien encore");
  meter("talkers", t.talkers.slice(0, 6).map(x => [x.name || x.ip, x.bytes, x.ip]), "Rien encore");
  const d = t.diag, line = (name, n, note) => h("li", {}, h("button", { onclick: () => useFilter(`note == "${note}"`), disabled: !n }, name), h("span", { class: n ? "tag watch" : "" }, n || 0));
  $("diag").replaceChildren(line("Retransmissions", d.retransmission, "retransmission"), line("Connexions refusées", d["connexion refusée"], "connexion refusée"),
    line("Fenêtres pleines", d["fenêtre pleine"], "fenêtre pleine"), line("Échecs DNS", d["échec DNS"], "échec DNS"), h("li", {}, "Délai DNS moyen", h("span", {}, ms(t.dns_ms) || "Aucun")));
}
function packetRow([n, ts, src, dst, proto, len, info, note]) {
  return h("tr", { tabindex: 0, "data-n": n, "aria-selected": String(n === picked) }, h("td", {}, n), h("td", {}, clock(ts)), h("td", {}, src), h("td", {}, dst),
    h("td", {}, h("span", { class: note ? "tag watch" : "" }, proto)), h("td", {}, len), h("td", { class: "long" }, info));
}
async function loadPackets(reset) {
  const mine = reset ? ++generation : generation;
  if (reset) last = 0;
  const got = await get("packets?apres=" + last + "&filtre=" + encodeURIComponent(filter));
  if (mine !== generation) return;                   // un autre filtre a été choisi entre-temps
  const body = $("packets").tBodies[0], rows = got.rows.map(packetRow);
  if (reset) body.replaceChildren(...rows); else body.append(...rows);
  while (body.rows.length > 500) body.rows[0].remove();
  last = got.last;
  $("packets-empty").hidden = body.rows.length > 0;
  $("packets-empty").textContent = state?.traffic.packets ? "Aucun paquet ne correspond à ce filtre." : "Aucun paquet. Démarrez la capture ou ouvrez un fichier.";
  if (following) $("packet-scroll").scrollTop = 1e9;
}
function follow(on) { following = on; $("follow").setAttribute("aria-pressed", String(on)); if (on) act(() => loadPackets(true)); }
$("follow").addEventListener("click", () => follow(!following));
function useFilter(text) { $("filter").value = text; applyFilter(); }
async function applyFilter() {
  const old = filter;
  filter = $("filter").value;
  try { $("filter-error").hidden = true; await loadPackets(true); }
  catch (e) { filter = old; $("filter-error").textContent = e.message; $("filter-error").hidden = false; }
}
$("filter-form").addEventListener("submit", e => { e.preventDefault(); applyFilter(); });

async function openPacket(n) {
  follow(false); picked = n;
  for (const r of $("packets").tBodies[0].rows) r.setAttribute("aria-selected", String(+r.dataset.n === n));
  const p = await get("packet?n=" + n), box = $("detail"), hex = h("div", { class: "hex", tabindex: 0, "aria-label": "Octets du paquet" });
  const bytes = p.hex.match(/../g) || [];
  const paint = (from, count) => {
    const rows = [];
    for (let o = 0; o < bytes.length; o += 16) {
      const part = bytes.slice(o, o + 16), row = h("div", {}, o.toString(16).padStart(4, "0") + "  ");
      const put = (text, i) => row.append(o + i >= from && o + i < from + count ? h("mark", {}, text) : text);
      part.forEach((b, i) => put(b + " ", i)); row.append("   ".repeat(16 - part.length) + " ");
      part.forEach((b, i) => { const c = parseInt(b, 16); put(c > 31 && c < 127 ? String.fromCharCode(c) : ".", i); });
      rows.push(row);
    }
    hex.replaceChildren(...rows);
  };
  paint(-1, 0);
  box.hidden = false;
  box.replaceChildren(
    h("div", {}, h("div", { class: "head" }, h("h3", {}, "Paquet " + n), h("span", {}, p.stream && h("button", { onclick: () => act(() => openStream(n)) }, "Lire la conversation"), " ", h("button", { onclick: () => { box.hidden = true; } }, "Fermer"))),
      p.layers.map(([name, fields], i) => h("details", { open: i >= p.layers.length - 2 }, h("summary", {}, name), h("dl", {}, fields.map(([k, v, o, c]) =>
        h("div", { tabindex: 0, onmouseenter: () => paint(o, c), onfocus: () => paint(o, c) }, h("dt", {}, k), h("dd", {}, v))))))), hex);
}
$("packets").tBodies[0].addEventListener("click", e => { const r = e.target.closest("tr"); if (r) act(() => openPacket(+r.dataset.n)); });
$("packets").tBodies[0].addEventListener("keydown", e => {
  const r = e.target.closest("tr"), to = { ArrowDown: r?.nextElementSibling, ArrowUp: r?.previousElementSibling, Enter: r }[e.key];
  if (to) { e.preventDefault(); to.focus(); act(() => openPacket(+to.dataset.n)); }
});
async function openStream(n) {
  const parts = await get("stream?n=" + n), first = parts[0]?.[0];
  $("stream-body").replaceChildren(...(parts.length ? parts.map(([who, text]) => h("div", {}, h("p", { class: "note" }, who), h("div", { class: "stream-part" + (who === first ? "" : " back") }, text))) : [h("p", {}, "Cette conversation ne contient aucune donnée.")]));
  $("stream").showModal();
}
$("stream-close").addEventListener("click", () => $("stream").close());

$("capture").addEventListener("click", e => act(async () => {
  const on = !state.capture.on;
  if (on) await call("interface", { name: $("iface").value });
  await call("capture", { on }); if (on) follow(true); await tick();
}, e.target));
$("clear").addEventListener("click", () => act(async () => { await call("clear", {}); $("detail").hidden = true; await loadPackets(true); await tick(); }));
$("file").addEventListener("change", e => act(async () => {
  const f = e.target.files[0]; if (!f) return;
  $("source").textContent = "Lecture de " + f.name;
  try { await call("open?nom=" + encodeURIComponent(f.name), f, true); } finally { e.target.value = ""; }
  $("detail").hidden = true; await loadPackets(true); await tick();
}));

async function save(path, name) {
  const r = await call(path), url = URL.createObjectURL(await r.blob());
  h("a", { href: url, download: name || /filename="(.+)"/.exec(r.headers.get("Content-Disposition"))?.[1] || "voisin-malin" }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
for (const b of document.querySelectorAll("[data-save]")) b.addEventListener("click", () => act(() => save(b.dataset.save === "pcap" ? "pcap?filtre=" + encodeURIComponent(filter) : b.dataset.save), b));

// ---- Conversations ----
function drawFlows() {
  const want = $("flow-search").value.toLowerCase();
  const rows = flows.filter(f => !want || [f.a, f.b, f.host, f.program, f.proto].join(" ").toLowerCase().includes(want));
  $("flows").tBodies[0].replaceChildren(...rows.map(f => {
    const go = () => { useFilter(`ip == ${f.a} et ip == ${f.b} et port == ${f.aport} et port == ${f.bport}`); show("trafic"); };
    return h("tr", { tabindex: 0, onclick: go, onkeydown: e => e.key === "Enter" && go() }, h("td", {}, f.a + " : " + f.aport), h("td", {}, f.b + " : " + f.bport), h("td", {}, f.host), h("td", {}, f.program || "inconnu"), h("td", {}, f.proto),
      h("td", {}, size(f.sent)), h("td", {}, size(f.received)), h("td", {}, ms(f.rtt)), h("td", {}, f.retrans ? h("span", { class: "tag watch" }, f.retrans) : 0));
  }));
  $("flows-empty").hidden = rows.length > 0;
  $("flows-empty").textContent = flows.length ? "Aucune conversation ne correspond." : "Aucune conversation. Démarrez la capture dans Trafic.";
}
$("flow-search").addEventListener("input", drawFlows);
$("files").addEventListener("click", e => act(async () => {
  const list = await get("files");
  $("file-list").replaceChildren(...(list.length ? list.map((f, i) => h("li", {}, h("span", {}, f.name + ", " + (f.type || "type inconnu") + ", " + size(f.size)), h("button", { onclick: ev => act(() => save("file?i=" + i, f.name), ev.target) }, "Télécharger"))) : [h("li", {}, "Aucun fichier non chiffré dans cette capture.")]));
}, e.target));

// ---- Alertes et santé ----
let alertsDrawn = "";
function drawAlerts() {
  const list = state.alerts, key = JSON.stringify(list);
  $("alert-count").textContent = list.length; $("alert-count").hidden = !list.length;
  if (key === alertsDrawn) return;
  alertsDrawn = key;
  const bad = list.filter(a => a.level === "grave").length;
  $("alert-note").textContent = list.length ? (bad ? bad + (bad > 1 ? " graves, à traiter en premier. " : " grave, à traiter en premier. ") : "") + "Chaque alerte donne la correction à faire." : "Rien à signaler pour l'instant.";
  $("alerts").replaceChildren(...(list.length ? list.map(a => h("li", { class: "glass " + a.level },
    h("div", {}, h("span", { class: "tag " + (a.level === "grave" ? "watch" : "") }, a.level === "grave" ? "Grave" : "À revoir"), h("h3", { class: "big" }, a.title), h("p", {}, a.why),
      h("p", { class: "note" }, [a.evidence, date(a.last), a.count > 1 && "vu " + a.count + " fois"].filter(Boolean).join(", "))),
    h("div", { class: "todo" }, h("strong", {}, "À faire"), h("p", {}, a.todo)))) : [h("li", { class: "glass calm" }, h("h3", { class: "big" }, "Aucune alerte"), h("p", {}, "Analysez le réseau et lancez une capture pour que Voisin Malin cherche les problèmes. Il ne peut pas tout détecter."))]));
}
function drawHealth() {
  const m = state.monitor, now = m.history.at(-1);
  $("monitor").textContent = m.on ? "Arrêter la surveillance" : "Démarrer la surveillance"; $("monitor").classList.toggle("on", m.on);
  $("verdict").classList.toggle("panne", m.level === "panne");
  $("verdict-text").textContent = m.verdict || (m.on ? "Première mesure en cours." : "La surveillance est arrêtée.");
  const reply = i => !m.on || !now ? "" : now[i] == null ? "cut" : "ok";
  const links = [["Cet ordinateur", state.net.ip, ""], ["Routeur", state.net.gateway || "Inconnu", reply(1)], ["Internet", "1.1.1.1 ou 8.8.8.8", reply(2)], ["Serveur DNS", (state.net.dns || [])[0] || "Inconnu", reply(3)]];
  $("chain").replaceChildren(...links.map(([name, where, how]) => h("li", { class: how }, h("strong", {}, name), h("span", {}, where), how && h("span", { class: "state " + (how === "cut" ? "watch" : "known") }, how === "cut" ? "Ne répond pas" : "Répond"))));
  $("probes").replaceChildren(...["Routeur", "Internet", "Serveur DNS"].map((name, i) => {
    const vals = m.history.map(r => r[i + 1]), top = Math.max(1, ...vals.filter(v => v != null)), svg = s("svg", { preserveAspectRatio: "none", role: "img", "aria-label": "Délais de réponse, " + name });
    if (vals.length) bars(svg, vals.map(v => v == null ? [top, 0, "lost"] : [v, 0]), 6, top);
    return h("div", { class: "glass probe" }, h("h3", {}, name), h("strong", {}, now ? ms(now[i + 1]) || "Sans réponse" : "Pas de mesure"), svg);
  }));
  $("outages").replaceChildren(...(m.outages.length ? m.outages.slice().reverse().map(o => h("li", {}, h("span", {}, o.cause), h("span", {}, date(o.start) + (o.end ? ", " + Math.max(1, Math.round((o.end - o.start) / 60)) + " min" : ", en cours")))) : [h("li", {}, "Aucune panne notée.")]));
}
$("monitor").addEventListener("click", e => act(async () => { await call("monitor", { on: !state.monitor.on }); await tick(); }, e.target));

$("inbound").addEventListener("click", e => act(() => call("inbound", {}), e.target));
// Dans l'exécutable Windows, fermer la fenêtre ferme l'application.
addEventListener("pagehide", () => { fetch("/api/bye", { method: "POST", headers: { "X-Jeton": token }, body: "{}", keepalive: true }).catch(() => {}); });

$("agree").addEventListener("click", () => act(async () => { await call("consent", {}); $("consent").close(); await tick(); }));
$("consent").addEventListener("cancel", e => e.preventDefault());

let busy = false;
async function tick() {
  if (busy) return;
  busy = true;
  try {
    state = await get("state");
    notice("", "liaison");
    if (!state.consent && !$("consent").open) $("consent").showModal();
    const sc = state.scan;
    $("scan").disabled = sc.on; $("scan").textContent = sc.on ? "Analyse en cours" : "Analyser le réseau";
    $("scan-note").textContent = sc.error || (sc.on ? sc.text + (sc.total ? ", " + Math.round(sc.done / sc.total * 100) + " %" : "") : sc.last ? "Dernière analyse : " + date(sc.last) : "Lancez une analyse pour voir les appareils.");
    $("auto").checked = sc.auto;
    $("live-capture").hidden = !state.capture.on; $("live-monitor").hidden = !state.monitor.on;
    drawAlerts();
    if (view === "reseau") { devices = await get("devices"); drawNetwork(); }
    if (view === "trafic") { drawTraffic(); if (following) await loadPackets(); }
    if (view === "conversations") { flows = await get("flows"); if (!$("flows").contains(document.activeElement)) drawFlows(); }
    if (view === "sante") drawHealth();
  } catch (e) { notice(e.message, "liaison"); }
  finally { busy = false; }
}
show(store.get("vue") || "reseau");
let beat = 0;      // fenêtre réduite : un signe de vie de temps en temps, pour que l'application continue
setInterval(() => { if (!document.hidden || Date.now() - beat > 20000) { beat = Date.now(); tick(); } }, 1000);
get("interfaces").then(list => $("iface").append(...list.map(([name, ip]) => h("option", { value: name }, name + ", " + ip)))).catch(() => {});
