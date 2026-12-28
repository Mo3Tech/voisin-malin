"""Exports : tableau CSV et rapport HTML d'une page, sans contenu de trafic."""
import csv
import io
import time
from html import escape


def when(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""


def safe_cell(v):
    """Un nom d'appareil hostile ne doit pas devenir une formule dans Excel."""
    v = str(v)
    return "'" + v if v[:1] in "=+-@\t\r" and v else v


def devices_csv(devices):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Nom", "Adresse IP", "Adresse MAC", "Fabricant", "Connu", "Première vue", "Dernière vue", "Ports ouverts"])
    for d in devices:
        w.writerow([safe_cell(x) for x in (
            d["label"] or d["name"], d["ip"], d["mac"], d["maker"], "oui" if d["trusted"] else "non", when(d["first"]),
            when(d["last"]), " ".join(str(p["port"]) for p in d["ports"] or []))])
    return out.getvalue().encode("utf-8-sig")       # l'en-tête BOM garde les accents dans Excel


def html_report(app):
    e, devices = lambda v: escape(str(v)), app.list_devices()
    with app.lock:
        alerts, outages = list(app.engine.alerts.values()), list(app.monitor_state["outages"])
    alerts.sort(key=lambda a: a["level"] != "grave")
    grave = sum(a["level"] == "grave" for a in alerts)
    rows = "".join("<tr><td>%s<td>%s<td>%s<td>%s<td>%s<td>%s" % (
        e(d["label"] or d["name"] or "Sans nom"), e(d["ip"]), e(d["mac"]), e(d["maker"]), "Connu" if d["trusted"] else "<b>À vérifier</b>",
        e(", ".join("%s (%d)" % (p["service"], p["port"]) for p in d["ports"] or []) or
          ("Aucun trouvé" if d["ports"] is not None else "Non testés"))) for d in devices)
    warn = "".join("<li class=%s><b>%s</b><p>%s<p>À faire : %s<p><small>%s</small>" % (
        e(a["level"]), e(a["title"]), e(a["why"]), e(a["todo"]), e(a["evidence"])) for a in alerts)
    cuts = "".join("<li>%s, %s. %s" % (
        e(when(o["start"])), "durée %d min" % max(1, round((o["end"] - o["start"]) / 60)) if o["end"] else "en cours",
        e(o["cause"])) for o in outages)
    return ("""<!doctype html><html lang=fr><meta charset=utf-8><title>Rapport réseau</title><style>
body{font:15px/1.5 system-ui,sans-serif;color:#071040;max-width:900px;margin:32px auto;padding:0 16px}
h1{font-size:28px;margin:0}h2{font-size:19px;margin:28px 0 8px}table{width:100%%;border-collapse:collapse}
td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #c5cff0}li{margin:0 0 12px}p{margin:2px 0}
ul{list-style:none;padding:0}li.grave,li.moyen{padding:10px 14px;border:1px solid #c5cff0}
li.grave{background:#c4102a;border-color:#c4102a;color:#fff}</style>
<h1>Rapport réseau</h1><p>%s, réseau %s<p>%d appareils, %d alertes dont %d graves.
<h2>Alertes</h2><ul>%s</ul><h2>Pannes notées</h2><ul>%s</ul>
<h2>Appareils</h2><table><tr><th>Nom<th>IP<th>MAC<th>Fabricant<th>État<th>Ports ouverts%s</table>
<p><small>Ce rapport ne garantit pas l'absence d'autres problèmes. Il contient des noms d'appareils et des
adresses : partagez-le seulement avec les personnes autorisées.</small></html>""" % (
        e(when(time.time())), e(app.net.get("subnet", "")), len(devices), len(alerts), grave,
        warn or "<li>Aucune alerte.", cuts or "<li>Aucune panne notée.", rows)).encode()
