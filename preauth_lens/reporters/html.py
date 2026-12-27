"""Self-contained, zero-CDN, SHA-256 CSP, XSS-safe interactive HTML report generator."""

from __future__ import annotations

import base64
import hashlib
import html as html_lib
from typing import Any

from .._version import VERSION

def _esc(value: Any) -> str:
    """Strictly HTML-escape all dynamic text (including quotes) to prevent XSS."""
    return html_lib.escape(str(value), quote=True)


def _risk_css_class(score: int) -> str:
    if score <= 24:
        return "sev-low"
    if score <= 49:
        return "sev-med"
    if score <= 74:
        return "sev-high"
    return "sev-crit"


def _method_badge_html(method: str) -> str:
    m = method.upper()
    cls = {
        "GET": "m-get",
        "POST": "m-post",
        "PUT": "m-put",
        "PATCH": "m-put",
        "DELETE": "m-del",
    }.get(m, "m-other")
    return f'<span class="mbadge {cls}">{_esc(m)}</span>'


def _render_html_shell(
    title: str,
    mode_badge: str,
    subtitle: str,
    sidebar_top_html: str,
    nav_counts: dict[str, int],
    top_extra_html: str,
    sections_html: str,
) -> str:
    """Wrap escaped report body in a zero-CDN, dark/light two-pane DevSecOps workbench."""
    nav_specs = [
        ("all", "All Findings", nav_counts.get("all", 0)),
        ("api", "API Endpoints", nav_counts.get("api", 0)),
        ("chunks", "Chunks & Files", nav_counts.get("chunks", 0)),
        ("routes", "Routes", nav_counts.get("routes", 0)),
        ("rbac", "RBAC & Roles", nav_counts.get("rbac", 0)),
        ("flags", "Feature Flags", nav_counts.get("flags", 0)),
        ("infra", "Infra Leaks", nav_counts.get("infra", 0)),
        ("secrets", "Maps & Secrets", nav_counts.get("secrets", 0)),
    ]
    nav_buttons_html = "".join(
        f'<button class="filter-btn{" active" if key == "all" else ""}" type="button" data-cat="{key}">'
        f'<span>{label}</span><span class="nav-count">{_esc(cnt)}</span></button>'
        for key, label, cnt in nav_specs
    )

    inline_js = """
    (function () {
      var root = document.documentElement;
      var workspaceEl = document.getElementById("workspace");
      var themeBtn = document.getElementById("theme-toggle");
      var searchInput = document.getElementById("search-input");
      var filterGroup = document.getElementById("filter-group");
      var sections = Array.prototype.slice.call(document.querySelectorAll("section.card[data-category]"));
      var counterEl = document.getElementById("match-counter");
      var emptyGlobal = document.getElementById("empty-global");
      var activeCat = "all";

      function applyFilters() {
        var query = (searchInput.value || "").trim().toLowerCase();
        var visibleItems = 0;
        var visibleSections = 0;
        if (workspaceEl) {
          workspaceEl.classList.toggle("single-cat", activeCat !== "all");
        }

        sections.forEach(function (sec) {
          var cat = sec.getAttribute("data-category");
          var catMatch = activeCat === "all" || cat === activeCat;
          if (!catMatch) {
            sec.hidden = true;
            return;
          }

          var items = Array.prototype.slice.call(sec.querySelectorAll(".finding-item"));
          if (items.length === 0) {
            sec.hidden = query.length > 0;
            if (!sec.hidden) { visibleSections += 1; }
            return;
          }

          var secMatches = 0;
          items.forEach(function (item) {
            var text = (item.textContent || "").toLowerCase();
            var matched = !query || text.indexOf(query) !== -1;
            item.hidden = !matched;
            if (matched) {
              secMatches += 1;
              visibleItems += 1;
            }
          });

          var folds = Array.prototype.slice.call(sec.querySelectorAll("details.fold-block"));
          folds.forEach(function (fold) {
            var foldItems = Array.prototype.slice.call(fold.querySelectorAll(".finding-item"));
            var foldVisible = foldItems.filter(function (it) { return !it.hidden; }).length;
            fold.hidden = foldItems.length > 0 && foldVisible === 0;
            if (query && foldVisible > 0) {
              fold.open = true;
            }
          });

          sec.hidden = secMatches === 0;
          if (!sec.hidden) { visibleSections += 1; }
        });

        counterEl.textContent = query ? (visibleItems + " match(es)") : (visibleItems + " indexed");
        emptyGlobal.hidden = visibleSections > 0;
      }

      themeBtn.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        themeBtn.textContent = next === "dark" ? "Light Theme" : "Dark Theme";
      });

      filterGroup.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest(".filter-btn") : ev.target;
        if (!btn || !btn.classList.contains("filter-btn")) { return; }
        activeCat = btn.getAttribute("data-cat") || "all";
        var allBtns = filterGroup.querySelectorAll(".filter-btn");
        for (var i = 0; i < allBtns.length; i += 1) {
          allBtns[i].classList.toggle("active", allBtns[i] === btn);
        }
        applyFilters();
      });

      searchInput.addEventListener("input", applyFilters);
      applyFilters();
    })();
  """
    script_sha256 = base64.b64encode(
        hashlib.sha256(inline_js.encode("utf-8")).digest()
    ).decode("ascii")

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_sha256}'; img-src 'none'; connect-src 'none'; font-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none';" />
  <title>{_esc(title)}</title>
  <style>
    :root {{
      --bg: #09090b;
      --surface: #111113;
      --surface-alt: #18181b;
      --surface-hover: #202024;
      --border: #27272a;
      --border-strong: #3f3f46;
      --text: #f4f4f5;
      --text-2: #d4d4d8;
      --muted: #8b8b94;
      --accent: #e4e4e7;
      --accent-soft: rgba(255, 255, 255, 0.08);
      --low: #34d399;
      --med: #fbbf24;
      --high: #fb923c;
      --crit: #f87171;
      --add-bg: rgba(52, 211, 153, 0.12);
      --add-fg: #34d399;
      --rem-bg: rgba(248, 113, 113, 0.12);
      --rem-fg: #f87171;
      --chg-bg: rgba(251, 191, 36, 0.12);
      --chg-fg: #fbbf24;
      --post-bg: rgba(96, 165, 250, 0.13);
      --post-fg: #60a5fa;
      --display: "Cinzel", "Copperplate", "Copperplate Gothic Bold", "Constantia", "Palatino Linotype", Georgia, serif;
      --mono: "Cascadia Mono", "JetBrains Mono", Consolas, ui-monospace, SFMono-Regular, Menlo, Monaco, monospace;
      --sans: "Bahnschrift", "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Helvetica, Arial, sans-serif;
    }}
    :root[data-theme="light"] {{
      --bg: #f6f6f7;
      --surface: #ffffff;
      --surface-alt: #f4f4f5;
      --surface-hover: #ebebee;
      --border: #e4e4e7;
      --border-strong: #d4d4d8;
      --text: #18181b;
      --text-2: #27272a;
      --muted: #71717a;
      --accent: #18181b;
      --accent-soft: rgba(24, 24, 27, 0.07);
      --low: #059669;
      --med: #b45309;
      --high: #c2410c;
      --crit: #dc2626;
      --add-bg: rgba(5, 150, 105, 0.10);
      --add-fg: #047857;
      --rem-bg: rgba(220, 38, 38, 0.10);
      --rem-fg: #b91c1c;
      --chg-bg: rgba(180, 83, 9, 0.10);
      --chg-fg: #b45309;
      --post-bg: rgba(37, 99, 235, 0.10);
      --post-fg: #1d4ed8;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 13.5px;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }}
    .topbar {{
      position: sticky;
      top: 0;
      z-index: 30;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }}
    .topbar-inner {{
      max-width: 1440px;
      margin: 0 auto;
      padding: 10px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }}
    .brand-row {{
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
      flex-wrap: wrap;
    }}
    .brand-row h1 {{
      margin: 0;
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 1.12rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      white-space: nowrap;
    }}
    .sep {{
      color: var(--border-strong);
      user-select: none;
    }}
    .target-path {{
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.78rem;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      max-width: 560px;
    }}
    .pill {{
      display: inline-flex;
      align-items: center;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 0.7rem;
      font-weight: 600;
      font-family: var(--mono);
      letter-spacing: 0.03em;
      text-transform: uppercase;
      background: var(--surface-alt);
      color: var(--text-2);
      border: 1px solid var(--border);
      white-space: nowrap;
    }}
    .btn {{
      background: var(--surface-alt);
      color: var(--text-2);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 0.78rem;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
    }}
    .btn:hover {{
      background: var(--surface-hover);
      border-color: var(--border-strong);
      color: var(--text);
    }}
    .shell {{
      max-width: 1440px;
      margin: 0 auto;
      padding: 18px 20px 48px;
      display: grid;
      grid-template-columns: 296px minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }}
    .sidebar {{
      position: sticky;
      top: 62px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
    }}
    .score-head {{
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 4px;
    }}
    .score-num {{
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 2rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      line-height: 1.05;
    }}
    .score-band {{
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      padding: 2px 7px;
      border-radius: 4px;
      border: 1px solid currentColor;
    }}
    .meta-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 8px;
      padding-top: 8px;
      border-top: 1px solid var(--border);
      font-size: 0.76rem;
      color: var(--muted);
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
    }}
    .sev-low {{ color: var(--low); }}
    .sev-med {{ color: var(--med); }}
    .sev-high {{ color: var(--high); }}
    .sev-crit {{ color: var(--crit); }}
    .side-title {{
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      color: var(--muted);
      margin: 0 0 11px;
    }}
    .bar-row {{
      margin-bottom: 9px;
    }}
    .bar-row:last-child {{
      margin-bottom: 0;
    }}
    .bar-head {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
      font-size: 0.76rem;
      margin-bottom: 4px;
    }}
    .bar-name {{
      color: var(--text-2);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .bar-val {{
      font-family: var(--mono);
      font-size: 0.74rem;
      font-variant-numeric: tabular-nums;
      color: var(--muted);
      flex-shrink: 0;
    }}
    .bar-track {{
      width: 100%;
      height: 4px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
    }}
    .bar-fill {{
      height: 100%;
      background: var(--muted);
      border-radius: 999px;
    }}
    .bar-fill.sev-crit {{ background: var(--crit); }}
    .bar-fill.sev-high {{ background: var(--high); }}
    .bar-fill.sev-med {{ background: var(--med); }}
    .bar-fill.sev-low {{ background: var(--low); }}
    .filter-group {{
      display: flex;
      flex-direction: column;
      gap: 2px;
    }}
    .filter-btn {{
      width: 100%;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      background: transparent;
      color: var(--muted);
      border: 1px solid transparent;
      border-radius: 6px;
      padding: 6px 9px;
      font-size: 0.82rem;
      font-weight: 500;
      cursor: pointer;
      text-align: left;
    }}
    .filter-btn:hover {{
      background: var(--surface-alt);
      color: var(--text);
    }}
    .filter-btn.active {{
      background: var(--surface-alt);
      color: var(--text);
      border-color: var(--border-strong);
      font-weight: 600;
    }}
    .nav-count {{
      font-family: var(--mono);
      font-size: 0.73rem;
      font-variant-numeric: tabular-nums;
      color: var(--muted);
      background: var(--bg);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 999px;
    }}
    .filter-btn.active .nav-count {{
      color: var(--text);
      border-color: var(--border-strong);
    }}
    .workspace {{
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .toolbar {{
      position: sticky;
      top: 52px;
      z-index: 20;
      background: var(--bg);
      padding: 4px 0 8px;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }}
    .search-box {{
      flex: 1 1 280px;
      padding: 7px 11px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 0.84rem;
      font-family: var(--sans);
      outline: none;
    }}
    .search-box:focus {{
      border-color: var(--border-strong);
    }}
    .match-count {{
      font-size: 0.76rem;
      color: var(--muted);
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
      padding: 0 4px;
    }}
    .banner {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 3px solid var(--text-2);
      border-radius: 6px;
      padding: 10px 14px;
    }}
    .banner-warn {{
      border-left-color: var(--high);
      background: var(--chg-bg);
    }}
    .banner-warn .banner-title {{
      color: var(--chg-fg);
    }}
    .banner-title {{
      font-size: 0.7rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 2px;
    }}
    .banner-body {{
      font-size: 0.88rem;
      font-weight: 600;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }}
    .card-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      padding: 11px 15px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }}
    .card-head h2 {{
      margin: 0;
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 1.02rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      display: flex;
      align-items: center;
      gap: 9px;
      line-height: 1.2;
    }}
    .sec-idx {{
      font-family: var(--mono);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 0.76rem;
      font-weight: 700;
      color: var(--muted);
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 2px 6px;
      border-radius: 4px;
      letter-spacing: 0.04em;
    }}
    .card-hint {{
      font-size: 0.74rem;
      color: var(--muted);
      font-family: var(--mono);
    }}
    .card-body {{
      padding: 10px 14px;
    }}
    .card-body-flush {{
      padding: 0;
    }}
    .remediation-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 14px;
    }}
    .remediation-card summary {{
      cursor: pointer;
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 0.92rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--text);
      list-style: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }}
    .remediation-card summary::-webkit-details-marker {{ display: none; }}
    .remediation-card[open] summary {{
      margin-bottom: 8px;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--border);
    }}
    .rec-list {{
      margin: 0;
      padding-left: 18px;
      color: var(--text-2);
    }}
    .rec-list li {{
      margin-bottom: 4px;
      font-size: 0.82rem;
    }}
    .rec-list li:last-child {{ margin-bottom: 0; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.82rem;
    }}
    th, td {{
      text-align: left;
      padding: 6px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
      word-break: break-word;
    }}
    tr:last-child td {{ border-bottom: none; }}
    tbody tr:hover {{ background: var(--surface-alt); }}
    th {{
      color: var(--muted);
      font-size: 0.69rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      background: var(--surface-alt);
      padding: 6px 12px;
    }}
    .mono {{
      font-family: var(--mono);
      font-size: 0.79rem;
    }}
    code {{
      font-family: var(--mono);
      font-size: 0.79rem;
      color: var(--text);
    }}
    .code-chip {{
      font-family: var(--mono);
      font-size: 0.75rem;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 4px;
      display: inline-block;
    }}
    .src-cell {{
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.74rem;
      white-space: nowrap;
    }}
    .src-tag {{
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.73rem;
      margin-left: 8px;
    }}
    .mbadge {{
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.68rem;
      font-weight: 700;
      font-family: var(--mono);
      letter-spacing: 0.02em;
      margin-right: 3px;
    }}
    .m-get {{ background: var(--add-bg); color: var(--add-fg); }}
    .m-post {{ background: var(--post-bg); color: var(--post-fg); }}
    .m-put {{ background: var(--chg-bg); color: var(--chg-fg); }}
    .m-del {{ background: var(--rem-bg); color: var(--rem-fg); }}
    .m-other {{ background: var(--surface-alt); color: var(--muted); border: 1px solid var(--border); }}
    .badge {{
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.69rem;
      font-weight: 600;
      font-family: var(--mono);
      background: var(--surface-alt);
      color: var(--text-2);
      border: 1px solid var(--border);
      margin-right: 4px;
    }}
    .badge-add {{ background: var(--add-bg); color: var(--add-fg); border-color: transparent; }}
    .badge-rem {{ background: var(--rem-bg); color: var(--rem-fg); border-color: transparent; }}
    .badge-chg {{ background: var(--chg-bg); color: var(--chg-fg); border-color: transparent; }}
    .badge-warn {{ background: var(--rem-bg); color: var(--rem-fg); border-color: transparent; }}
    .list-clean {{
      list-style: none;
      padding: 0;
      margin: 0;
    }}
    .list-clean li {{
      padding: 6px 12px;
      border-bottom: 1px solid var(--border);
      font-size: 0.82rem;
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      word-break: break-word;
    }}
    .list-clean li:hover {{ background: var(--surface-alt); }}
    .list-clean li:last-child {{ border-bottom: none; }}
    .li-main {{
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      min-width: 0;
    }}
    .table-scroll {{
      max-height: 400px;
      overflow-y: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--border-strong) transparent;
    }}
    .list-scroll {{
      max-height: 280px;
      overflow-y: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--border-strong) transparent;
    }}
    .workspace.single-cat .table-scroll,
    .workspace.single-cat .list-scroll {{
      max-height: 74vh;
    }}
    .table-scroll thead th {{
      position: sticky;
      top: 0;
      z-index: 2;
      box-shadow: inset 0 -1px 0 var(--border);
    }}
    .rbac-item {{
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
    }}
    .rbac-item:last-child {{ border-bottom: none; }}
    .rbac-item:hover {{ background: var(--surface-alt); }}
    .rbac-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 6px;
    }}
    .rbac-perms {{
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
      padding-left: 2px;
    }}
    details.fold-block {{
      border-bottom: 1px solid var(--border);
    }}
    details.fold-block:last-child {{
      border-bottom: none;
    }}
    details.fold-block summary {{
      cursor: pointer;
      padding: 7px 14px;
      font-size: 0.81rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      user-select: none;
      list-style: none;
      background: var(--surface);
    }}
    details.fold-block summary::-webkit-details-marker {{ display: none; }}
    details.fold-block summary:hover {{
      background: var(--surface-alt);
    }}
    details.fold-block[open] summary {{
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
    }}
    .grp-left {{
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }}
    .grp-caret {{
      font-family: var(--mono);
      font-size: 0.72rem;
      color: var(--muted);
      width: 12px;
      display: inline-block;
    }}
    details.fold-block[open] .grp-caret {{
      transform: rotate(90deg);
    }}
    .grp-name {{
      font-family: var(--mono);
      font-weight: 600;
      color: var(--text);
    }}
    .grp-right {{
      display: flex;
      align-items: center;
      gap: 5px;
      flex-shrink: 0;
    }}
    .flag-grid {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      padding: 10px 14px;
    }}
    .flag-pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 4px 9px;
      font-size: 0.8rem;
    }}
    .muted {{ color: var(--muted); font-size: 0.8rem; }}
    .empty-msg {{
      padding: 14px;
      margin: 0;
      color: var(--muted);
      font-size: 0.82rem;
    }}
    .empty-global {{
      text-align: center;
      padding: 32px;
      color: var(--muted);
      border: 1px dashed var(--border);
      border-radius: 8px;
    }}
    footer {{
      margin-top: 8px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.74rem;
      font-family: var(--mono);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }}
    [hidden] {{ display: none !important; }}
    @media (max-width: 960px) {{
      .shell {{
        grid-template-columns: 1fr;
      }}
      .sidebar {{
        position: static;
      }}
      .filter-group {{
        flex-direction: row;
        flex-wrap: wrap;
      }}
      .filter-btn {{
        width: auto;
      }}
    }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand-row">
        <h1>preauth-lens</h1>
        <span class="pill">{_esc(mode_badge)}</span>
        <span class="pill">v{_esc(VERSION)}</span>
        <span class="sep">/</span>
        <span class="target-path" title="{_esc(subtitle)}">{_esc(subtitle)}</span>
      </div>
      <button id="theme-toggle" class="btn" type="button">Light Theme</button>
    </div>
  </header>

  <div class="shell">
    <aside class="sidebar">
      {sidebar_top_html}
      <nav class="panel" aria-label="Categories">
        <div class="side-title">Sections</div>
        <div class="filter-group" id="filter-group">
          {nav_buttons_html}
        </div>
      </nav>
    </aside>

    <div class="workspace" id="workspace">
      {top_extra_html}

      <div class="toolbar">
        <input id="search-input" class="search-box" type="search" placeholder="Filter endpoints, chunks, routes, roles, flags, source files..." aria-label="Search findings" />
        <span id="match-counter" class="match-count"></span>
      </div>

      <main id="report-sections" style="display:flex;flex-direction:column;gap:12px;">
        {sections_html}
      </main>
      <div id="empty-global" class="empty-global" hidden>No matching findings for the active filter.</div>

      <footer>
        <span>preauth-lens v{_esc(VERSION)} &middot; offline static audit</span>
        <span>zero CDN &middot; zero network requests</span>
      </footer>
    </div>
  </div>

  <script>{inline_js}</script>
</body>
</html>
"""


def _html_sources_span(sources: list[str] | None) -> str:
    if not sources:
        return ""
    joined = ", ".join(sources[:2])
    if len(sources) > 2:
        joined += f" (+{len(sources) - 2})"
    return f'<span class="src-tag">{_esc(joined)}</span>'


def _render_api_rows_html(items: list[tuple[str, dict[str, Any]]]) -> str:
    rows: list[str] = []
    for ep, meta in items:
        methods = (
            "".join(_method_badge_html(m) for m in meta["methods"])
            if meta["methods"]
            else '<span class="muted">-</span>'
        )
        qparams = (
            "".join(f'<span class="badge">?{_esc(q)}</span>' for q in meta["query_params"])
            if meta["query_params"]
            else '<span class="muted">-</span>'
        )
        origins = meta.get("origins") or []
        orig_html = "".join(
            f' <span class="badge">{_esc(orig)}</span>' for orig in origins
        )
        srcs = meta.get("sources") or []
        src_text = ", ".join(srcs[:2]) + (f" (+{len(srcs) - 2})" if len(srcs) > 2 else "")
        src_cell = f'<span class="src-cell">{_esc(src_text)}</span>' if srcs else '<span class="muted">-</span>'
        rows.append(
            f'<tr class="finding-item"><td style="width:110px;">{methods}</td>'
            f'<td><code>{_esc(ep)}</code>{orig_html}</td>'
            f'<td style="width:160px;">{qparams}</td>'
            f'<td style="width:190px;">{src_cell}</td></tr>'
        )
    return (
        "<table><thead><tr><th>Method</th><th>Endpoint</th>"
        f"<th>Params</th><th>Source</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _render_scan_html(result: dict[str, Any]) -> str:
    r = result["risk"]
    s = result["summary"]
    f = result["findings"]
    sev_cls = _risk_css_class(r["score"])

    # Sidebar: compact score card + tight 5-row score breakdown
    bars: list[str] = []
    for item in r["breakdown"]:
        pct = int(round((item["score"] / item["max"]) * 100)) if item["max"] else 0
        bar_cls = _risk_css_class(pct)
        bars.append(
            f'<div class="bar-row" title="{_esc(item["detail"])}">'
            f'<div class="bar-head">'
            f'<span class="bar-name">{_esc(item["category"])}</span>'
            f'<span class="bar-val">{_esc(item["score"])}/{_esc(item["max"])}</span></div>'
            f'<div class="bar-track"><div class="bar-fill {bar_cls}" style="width:{pct}%"></div></div>'
            f'</div>'
        )

    excl_str = f" &middot; {s['files_excluded']} excl" if s.get("files_excluded") else ""
    sidebar_top_html = (
        f'<div class="panel">'
        f'<div class="side-title">OPSEC Risk Score</div>'
        f'<div class="score-head">'
        f'<div class="score-num {sev_cls}">{_esc(r["score"])} / {_esc(r["max_score"])}</div>'
        f'<span class="score-band {sev_cls}">{_esc(r["band"])}</span>'
        f'</div>'
        f'<div class="meta-strip">'
        f'<span>{_esc(s["files_scanned"])} file(s){excl_str}</span>'
        f'<span>{_esc(result["elapsed_ms"])} ms</span>'
        f'</div>'
        f'</div>'
        f'<div class="panel">'
        f'<div class="side-title">Score Breakdown</div>'
        f'{"".join(bars)}'
        f'</div>'
    )

    warn_html = ""
    if result.get("warnings"):
        warn_items = "".join(
            f'<div class="banner-body" style="font-size:0.84rem;font-weight:500;">{_esc(w)}</div>'
            for w in result["warnings"]
        )
        warn_html = (
            f'<div class="banner banner-warn">'
            f'<div class="banner-title">WARNING</div>{warn_items}</div>'
        )

    recs_html = ""
    if r["recommendations"]:
        rec_items = "".join(f"<li>{_esc(rec)}</li>" for rec in r["recommendations"])
        recs_html = (
            f'<details class="remediation-card" open>'
            f'<summary><span>Blue Team Remediation Checklist</span>'
            f'<span class="card-hint">{_esc(len(r["recommendations"]))} action(s)</span></summary>'
            f'<ol class="rec-list">{rec_items}</ol></details>'
        )

    top_extra_html = f"{warn_html}{recs_html}"

    sections: list[str] = []

    # 1. API Endpoints (single clean flat table inside a fixed-height scrollable viewport)
    api_items_all = list(f["api_endpoints"].items())
    if api_items_all:
        wrap_cls = "table-scroll" if len(api_items_all) > 10 else ""
        table_html = _render_api_rows_html(api_items_all)
        api_body = f'<div class="{wrap_cls}">{table_html}</div>' if wrap_cls else table_html
        api_hint = f"{len(api_items_all)} endpoint(s)"
    else:
        api_body = '<p class="empty-msg">No API endpoints detected.</p>'
        api_hint = "0"
    sections.append(
        f'<section class="card" data-category="api">'
        f'<div class="card-head"><h2><span class="sec-idx">01</span> API Endpoints <span class="badge">{_esc(s["api_endpoints"])}</span></h2>'
        f'<span class="card-hint">{api_hint}</span></div>'
        f'<div class="card-body-flush">{api_body}</div></section>'
    )

    # 2. Chunks & Files
    file_rows = []
    for fm in f["files"]:
        va = fm.get("vite_asset")
        chunk_badge = (
            f'<span class="code-chip">{_esc(va["base"])}:{_esc(va["build_hash"])}</span>'
            if va
            else '<span class="muted">-</span>'
        )
        file_rows.append(
            f'<tr class="finding-item"><td><code>{_esc(fm["path"])}</code></td>'
            f"<td>{chunk_badge}</td><td class=\"mono\">{_esc(fm['size_bytes'])} B</td>"
            f'<td class="src-cell">{_esc(fm["sha256"][:16])}</td></tr>'
        )
    deps_html = ""
    if f["vite_chunks"]["map_deps"]:
        dep_count = len(f["vite_chunks"]["map_deps"])
        dep_items = "".join(
            f'<li class="finding-item"><span class="li-main"><span class="badge">mapDeps</span> '
            f'<code>{_esc(dep)}</code></span></li>'
            for dep in f["vite_chunks"]["map_deps"]
        )
        open_attr = " open" if dep_count <= 5 else ""
        deps_html = (
            f'<details class="fold-block"{open_attr} style="border-top:1px solid var(--border);">'
            f'<summary><span class="grp-left"><span class="grp-caret">&rsaquo;</span>'
            f'<span class="grp-name">__vite__mapDeps</span></span>'
            f'<span class="grp-right"><span class="badge">{_esc(dep_count)}</span></span></summary>'
            f'<ul class="list-clean">{dep_items}</ul></details>'
        )
    if file_rows:
        raw_files_table = (
            "<table><thead><tr><th>File</th><th>Vite Chunk</th><th>Size</th><th>SHA-256</th></tr></thead>"
            f"<tbody>{''.join(file_rows)}</tbody></table>"
        )
        files_table = (
            f'<div class="table-scroll">{raw_files_table}</div>'
            if len(file_rows) > 10
            else raw_files_table
        )
    else:
        files_table = '<p class="empty-msg">No supported files scanned.</p>'
    sections.append(
        f'<section class="card" data-category="chunks">'
        f'<div class="card-head"><h2><span class="sec-idx">02</span> Vite Chunks &amp; File Hashes <span class="badge">{_esc(s["files_scanned"])}</span></h2>'
        f'<span class="card-hint">{_esc(len(f["vite_chunks"]["map_deps"]))} lazy mapDeps</span></div>'
        f'<div class="card-body-flush">{files_table}{deps_html}</div></section>'
    )

    # 3. Routes (single clean flat list inside a fixed-height scrollable viewport when long)
    routes_all = f["routes"]["all"]
    int_set = set(f["routes"]["internal"])
    rt_sources = f["routes"].get("sources", {})
    if routes_all:
        route_items = []
        for rt in routes_all:
            tag = '<span class="badge badge-warn">INTERNAL</span>' if rt in int_set else ""
            route_items.append(
                f'<li class="finding-item"><span class="li-main"><code>{_esc(rt)}</code>{tag}</span>'
                f'{_html_sources_span(rt_sources.get(rt))}</li>'
            )
        list_html = f'<ul class="list-clean">{"".join(route_items)}</ul>'
        routes_body = f'<div class="list-scroll">{list_html}</div>' if len(routes_all) > 10 else list_html
        routes_hint = f"{s['internal_routes']} internal"
    else:
        routes_body = '<p class="empty-msg">No frontend routes detected.</p>'
        routes_hint = "0"
    sections.append(
        f'<section class="card" data-category="routes">'
        f'<div class="card-head"><h2><span class="sec-idx">03</span> Frontend Routes <span class="badge">{_esc(s["routes"])}</span></h2>'
        f'<span class="card-hint">{routes_hint}</span></div>'
        f'<div class="card-body-flush">{routes_body}</div></section>'
    )

    # 4. RBAC & Roles
    if f["rbac"]["roles"]:
        priv_set = set(f["rbac"]["privileged_roles"])
        rbac_sources = f["rbac"].get("sources", {})
        role_items = []
        for role in f["rbac"]["roles"]:
            tag = (
                '<span class="badge badge-warn">PRIVILEGED</span>'
                if role in priv_set
                else '<span class="badge">ROLE</span>'
            )
            perms = f["rbac"]["permission_matrix"].get(role, [])
            perm_block = (
                f'<div class="rbac-perms">'
                + "".join(f'<span class="code-chip">{_esc(p)}</span>' for p in perms)
                + "</div>"
                if perms
                else ""
            )
            role_items.append(
                f'<div class="finding-item rbac-item">'
                f'<div class="rbac-head"><span class="li-main">{tag} '
                f'<strong class="mono">{_esc(role)}</strong></span>'
                f'{_html_sources_span(rbac_sources.get(role))}</div>'
                f'{perm_block}</div>'
            )
        rbac_body = "".join(role_items)
    else:
        rbac_body = '<p class="empty-msg">No RBAC role maps detected.</p>'
    sections.append(
        f'<section class="card" data-category="rbac">'
        f'<div class="card-head"><h2><span class="sec-idx">04</span> RBAC &amp; Roles <span class="badge">{_esc(s["roles"])}</span></h2>'
        f'<span class="card-hint">{_esc(s["privileged_roles"])} privileged</span></div>'
        f'<div class="card-body-flush">{rbac_body}</div></section>'
    )

    # 5. Feature Flags (compact pill wrap)
    if f["feature_flags"]:
        ff_sources = f.get("feature_flag_sources", {})
        ff_items = "".join(
            f'<span class="finding-item flag-pill"><code>{_esc(flag)}</code>'
            f'{_html_sources_span(ff_sources.get(flag))}</span>'
            for flag in f["feature_flags"]
        )
        ff_body = f'<div class="flag-grid">{ff_items}</div>'
    else:
        ff_body = '<p class="empty-msg">No feature flags detected.</p>'
    sections.append(
        f'<section class="card" data-category="flags">'
        f'<div class="card-head"><h2><span class="sec-idx">05</span> Feature Flags <span class="badge">{_esc(s["feature_flags"])}</span></h2></div>'
        f'<div class="card-body-flush">{ff_body}</div></section>'
    )

    # 6. Infra / CLI / DB Leaks
    infra_items: list[str] = []
    inf_sources = f["infra_leaks"].get("sources", {})
    for label, key in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for entry in f["infra_leaks"][key]:
            infra_items.append(
                f'<li class="finding-item"><span class="li-main">'
                f'<span class="badge badge-warn">{_esc(label)}</span> '
                f'<code>{_esc(entry)}</code></span>{_html_sources_span(inf_sources.get(entry))}</li>'
            )
    infra_body = (
        f'<ul class="list-clean">{"".join(infra_items)}</ul>'
        if infra_items
        else '<p class="empty-msg">No internal infrastructure leaks detected.</p>'
    )
    sections.append(
        f'<section class="card" data-category="infra">'
        f'<div class="card-head"><h2><span class="sec-idx">06</span> Internal Infra / CLI / DB Leaks <span class="badge">{_esc(s["infra_leaks"])}</span></h2></div>'
        f'<div class="card-body-flush">{infra_body}</div></section>'
    )

    # 7. Source Maps & Secrets
    sm_sec_items: list[str] = []
    for sm in f["source_maps"]:
        sm_sec_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-chg">SourceMap:{_esc(sm["kind"])}</span> '
            f'<code>{_esc(sm["file"])}</code> &rarr; <code>{_esc(sm["source_map"])}</code></span></li>'
        )
    for sec in f["secrets"]:
        key_hint = f' <span class="muted">key=</span><code>{_esc(sec["key"])}</code>' if sec.get("key") else ""
        if sec.get("severity") == "info":
            prov = sec.get("provider") or sec["kind"]
            sm_sec_items.append(
                f'<li class="finding-item"><span class="li-main">'
                f'<span class="badge">PublicKey:{_esc(prov)} (info)</span> '
                f'<code>{_esc(sec["preview"])}</code>{key_hint}</span>'
                f'<span class="src-cell">{_esc(sec["file"])} &middot; len={_esc(sec["length"])}</span></li>'
            )
        else:
            sm_sec_items.append(
                f'<li class="finding-item"><span class="li-main">'
                f'<span class="badge badge-warn">Secret:{_esc(sec["kind"])}</span> '
                f'<code>{_esc(sec["preview"])}</code>{key_hint}</span>'
                f'<span class="src-cell">{_esc(sec["file"])} &middot; H={_esc(sec["entropy"])}</span></li>'
            )
    sm_sec_body = (
        f'<ul class="list-clean">{"".join(sm_sec_items)}</ul>'
        if sm_sec_items
        else '<p class="empty-msg">No source maps or high-entropy secrets detected.</p>'
    )
    sec_total_badge = s["source_maps"] + len(f["secrets"])
    sections.append(
        f'<section class="card" data-category="secrets">'
        f'<div class="card-head"><h2><span class="sec-idx">07</span> Source Maps &amp; Secrets <span class="badge">{_esc(sec_total_badge)}</span></h2></div>'
        f'<div class="card-body-flush">{sm_sec_body}</div></section>'
    )

    total_nav_items = (
        s["api_endpoints"]
        + s["files_scanned"]
        + s["routes"]
        + s["roles"]
        + s["feature_flags"]
        + s["infra_leaks"]
        + sec_total_badge
    )
    nav_counts = {
        "all": total_nav_items,
        "api": s["api_endpoints"],
        "chunks": s["files_scanned"],
        "routes": s["routes"],
        "rbac": s["roles"],
        "flags": s["feature_flags"],
        "infra": s["infra_leaks"],
        "secrets": sec_total_badge,
    }

    return _render_html_shell(
        title=f"preauth-lens | OPSEC Scan Report - {result['target']}",
        mode_badge="OPSEC SCAN",
        subtitle=str(result["target"]),
        sidebar_top_html=sidebar_top_html,
        nav_counts=nav_counts,
        top_extra_html=top_extra_html,
        sections_html="".join(sections),
    )


def _render_diff_html(result: dict[str, Any]) -> str:
    r = result["risk"]
    s = result["summary"]
    d = result["diff"]
    delta_sign = "+" if r["score_delta"] > 0 else ""
    new_sev_cls = _risk_css_class(r["new_score"])

    sidebar_top_html = (
        f'<div class="panel">'
        f'<div class="side-title">OPSEC Score Delta</div>'
        f'<div class="score-head">'
        f'<div class="score-num {new_sev_cls}">{_esc(r["old_score"])} &rarr; {_esc(r["new_score"])}</div>'
        f'<span class="score-band {new_sev_cls}">{_esc(delta_sign + str(r["score_delta"]))}</span>'
        f'</div>'
        f'<div class="muted" style="margin-top:4px;">{_esc(r["new_band"])}</div>'
        f'<div class="meta-strip">'
        f'<span>{_esc(s["semantic_change_count"])} semantic diff(s)</span>'
        f'<span>{_esc(result["elapsed_ms"])} ms</span>'
        f'</div>'
        f'</div>'
        f'<div class="panel">'
        f'<div class="side-title">Release Pulse</div>'
        f'<div class="bar-row"><div class="bar-head"><span class="bar-name">Chunks</span>'
        f'<span class="bar-val">+{_esc(s["chunks_added"])} / ~{_esc(s["chunks_changed"])} / -{_esc(s["chunks_removed"])}</span></div></div>'
        f'<div class="bar-row"><div class="bar-head"><span class="bar-name">API Surface</span>'
        f'<span class="bar-val">+{_esc(s["api_added"])} / -{_esc(s["api_removed"])} / ~{_esc(s["api_changed"])}</span></div></div>'
        f'<div class="bar-row"><div class="bar-head"><span class="bar-name">Routes / RBAC</span>'
        f'<span class="bar-val">+{_esc(s["routes_added"] + s["roles_added"])} / -{_esc(s["routes_removed"] + s["roles_removed"])}</span></div></div>'
        f'</div>'
    )

    warn_html = ""
    if result.get("warnings"):
        warn_items = "".join(
            f'<div class="banner-body" style="font-size:0.84rem;font-weight:500;">{_esc(w)}</div>'
            for w in result["warnings"]
        )
        warn_html = (
            f'<div class="banner banner-warn">'
            f'<div class="banner-title">WARNING</div>{warn_items}</div>'
        )

    top_extra_html = (
        f"{warn_html}"
        f'<div class="banner"><div class="banner-title">Automatic Deploy Summary</div>'
        f'<div class="banner-body">{_esc(result["deploy_summary"])}</div></div>'
    )

    sections: list[str] = []

    # 1. API Diff
    api = d["api_endpoints"]
    api_items: list[str] = []
    for ep, meta in api["added"].items():
        m = "".join(_method_badge_html(x) for x in meta["methods"]) if meta["methods"] else '<span class="muted">-</span>'
        q = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
        api_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-add">ADDED</span> {m} <code>{_esc(ep + q)}</code></span>'
            f'{_html_sources_span(meta.get("sources"))}</li>'
        )
    for ep, meta in api["removed"].items():
        m = "".join(_method_badge_html(x) for x in meta["methods"]) if meta["methods"] else '<span class="muted">-</span>'
        q = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
        api_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-rem">REMOVED</span> {m} <code>{_esc(ep + q)}</code></span>'
            f'{_html_sources_span(meta.get("sources"))}</li>'
        )
    for ep, chg in api["changed"].items():
        notes: list[str] = []
        if chg["methods_added"]:
            notes.append("+methods:" + ",".join(chg["methods_added"]))
        if chg["methods_removed"]:
            notes.append("-methods:" + ",".join(chg["methods_removed"]))
        if chg["query_params_added"]:
            notes.append("+params:" + ",".join(chg["query_params_added"]))
        if chg["query_params_removed"]:
            notes.append("-params:" + ",".join(chg["query_params_removed"]))
        api_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-chg">CHANGED</span> <code>{_esc(ep)}</code></span>'
            f'<span class="src-cell">{_esc("; ".join(notes))}</span></li>'
        )
    api_body = (
        f'<ul class="list-clean">{"".join(api_items)}</ul>'
        if api_items
        else '<p class="empty-msg">No API endpoint changes.</p>'
    )
    api_diff_cnt = s["api_added"] + s["api_removed"] + s["api_changed"]
    sections.append(
        f'<section class="card" data-category="api">'
        f'<div class="card-head"><h2><span class="sec-idx">01</span> API Endpoints Diff <span class="badge">+{_esc(s["api_added"])} / -{_esc(s["api_removed"])} / ~{_esc(s["api_changed"])}</span></h2></div>'
        f'<div class="card-body-flush">{api_body}</div></section>'
    )

    # 2. Chunks & File Hashes Diff (fold UNCHANGED and mapDeps ~ into <details>)
    ch = d["chunks"]
    chunk_items: list[str] = []
    for item in ch["added"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> '
            f'<code>{_esc(item["path"])}</code></span>'
            f'<span class="src-cell">{_esc(item["size_bytes"])} B &middot; sha256:{_esc(item["sha256"][:12])}</span></li>'
        )
    for item in ch["removed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> '
            f'<code>{_esc(item["path"])}</code></span>'
            f'<span class="src-cell">{_esc(item["size_bytes"])} B</span></li>'
        )
    for item in ch["changed"]:
        sd = item["size_delta"]
        sd_str = f"+{sd}" if sd > 0 else str(sd)
        h_info = (
            f"{item['old_build_hash']} -> {item['new_build_hash']}"
            if item["old_build_hash"] or item["new_build_hash"]
            else f"{item['old_sha256'][:12]} -> {item['new_sha256'][:12]}"
        )
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-chg">CHANGED</span> '
            f'<code>{_esc(item["logical"])}</code></span>'
            f'<span class="src-cell">{_esc(h_info)} ({_esc(sd_str)} B)</span></li>'
        )
    md = d["map_deps"]
    for dep in md["added"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">mapDeps +</span> '
            f'<code>{_esc(dep)}</code></span></li>'
        )
    for dep in md["removed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">mapDeps -</span> '
            f'<code>{_esc(dep)}</code></span></li>'
        )

    chunks_body_parts: list[str] = []
    if chunk_items:
        chunks_body_parts.append(f'<ul class="list-clean">{"".join(chunk_items)}</ul>')
    elif not ch["unchanged"] and not md["changed"]:
        chunks_body_parts.append('<p class="empty-msg">No chunk changes.</p>')

    if md["changed"]:
        md_chg_items = "".join(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-chg">mapDeps ~</span> '
            f'<code>{_esc(dep["logical"])}</code></span>'
            f'<span class="src-cell">{_esc(dep["old"])} &rarr; {_esc(dep["new"])}</span></li>'
            for dep in md["changed"]
        )
        chunks_body_parts.append(
            f'<details class="fold-block">'
            f'<summary><span class="grp-left"><span class="grp-caret">&rsaquo;</span>'
            f'<span class="grp-name">mapDeps ~ hash rotations</span></span>'
            f'<span class="grp-right"><span class="badge">{_esc(len(md["changed"]))}</span></span></summary>'
            f'<ul class="list-clean">{md_chg_items}</ul></details>'
        )

    if ch["unchanged"]:
        unch_items = "".join(
            f'<li class="finding-item"><span class="li-main"><span class="badge">UNCHANGED</span> '
            f'<code>{_esc(item["path"])}</code></span></li>'
            for item in ch["unchanged"]
        )
        chunks_body_parts.append(
            f'<details class="fold-block">'
            f'<summary><span class="grp-left"><span class="grp-caret">&rsaquo;</span>'
            f'<span class="grp-name">UNCHANGED files &amp; chunks</span></span>'
            f'<span class="grp-right"><span class="badge">{_esc(len(ch["unchanged"]))}</span></span></summary>'
            f'<ul class="list-clean">{unch_items}</ul></details>'
        )

    chunks_diff_cnt = s["chunks_added"] + s["chunks_removed"] + s["chunks_changed"]
    sections.append(
        f'<section class="card" data-category="chunks">'
        f'<div class="card-head"><h2><span class="sec-idx">02</span> File &amp; Chunk Hashes <span class="badge">+{_esc(s["chunks_added"])} / -{_esc(s["chunks_removed"])} / ~{_esc(s["chunks_changed"])} / ={_esc(s["chunks_unchanged"])}</span></h2></div>'
        f'<div class="card-body-flush">{"".join(chunks_body_parts)}</div></section>'
    )

    # 3. Routes Diff
    rt = d["routes"]
    rt_items: list[str] = []
    int_add = set(rt["internal_added"])
    int_rem = set(rt["internal_removed"])
    for route in rt["added"]:
        tag = '<span class="badge badge-warn">INTERNAL</span>' if route in int_add else ""
        rt_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> <code>{_esc(route)}</code>{tag}</span></li>'
        )
    for route in rt["removed"]:
        tag = '<span class="badge badge-warn">INTERNAL</span>' if route in int_rem else ""
        rt_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> <code>{_esc(route)}</code>{tag}</span></li>'
        )
    rt_body = (
        f'<ul class="list-clean">{"".join(rt_items)}</ul>'
        if rt_items
        else '<p class="empty-msg">No frontend route changes.</p>'
    )
    rt_diff_cnt = s["routes_added"] + s["routes_removed"]
    sections.append(
        f'<section class="card" data-category="routes">'
        f'<div class="card-head"><h2><span class="sec-idx">03</span> Frontend Routes Diff <span class="badge">+{_esc(s["routes_added"])} / -{_esc(s["routes_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{rt_body}</div></section>'
    )

    # 4. RBAC Diff
    rb = d["rbac"]
    pm = rb["permission_matrix"]
    rb_items: list[str] = []
    for role in rb["roles_added"]:
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ROLE +</span> <strong>{_esc(role)}</strong></span></li>'
        )
    for role in rb["roles_removed"]:
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">ROLE -</span> <strong>{_esc(role)}</strong></span></li>'
        )
    for role, perms in pm["added"].items():
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">MATRIX +</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(", ".join(perms))}</code></span></li>'
        )
    for role, perms in pm["removed"].items():
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">MATRIX -</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(", ".join(perms))}</code></span></li>'
        )
    for role, chg in pm["changed"].items():
        parts = []
        if chg["added"]:
            parts.append("+" + ",".join(chg["added"]))
        if chg["removed"]:
            parts.append("-" + ",".join(chg["removed"]))
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-chg">MATRIX ~</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(" ".join(parts))}</code></span></li>'
        )
    rb_body = (
        f'<ul class="list-clean">{"".join(rb_items)}</ul>'
        if rb_items
        else '<p class="empty-msg">No RBAC or role changes.</p>'
    )
    rb_diff_cnt = len(rb_items)
    sections.append(
        f'<section class="card" data-category="rbac">'
        f'<div class="card-head"><h2><span class="sec-idx">04</span> RBAC &amp; Roles Diff <span class="badge">+{_esc(s["roles_added"])} / -{_esc(s["roles_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{rb_body}</div></section>'
    )

    # 5. Feature Flags Diff
    ff = d["feature_flags"]
    ff_items = [
        f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> <code>{_esc(flag)}</code></span></li>'
        for flag in ff["added"]
    ] + [
        f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> <code>{_esc(flag)}</code></span></li>'
        for flag in ff["removed"]
    ]
    ff_body = (
        f'<ul class="list-clean">{"".join(ff_items)}</ul>'
        if ff_items
        else '<p class="empty-msg">No feature flag changes.</p>'
    )
    ff_diff_cnt = s["feature_flags_added"] + s["feature_flags_removed"]
    sections.append(
        f'<section class="card" data-category="flags">'
        f'<div class="card-head"><h2><span class="sec-idx">05</span> Feature Flags Diff <span class="badge">+{_esc(s["feature_flags_added"])} / -{_esc(s["feature_flags_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{ff_body}</div></section>'
    )

    # 6. Infra Leaks Diff
    inf = d["infra_leaks"]
    inf_items: list[str] = []
    for label, key in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for entry in inf[key]["added"]:
            inf_items.append(
                f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> '
                f'<span class="badge">{_esc(label)}</span> <code>{_esc(entry)}</code></span></li>'
            )
        for entry in inf[key]["removed"]:
            inf_items.append(
                f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> '
                f'<span class="badge">{_esc(label)}</span> <code>{_esc(entry)}</code></span></li>'
            )
    inf_body = (
        f'<ul class="list-clean">{"".join(inf_items)}</ul>'
        if inf_items
        else '<p class="empty-msg">No internal infrastructure leak changes.</p>'
    )
    inf_diff_cnt = s["infra_leaks_added"] + s["infra_leaks_removed"]
    sections.append(
        f'<section class="card" data-category="infra">'
        f'<div class="card-head"><h2><span class="sec-idx">06</span> Internal Infra / CLI / DB Diff <span class="badge">+{_esc(s["infra_leaks_added"])} / -{_esc(s["infra_leaks_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{inf_body}</div></section>'
    )

    # 7. Source Maps & Secrets Diff
    sm = d["source_maps"]
    sec = d["secrets"]
    sec_items: list[str] = []
    for item in sm["added"]:
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">SourceMap +</span> '
            f'<code>{_esc(item["file"])}</code> &rarr; <code>{_esc(item["source_map"])}</code></span></li>'
        )
    for item in sm["removed"]:
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">SourceMap -</span> '
            f'<code>{_esc(item["file"])}</code> &rarr; <code>{_esc(item["source_map"])}</code></span></li>'
        )
    for item in sec["added"]:
        lbl = "PublicKey +" if item.get("severity") == "info" else "Secret +"
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">{lbl}</span> '
            f'<code>{_esc(item["preview"])}</code></span>'
            f'<span class="src-cell">{_esc(item["file"])} &middot; H={_esc(item["entropy"])}</span></li>'
        )
    for item in sec["removed"]:
        lbl = "PublicKey -" if item.get("severity") == "info" else "Secret -"
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">{lbl}</span> '
            f'<code>{_esc(item["preview"])}</code></span>'
            f'<span class="src-cell">{_esc(item["file"])} &middot; H={_esc(item["entropy"])}</span></li>'
        )
    sec_body = (
        f'<ul class="list-clean">{"".join(sec_items)}</ul>'
        if sec_items
        else '<p class="empty-msg">No source map or secret changes.</p>'
    )
    sec_diff_cnt = len(sec_items)
    sections.append(
        f'<section class="card" data-category="secrets">'
        f'<div class="card-head"><h2><span class="sec-idx">07</span> Source Maps &amp; Secrets Diff <span class="badge">+{_esc(s["source_maps_added"] + s["secrets_added"])} / -{_esc(s["source_maps_removed"] + s["secrets_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{sec_body}</div></section>'
    )

    nav_counts = {
        "all": s["semantic_change_count"] + chunks_diff_cnt,
        "api": api_diff_cnt,
        "chunks": chunks_diff_cnt,
        "routes": rt_diff_cnt,
        "rbac": rb_diff_cnt,
        "flags": ff_diff_cnt,
        "infra": inf_diff_cnt,
        "secrets": sec_diff_cnt,
    }

    return _render_html_shell(
        title=f"preauth-lens | Semantic JS Diff - {result['old_target']} -> {result['new_target']}",
        mode_badge="SEMANTIC DIFF",
        subtitle=f"{result['old_target']}  ->  {result['new_target']}",
        sidebar_top_html=sidebar_top_html,
        nav_counts=nav_counts,
        top_extra_html=top_extra_html,
        sections_html="".join(sections),
    )


def render_html_report(result: dict[str, Any]) -> str:
    """Render a self-contained, zero-CDN, XSS-safe interactive HTML report."""
    mode = result.get("mode")
    if mode == "scan":
        return _render_scan_html(result)
    if mode == "diff":
        return _render_diff_html(result)
    raise ValueError(f"Unsupported report mode: {mode}")
