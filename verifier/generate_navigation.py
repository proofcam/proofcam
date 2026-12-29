#!/usr/bin/env python3
"""
ProofCam H82 "One ProofCam" Build-Time Navigation Generator & Drift Checker (`verifier/generate_navigation.py`).

Generates the single authoritative `<header>` and `<footer>` from `verifier/shared/navigation.json`
into every standard page under `verifier/` (excluding `/demo/` and `/offline/`).

Usage:
  python3 verifier/generate_navigation.py --write   # Regenerate all 12 standard HTML pages
  python3 verifier/generate_navigation.py --check   # Fail non-zero if any page drifted (used in CI)
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

VERIFIER_DIR = Path(__file__).resolve().parent
CONFIG_PATH = VERIFIER_DIR / "shared" / "navigation.json"

HEADER_START = "<!-- PROOFCAM:HEADER:START -->"
HEADER_END = "<!-- PROOFCAM:HEADER:END -->"
FOOTER_START = "<!-- PROOFCAM:FOOTER:START -->"
FOOTER_END = "<!-- PROOFCAM:FOOTER:END -->"
NAV_CSS_HREF = "/styles/site-navigation.css"
NAV_CSS_TAG = f'<link rel="stylesheet" href="{NAV_CSS_HREF}" />'

HEADER_REGION_RE = re.compile(
    rf"{re.escape(HEADER_START)}.*?{re.escape(HEADER_END)}|<header\b[^>]*>.*?</header>",
    re.DOTALL,
)
FOOTER_REGION_RE = re.compile(
    rf"{re.escape(FOOTER_START)}.*?{re.escape(FOOTER_END)}|<footer\b[^>]*>.*?</footer>",
    re.DOTALL,
)


def render_header(cfg: dict, active_key: str | None) -> str:
    brand = cfg["brand"]
    cta = cfg["cta"]

    desktop_links: list[str] = []
    mobile_links: list[str] = []
    for item in cfg["primary_links"]:
        is_active = active_key == item["key"]
        href = html.escape(item["href"], quote=True)
        label = html.escape(item["label"])
        cls_d = "pc-nav-link active" if is_active else "pc-nav-link"
        cls_m = "pc-mobile-link active" if is_active else "pc-mobile-link"
        aria = ' aria-current="page"' if is_active else ""
        desktop_links.append(f'      <a class="{cls_d}" href="{href}"{aria}>{label}</a>')
        mobile_links.append(f'          <a class="{cls_m}" href="{href}"{aria}>{label}</a>')

    cta_active = active_key == cta["key"]
    cta_cls = "pc-nav-cta active" if cta_active else "pc-nav-cta"
    cta_aria = ' aria-current="page"' if cta_active else ""
    cta_href = html.escape(cta["href"], quote=True)
    cta_full = html.escape(cta["label"])
    cta_compact = html.escape(cta["compact_label"])

    extras: list[str] = []
    for ex in cfg["mobile_extras"]:
        tone = html.escape(ex["tone"], quote=True)
        href = html.escape(ex["href"], quote=True)
        label = html.escape(ex["label"])
        extras.append(f'          <a class="pc-mobile-extra-btn {tone}" href="{href}">{label}</a>')

    return "\n".join([
        HEADER_START,
        '<header class="pc-site-header">',
        '  <div class="pc-header-inner">',
        f'    <a class="pc-brand" href="{html.escape(brand["href"], quote=True)}">',
        f'      <img src="{html.escape(brand["icon"], quote=True)}" alt="" width="34" height="34" />',
        f'      <span>{html.escape(brand["label"])}</span>',
        '    </a>',
        '    <nav class="pc-desktop-nav" aria-label="Primary">',
        *desktop_links,
        '    </nav>',
        '    <div class="pc-header-actions">',
        f'      <a class="{cta_cls}" href="{cta_href}" aria-label="{cta_full}"{cta_aria}><span class="pc-cta-full">{cta_full}</span><span class="pc-cta-compact" aria-hidden="true">{cta_compact}</span></a>',
        '    </div>',
        '    <details class="pc-mobile-menu">',
        '      <summary aria-label="Toggle navigation menu">',
        '        <span class="pc-sr-only">Menu</span>',
        '        <svg class="pc-icon-open" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>',
        '        <svg class="pc-icon-close" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>',
        '      </summary>',
        '      <div class="pc-mobile-drawer">',
        '        <nav class="pc-mobile-nav-list" aria-label="Mobile navigation">',
        *mobile_links,
        '        </nav>',
        '        <hr class="pc-mobile-divider" />',
        '        <div class="pc-mobile-extras">',
        *extras,
        '        </div>',
        '      </div>',
        '    </details>',
        '  </div>',
        '</header>',
        HEADER_END,
    ])


def render_footer(cfg: dict) -> str:
    brand = cfg["brand"]
    bottom = cfg["footer_bottom"]

    col_blocks: list[str] = []
    for idx, col in enumerate(cfg["footer_columns"]):
        extra_cls = " pc-footer-col-legal" if idx == len(cfg["footer_columns"]) - 1 else ""
        heading = html.escape(col["heading"])
        items = [
            f'          <li><a href="{html.escape(l["href"], quote=True)}">{html.escape(l["label"])}</a></li>'
            for l in col["links"]
        ]
        col_blocks.extend([
            f'      <div class="pc-footer-col{extra_cls}">',
            f'        <h2 class="pc-footer-heading">{heading}</h2>',
            '        <ul class="pc-footer-list">',
            *items,
            '        </ul>',
            '      </div>',
        ])

    return "\n".join([
        FOOTER_START,
        '<footer class="pc-site-footer">',
        '  <div class="pc-footer-inner">',
        '    <div class="pc-footer-grid">',
        '      <div class="pc-footer-brand-col">',
        f'        <a class="pc-footer-brand-link" href="{html.escape(brand["href"], quote=True)}">',
        f'          <img src="{html.escape(brand["icon"], quote=True)}" alt="" width="30" height="30" />',
        f'          <span>{html.escape(brand["label"])}</span>',
        '        </a>',
        f'        <p class="pc-footer-tagline">{html.escape(brand["tagline"])}</p>',
        '      </div>',
        *col_blocks,
        '    </div>',
        '    <div class="pc-footer-bottom">',
        f'      <span>{html.escape(bottom["copyright"])}</span>',
        f'      <a class="pc-footer-gh" href="{html.escape(bottom["github_href"], quote=True)}" target="_blank" rel="noopener noreferrer">{html.escape(bottom["github_label"])}</a>',
        '    </div>',
        '  </div>',
        '</footer>',
        FOOTER_END,
    ])


def ensure_nav_stylesheet(html_text: str) -> str:
    if NAV_CSS_HREF in html_text:
        return html_text
    if "</head>" not in html_text:
        raise RuntimeError("Missing </head> tag")
    return html_text.replace("</head>", f"{NAV_CSS_TAG}\n</head>", 1)


def transform_page(html_text: str, cfg: dict, active_key: str | None) -> str:
    out = ensure_nav_stylesheet(html_text)
    header_html = render_header(cfg, active_key)
    footer_html = render_footer(cfg)

    out, h_count = HEADER_REGION_RE.subn(lambda _m: header_html, out, count=1)
    if h_count != 1:
        raise RuntimeError("Expected exactly one <header> region")

    out, f_count = FOOTER_REGION_RE.subn(lambda _m: footer_html, out, count=1)
    if f_count != 1:
        raise RuntimeError("Expected exactly one <footer> region")

    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify canonical ProofCam sitewide navigation.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write canonical header/footer into all standard pages")
    mode.add_argument("--check", action="store_true", help="Verify all standard pages match navigation.json")
    args = parser.parse_args()

    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    drifted: list[str] = []

    for page in cfg["standard_pages"]:
        rel = page["path"]
        active_key = page["active"]
        path = VERIFIER_DIR / rel
        if not path.is_file():
            print(f"ERROR: Missing standard page {path}", file=sys.stderr)
            return 1
        original = path.read_text(encoding="utf-8")
        updated = transform_page(original, cfg, active_key)
        if updated != original:
            drifted.append(rel)
            if args.write:
                path.write_text(updated, encoding="utf-8")

    if args.check:
        if drifted:
            print("❌ Navigation drift detected in:", ", ".join(drifted), file=sys.stderr)
            print("   Run: python3 verifier/generate_navigation.py --write", file=sys.stderr)
            return 1
        print(f"✅ H82 NAVIGATION CHECK PASSED ({len(cfg['standard_pages'])}/12 standard pages match shared/navigation.json).")
        return 0

    print(f"✅ Updated {len(drifted)}/{len(cfg['standard_pages'])} standard pages from verifier/shared/navigation.json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
