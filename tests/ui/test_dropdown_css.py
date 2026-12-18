# SPDX-License-Identifier: GPL-2.0-only
"""Static CSS regression checks for LuCI .cbi-dropdown / Combobox layout invariants."""
from pathlib import Path
import re
import unittest


REPO = Path(__file__).resolve().parents[2]
CASCADE_CSS = REPO / "package/zte/luci-theme-zwrt/htdocs/luci-static/zwrt/cascade.css"
ZTE_PON_CSS = REPO / "package/zte/luci-app-zte-pon/htdocs/luci-static/resources/zte-pon/zte-pon.css"
ZTE_ROAM_CSS = REPO / "package/zte/luci-app-zte-roam/htdocs/luci-static/resources/zte-roam/zte-roam.css"
HOME_CSS = REPO / "package/zte/luci-app-zte-home/htdocs/luci-static/zte-home/home.css"
ZTE_PON_API = REPO / "package/zte/luci-app-zte-pon/htdocs/luci-static/resources/zte-pon/api.js"
ZTE_SQM_JS = REPO / "package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/network/zte-sqm.js"
ZTE_ROAM_JS = REPO / "package/zte/luci-app-zte-roam/htdocs/luci-static/resources/view/network/zte-roam.js"


def strip_css_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def check_brace_balance(css: str) -> tuple[bool, int, int]:
    """Return (balanced, open_count, close_count) ignoring comments and quoted strings."""
    cleaned = strip_css_comments(css)
    depth = 0
    opens = 0
    closes = 0
    in_quote = None
    escaped = False
    for ch in cleaned:
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "{":
            depth += 1
            opens += 1
        elif ch == "}":
            depth -= 1
            closes += 1
            if depth < 0:
                return False, opens, closes
    return (depth == 0 and in_quote is None), opens, closes


def parse_css_rules(css: str) -> list[tuple[str | None, list[str], dict[str, str]]]:
    """Parse top-level and @media-nested CSS rules into (media, selectors, declarations)."""
    cleaned = strip_css_comments(css)
    rules: list[tuple[str | None, list[str], dict[str, str]]] = []

    def parse_block(text: str, media: str | None) -> None:
        i = 0
        n = len(text)
        while i < n:
            while i < n and text[i].isspace():
                i += 1
            if i >= n:
                break
            brace = text.find("{", i)
            if brace == -1:
                break
            header = text[i:brace].strip()
            depth = 1
            j = brace + 1
            in_quote = None
            escaped = False
            while j < n and depth > 0:
                ch = text[j]
                if in_quote:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == in_quote:
                        in_quote = None
                else:
                    if ch in ("'", '"'):
                        in_quote = ch
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                j += 1
            body = text[brace + 1 : j - 1]
            i = j

            if header.startswith("@media"):
                parse_block(body, header)
            elif header.startswith("@"):
                continue
            else:
                selectors = [re.sub(r"\s+", " ", s.strip()) for s in header.split(",") if s.strip()]
                decls: dict[str, str] = {}
                for part in body.split(";"):
                    if ":" not in part:
                        continue
                    prop, val = part.split(":", 1)
                    decls[prop.strip().lower()] = re.sub(r"\s+", " ", val.strip())
                rules.append((media, selectors, decls))

    parse_block(cleaned, None)
    return rules


def find_rules(
    rules: list[tuple[str | None, list[str], dict[str, str]]],
    selector: str,
    *,
    media: str | None = None,
    include_media: bool = False,
) -> list[dict[str, str]]:
    target = re.sub(r"\s+", " ", selector.strip())
    matched = []
    for r_media, sels, decls in rules:
        if not include_media and r_media != media:
            continue
        if target in sels:
            matched.append(decls)
    return matched


class DropdownCssTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cascade_src = CASCADE_CSS.read_text(encoding="utf-8")
        cls.pon_src = ZTE_PON_CSS.read_text(encoding="utf-8")
        cls.roam_src = ZTE_ROAM_CSS.read_text(encoding="utf-8")
        cls.home_src = HOME_CSS.read_text(encoding="utf-8")
        cls.cascade_rules = parse_css_rules(cls.cascade_src)
        cls.pon_rules = parse_css_rules(cls.pon_src)
        cls.roam_rules = parse_css_rules(cls.roam_src)
        cls.home_rules = parse_css_rules(cls.home_src)

    def test_css_braces_balanced_and_syntax_clean(self) -> None:
        for label, src in (
            ("cascade.css", self.cascade_src),
            ("zte-pon.css", self.pon_src),
            ("zte-roam.css", self.roam_src),
            ("home.css", self.home_src),
        ):
            ok, opens, closes = check_brace_balance(src)
            self.assertTrue(ok, f"{label} has unbalanced braces or unterminated string ({opens} open, {closes} close)")
            self.assertGreater(opens, 15, f"{label} parsed unexpectedly few blocks")

    def test_cascade_dropdown_open_menu_delegates_vertical_position_to_ui_js(self) -> None:
        base_blocks = find_rules(self.cascade_rules, ".cbi-dropdown[open] > ul.dropdown", media=None)
        self.assertTrue(base_blocks, "cascade.css must define base .cbi-dropdown[open] > ul.dropdown rule")

        merged: dict[str, str] = {}
        for decls in base_blocks:
            merged.update(decls)

        # Must never hardcode top / bottom / max-height on any .cbi-dropdown[open] > ul.dropdown rule
        all_blocks = find_rules(self.cascade_rules, ".cbi-dropdown[open] > ul.dropdown", include_media=True)
        for decls in all_blocks:
            self.assertNotIn("top", decls, "cascade.css must not hardcode top: on .cbi-dropdown[open] > ul.dropdown")
            self.assertNotIn("bottom", decls, "cascade.css must not hardcode bottom: on .cbi-dropdown[open] > ul.dropdown")
            self.assertNotIn("max-height", decls, "cascade.css must not hardcode max-height: on .cbi-dropdown[open] > ul.dropdown")

        self.assertEqual(merged.get("position"), "absolute")
        self.assertEqual(merged.get("left"), "0")
        self.assertEqual(merged.get("z-index"), "1100")
        self.assertEqual(merged.get("max-width"), "none")
        self.assertEqual(merged.get("min-width"), "100%")
        self.assertEqual(merged.get("width"), "auto")
        self.assertEqual(merged.get("overflow-y"), "auto")
        self.assertIn("max-height", merged.get("transition", ""), "transition: max-height is required for ui.js transitionend focus")

        # Open menu items must not clip or ellipsis-truncate text under width: auto
        li_blocks = find_rules(self.cascade_rules, ".cbi-dropdown[open] > ul.dropdown > li", media=None)
        self.assertTrue(li_blocks)
        li_merged: dict[str, str] = {}
        for decls in li_blocks:
            li_merged.update(decls)
        self.assertEqual(li_merged.get("overflow"), "visible")
        self.assertEqual(li_merged.get("text-overflow"), "clip")

    def test_zont_page_cbi_section_does_not_clip_dropdowns(self) -> None:
        sec_blocks = find_rules(self.pon_rules, ".zont-page .cbi-section", include_media=True)
        self.assertTrue(sec_blocks, "zte-pon.css must define .zont-page .cbi-section")
        merged: dict[str, str] = {}
        for decls in sec_blocks:
            self.assertNotEqual(
                decls.get("overflow"),
                "hidden",
                ".zont-page .cbi-section must not use overflow: hidden (clips downward dropdowns)",
            )
            self.assertNotEqual(
                decls.get("overflow-y"),
                "hidden",
                ".zont-page .cbi-section must not use overflow-y: hidden",
            )
            merged.update(decls)
        self.assertEqual(merged.get("overflow"), "visible")

        # Preserve rounded top card corners on headings and tabmenus now that overflow is visible
        h3_blocks = find_rules(self.pon_rules, ".zont-page .cbi-section > h3", media=None)
        tab_blocks = find_rules(self.pon_rules, ".zont-page .cbi-tabmenu", media=None)
        self.assertTrue(h3_blocks and tab_blocks)
        self.assertIn("var(--zp-radius) var(--zp-radius) 0 0", h3_blocks[-1].get("border-radius", ""))
        self.assertIn("var(--zp-radius) var(--zp-radius) 0 0", tab_blocks[-1].get("border-radius", ""))

        # Open dropdown field / row / section must elevate above sibling rows
        for sel in (
            ".zont-page .cbi-value-field.cbi-dropdown-open",
            ".zont-page .cbi-value:has(.cbi-dropdown[open])",
            ".zont-page .cbi-section:has(.cbi-dropdown[open])",
        ):
            blocks = find_rules(self.pon_rules, sel, media=None)
            self.assertTrue(blocks, f"zte-pon.css must elevate stacking for {sel}")
            self.assertEqual(blocks[-1].get("position"), "relative")
            self.assertGreaterEqual(int(blocks[-1].get("z-index", "0")), 50)

        # zte-pon.css must also never hardcode top/bottom/max-height on open ul.dropdown
        pon_ul_blocks = find_rules(self.pon_rules, ".zont-page .cbi-dropdown[open] > ul.dropdown", include_media=True)
        for decls in pon_ul_blocks:
            self.assertNotIn("top", decls)
            self.assertNotIn("bottom", decls)
            self.assertNotIn("max-height", decls)

    def test_combobox_inline_input_reset_and_dropdown_width_alignment(self) -> None:
        # Field dropdown width alignment inside .zont-page
        field_dd = find_rules(
            self.pon_rules,
            ".zont-page .cbi-value-field .cbi-dropdown:not(.btn):not(.cbi-button)",
            media=None,
        )
        self.assertTrue(field_dd, "zte-pon.css must align field dropdown width with inputs/selects")
        self.assertEqual(field_dd[-1].get("width"), "min(380px, 100%)")
        self.assertEqual(field_dd[-1].get("max-width"), "100%")
        self.assertEqual(field_dd[-1].get("min-height"), "38px")

        # Combobox internal input reset in both cascade.css and zte-pon.css
        for label, rules, required_sels in (
            (
                "cascade.css",
                self.cascade_rules,
                (
                    '.cbi-dropdown[open] > ul.dropdown > li input[type="text"]',
                    ".cbi-dropdown > ul > li .create-item-input",
                ),
            ),
            (
                "zte-pon.css",
                self.pon_rules,
                (
                    '.zont-page .cbi-value-field .cbi-dropdown[open] > ul.dropdown > li input[type="text"]',
                    '.zont-page .cbi-dropdown[open] > ul.dropdown > li input[type="text"]',
                    ".zont-page .cbi-dropdown > ul > li .create-item-input",
                ),
            ),
        ):
            for sel in required_sels:
                blocks = find_rules(rules, sel, media=None)
                self.assertTrue(blocks, f"{label} missing Combobox input reset for {sel}")
                decls = blocks[-1]
                self.assertEqual(decls.get("width"), "100%", f"{label} {sel} width")
                self.assertEqual(decls.get("min-width"), "0", f"{label} {sel} min-width")
                self.assertEqual(decls.get("min-height"), "30px", f"{label} {sel} min-height")
                self.assertEqual(decls.get("padding"), "4px 8px !important", f"{label} {sel} padding")

    def test_reduced_motion_preserves_transitionend_event(self) -> None:
        for label, src in (("cascade.css", self.cascade_src), ("zte-pon.css", self.pon_src)):
            self.assertNotRegex(
                src,
                r"prefers-reduced-motion:\s*reduce[\s\S]*?transition\s*:\s*none",
                f"{label} prefers-reduced-motion must use transition-duration: 0.01ms instead of transition: none so ui.js transitionend fires",
            )

    def test_zte_pon_css_cache_bust_versions_synced(self) -> None:
        versions = {}
        for path in (ZTE_PON_API, ZTE_SQM_JS, ZTE_ROAM_JS):
            m = re.search(r"zte-pon/zte-pon\.css'\)\s*\+\s*'\?v=(\d+)'", path.read_text(encoding="utf-8"))
            self.assertIsNotNone(m, f"Missing zte-pon.css ?v= query in {path.relative_to(REPO)}")
            versions[path.name] = int(m.group(1))
        self.assertEqual(len(set(versions.values())), 1, f"zte-pon.css cache-bust versions diverged: {versions}")
        self.assertGreaterEqual(next(iter(versions.values())), 52)

    def test_dropdown_more_hidden_and_empty_multiselect_no_option_leak(self) -> None:
        more_blocks = find_rules(self.cascade_rules, ".cbi-dropdown > .more", media=None)
        self.assertTrue(more_blocks, "cascade.css must hide .cbi-dropdown > .more by default")
        self.assertEqual(more_blocks[-1].get("display"), "none")

        leaking_empty = find_rules(self.cascade_rules, ".cbi-dropdown[empty] > ul > li", include_media=True)
        self.assertEqual(leaking_empty, [], "must never expose all unselected items via .cbi-dropdown[empty] > ul > li")

        self.assertTrue(find_rules(self.cascade_rules, ".cbi-dropdown[multiple][more] > .more", media=None))
        self.assertTrue(find_rules(self.cascade_rules, ".cbi-dropdown[multiple][empty] > .more", media=None))

        mobile_ul = find_rules(self.cascade_rules, ".cbi-dropdown[open] > ul.dropdown", media="@media (max-width: 720px)")
        for decls in mobile_ul:
            self.assertNotEqual(
                decls.get("width"),
                "max-content",
                "mobile dropdown must not force width: max-content (conflicts with ui.js touch left/right positioning)",
            )

    def test_dropdown_stacking_below_topbar_veil_and_sidebar(self) -> None:
        dd_z = int(find_rules(self.cascade_rules, ".cbi-dropdown[open]", media=None)[-1]["z-index"])
        topbar_z = int(find_rules(self.cascade_rules, ".zwrt-topbar", media=None)[-1]["z-index"])
        veil_z = int(
            find_rules(self.cascade_rules, "body.zwrt-drawer-open .zwrt-veil", media="@media (max-width: 1160px)")[-1]["z-index"]
        )
        sidebar_z = int(find_rules(self.cascade_rules, ".zwrt-sidebar", media=None)[-1]["z-index"])
        modal_z = int(find_rules(self.cascade_rules, "#modal_overlay", media=None)[-1]["z-index"])
        self.assertLess(dd_z, topbar_z, "open dropdown ancestor must never cover sticky topbar")
        self.assertLess(topbar_z, veil_z, "drawer veil must cover sticky topbar when drawer is open")
        self.assertLess(veil_z, sidebar_z, "mobile drawer sidebar must sit above its veil")
        self.assertLess(sidebar_z, modal_z, "LuCI modal overlay must sit above sidebar")

    def test_mobile_responsive_tables_topbar_login_and_light_only_invariants(self) -> None:
        # Must not use body { overflow-x: hidden } as a layout band-aid
        body_rules = find_rules(self.cascade_rules, "body", include_media=True)
        for decls in body_rules:
            self.assertNotEqual(decls.get("overflow-x"), "hidden")

        # Global table rule must exclude both .zont-table and .zont-pkt-table
        self.assertIn("table:not(.zont-table):not(.zont-pkt-table)", self.cascade_src)

        # Mobile table cards render data-title labels for both div.table and html table
        mobile_label_rules = [
            (sels, decls)
            for media, sels, decls in self.cascade_rules
            if media == "@media (max-width: 720px)" and decls.get("content") == "attr(data-title)"
        ]
        self.assertTrue(mobile_label_rules, "cascade.css must render data-title labels in @media (max-width: 720px)")

        # Mobile topbar hides parent breadcrumbs & login card prevents unbroken-hostname overflow
        crumb_parent = find_rules(self.cascade_rules, ".zwrt-crumb-parent", media="@media (max-width: 720px)")
        self.assertTrue(crumb_parent and crumb_parent[-1].get("display") == "none")
        login_page = find_rules(self.cascade_rules, ".zwrt-login-page", media=None)
        self.assertEqual(login_page[-1].get("grid-template-columns"), "minmax(0, 1fr)")
        login_host = find_rules(self.cascade_rules, ".zwrt-login-host", media=None)
        self.assertEqual(login_host[-1].get("overflow-wrap"), "anywhere")

        # Light-only theme: zero dark-mode overrides or low-contrast dark blue/green/red tokens
        for label, src in (
            ("cascade.css", self.cascade_src),
            ("zte-pon.css", self.pon_src),
            ("zte-roam.css", self.roam_src),
            ("home.css", self.home_src),
        ):
            self.assertNotRegex(src, r":root\.dark|data-darkmode=\"true\"|body\[theme=\"dark\"\]", f"{label} has stale dark-mode CSS")
            for bad_hex in ("#74aaff", "#90bdff", "#43d8b0", "#ff858d"):
                self.assertNotIn(bad_hex, src.lower(), f"{label} retains low-contrast dark token {bad_hex}")

        # PON optical hero collapses to single column at <=520px and Roaming preset metadata wraps
        opt_hero_520 = find_rules(self.pon_rules, ".zont-opt-hero", media="@media (max-width: 520px)")
        self.assertTrue(opt_hero_520 and opt_hero_520[-1].get("grid-template-columns") == "1fr")
        roam_kv = find_rules(self.roam_rules, ".zont-roam-preset-kv", media=None)
        self.assertTrue(roam_kv and roam_kv[-1].get("white-space") == "normal")


if __name__ == "__main__":
    unittest.main()
