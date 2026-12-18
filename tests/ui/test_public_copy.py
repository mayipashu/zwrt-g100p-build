# SPDX-License-Identifier: GPL-2.0-only
"""Check visible text, not protocol keys, fixture values or comments."""
import json
from pathlib import Path
import re
import runpy
import unittest


REPO = Path(__file__).resolve().parents[2]
ZTE = REPO / "package/zte"
PRIVATE = re.compile(r"(?<![A-Za-z0-9])(?:769|770|771|772|773|PD0|D-13|woe-hw-d16|idm-direct-d15|PPU PC 607|PPU / ZCAM|ZCAM 活跃表项)(?![A-Za-z0-9])", re.I)
DEV_BOAST_COPY = re.compile(
    r"零常驻进程|零常驻|默认零后台进程|零后台进程|按需读取|运行态快照|免厂商白名单|"
    r"安全关光并清理后台进程|唯一洁净白蓝|紫蓝老壳|彻底消除|不占空闲内存|"
    r"已修复|升级后不再|零黑洞|SHM\s*零拷贝|纯\s*fw4|零切频抖动|零网口抽离|"
    r"轻量级双擎|秒切台|默认关闭不占"
)


def public_lines():
    for app in list(ZTE.glob("luci-app-zte-*")) + list(ZTE.glob("luci-theme-*")):
        for pattern in ("htdocs/**/*.js", "ucode/**/*.ut", "root/usr/share/luci/menu.d/*.json", "po/zh_Hans/*.po",
                        "root/usr/sbin/*", "root/etc/init.d/*", "root/usr/libexec/rpcd/*"):
            for path in app.glob(pattern):
                if not path.is_file():
                    continue
                for lineno, raw in enumerate(path.read_text().splitlines(), 1):
                    text = raw.strip()
                    if not text or text.startswith(("//", "/*", "*", "#")):
                        continue
                    if path.suffix == ".po" and not text.startswith(("msgstr", '"')):
                        continue
                    if not path.suffix and not re.search(r"\b(?:logger|echo|printf|die|warn|log)\b", text):
                        continue
                    yield path, lineno, text
    for path in (ZTE / "zte-rs/crates/zte-pon-omci/src/ponctl", ZTE / "zte-rs/crates/zte-pon-mgr/src", ZTE / "zte-rs/crates/zte-ota/src"):
        for source in path.rglob("*.rs"):
            for lineno, raw in enumerate(source.read_text().splitlines(), 1):
                if re.search(r'"\s*(?:Created|Unbound)|\b(?:println!|push_str|log|logger|kv_str\("(?:message|error)")', raw):
                    yield source, lineno, raw

    for patch in (REPO / "target/linux/zte/patches-7.3").glob("77[123]-*.patch"):
        for n, line in enumerate(patch.read_text().splitlines(), 1):
            if line.startswith("+") and not line.startswith("+++"):
                for literal in re.findall(r'"([^"]+)"', line):
                    yield patch, n, literal


class PublicCopy(unittest.TestCase):
    def test_readme_release_links_and_guides(self):
        readme = (REPO / "README.md").read_text()
        version = (REPO / "target/linux/zte/zx279133/base-files/etc/zwrt_version").read_text().strip()
        ota = runpy.run_path(str(REPO / "tools/g100s-17n3/gen-ota-manifest.py"))
        base = ota["DEFAULT_BASE_URL_TEMPLATE"].format(tag="v" + version)
        refs = dict(re.findall(r"^\[([^\]]+)\]: (\S+)$", readme, re.M))

        def links(text):
            inline = set(re.findall(r"\]\(([^)]+)\)", text))
            return inline | {refs[key] for key in re.findall(r"\]\[([^\]]+)\]", text)}

        urls = links(readme)
        self.assertIn(f"{base}/SHA256SUMS.txt", urls)
        for board, stem in ota["signing"]()["ASSET_STEMS"].items():
            with self.subTest(board=board):
                row = next((line for line in readme.splitlines() if line.startswith("|") and board in line), "")
                images = {url for url in links(row) if url.endswith((".bin", ".itb"))}
                self.assertEqual(images, {f"{base}/{stem}-sysupgrade.bin", f"{base}/{stem}-transit.itb"})
                self.assertIn(f"{base}/{stem}.manifest", urls)
        for guide in (REPO / "docs").rglob("*.md"):
            self.assertIn(guide.relative_to(REPO).as_posix(), urls)

    def test_no_internal_labels_in_user_messages(self):
        bad = [f"{path.relative_to(REPO)}:{n}" for path, n, text in public_lines() if PRIVATE.search(text)]
        self.assertEqual(bad, [])

    def test_removed_quickstart_hooks_and_no_proxy_to_a_missing_socket(self):
        for app in list(ZTE.glob("luci-app-zte-*")) + list(ZTE.glob("luci-theme-*")):
            for path in app.rglob("*"):
                if path.is_file() and path.suffix in {".lua", ".js", ".css", ".json", ".ut"}:
                    self.assertNotIn("quickstart", path.read_text().lower(), str(path))
        for board in ("g100s-17n3", "g100p-17n3-256m", "g100p-17n6"):
            cfg = (REPO / f"configs/{board}-istoreos-25.12.defconfig").read_text()
            self.assertIn("CONFIG_PACKAGE_luci-app-store=y", cfg)
            self.assertNotRegex(cfg, r"(?m)^CONFIG_PACKAGE_(?:luci-app-)?quickstart=[ym]$")

    def test_no_argon_conflicting_header_elements(self):
        pat = re.compile(r"\b(?:E|el)\(\s*['\"]header['\"]")
        html_header_pat = re.compile(r"<\s*header\b", re.I)
        bad = []
        for app in list(ZTE.glob("luci-app-zte-*")) + list(ZTE.glob("luci-theme-*")):
            for path in app.glob("htdocs/**/*.js"):
                if not path.is_file():
                    continue
                for lineno, line in enumerate(path.read_text().splitlines(), 1):
                    if pat.search(line):
                        bad.append(f"{path.relative_to(REPO)}:{lineno}")
            for path in app.glob("ucode/**/*.ut"):
                if not path.is_file():
                    continue
                for lineno, line in enumerate(path.read_text().splitlines(), 1):
                    if html_header_pat.search(line):
                        bad.append(f"{path.relative_to(REPO)}:{lineno}")
        self.assertEqual(bad, [], f"Never emit <header> elements in LuCI views/theme templates; use <div> instead: {bad}")

    def test_mini_olt_public_copy_and_safety_hygiene(self):
        pon_app = ZTE / "luci-app-zte-pon"
        olt_js = pon_app / "htdocs/luci-static/resources/view/zte-pon/olt.js"
        self.assertTrue(olt_js.is_file(), "Mini-OLT LuCI view olt.js must exist")
        src = olt_js.read_text()

        # jsmin safety, XSS safety, zero <header> and zero background polling
        self.assertNotIn("`", src, "olt.js must not use ES6 template literals for jsmin compatibility")
        self.assertNotRegex(src, r"\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b")
        self.assertNotRegex(src, r"\b(?:E|el)\(\s*['\"]header['\"]")
        self.assertNotRegex(src, r"'require\s+poll'|poll\.add\s*\(")
        self.assertIsNone(PRIVATE.search(src))
        self.assertNotIn("quickstart", src.lower())

        # Plain-Chinese user-facing copy coverage across all 4 cards (decluttered)
        for phrase in (
            "下联光口",
            "连接旧光猫或监控光终端",
            "开关与模式",
            "GPON-SYM 2.5G 对称（中兴 FTTR 从机）",
            "透明桥接",
            "客户端隔离",
            "光模块状态",
            "未检测到下联光口硬件或当前未启用",
            "下挂光猫",
            "链路告警",
        ):
            self.assertIn(phrase, src, f"Missing expected plain-Chinese copy in olt.js: {phrase}")

        for removed in (
            "下联光口开关与基础模式",
            "已停止，零后台进程占用",
            "通用透明桥接（下挂光猫可互通）",
            "监控客户端隔离（各点位仅通主路由、防横向互访）",
            "下联光模块实时指标（UX3326）",
            "复位引脚",
            "初始化校验",
            "出厂标定",
            "当前已存制式",
            "数据来源",
        ):
            self.assertNotIn(removed, src, f"Decluttered olt.js must not reintroduce verbose/internal phrase: {removed}")

        # Ensure zte-pon.css prevents flush-to-border CBI rows inside .zont-page .cbi-section
        pon_css = (pon_app / "htdocs/luci-static/resources/zte-pon/zte-pon.css").read_text()
        self.assertIn(".zont-page .cbi-section > .cbi-section-node", pon_css)
        self.assertIn(".zont-page .cbi-section > .cbi-value", pon_css)
        self.assertIn(".zont-page .cbi-section > .cbi-section-node.cbi-section-node-tabbed", pon_css)

        # Menu entry & ACL least-privilege checks
        menu = json.loads((pon_app / "root/usr/share/luci/menu.d/luci-app-zte-pon.json").read_text())
        self.assertIn("admin/ont/olt", menu)
        olt_menu = menu["admin/ont/olt"]
        self.assertEqual(olt_menu["title"], "下联光口（Mini-OLT）")
        self.assertEqual(olt_menu["order"], 25)
        self.assertEqual(olt_menu["action"], {"type": "view", "path": "zte-pon/olt"})
        self.assertEqual(olt_menu["depends"], {"acl": ["luci-app-zte-pon"]})

        acl_raw = (pon_app / "root/usr/share/rpcd/acl.d/luci-app-zte-pon.json").read_text()
        self.assertNotIn("*", acl_raw, "ACL must never grant wildcard permissions")
        acl = json.loads(acl_raw)["luci-app-zte-pon"]
        self.assertEqual(acl["read"]["ubus"].get("luci.zte-pon"), ["olt_overview"])
        self.assertEqual(acl["write"]["ubus"].get("luci.zte-pon"), ["olt_apply", "olt_set", "olt_discover"])

        # Zero resident process defaults in UCI config, init script, and Makefile
        uci_cfg = (pon_app / "root/etc/config/zwrt-olt").read_text()
        self.assertRegex(uci_cfg, r"(?m)^\s*option\s+enabled\s+'0'$")
        self.assertRegex(uci_cfg, r"(?m)^\s*option\s+mode\s+'gpon'$")
        self.assertRegex(uci_cfg, r"(?m)^\s*option\s+policy_mode\s+'transparent'$")

        init_src = (pon_app / "root/etc/init.d/zwrt-olt").read_text()
        self.assertIn("USE_PROCD=1", init_src)
        self.assertIn('[ "$enabled" = "1" ] || return 0', init_src)
        self.assertIn("laser-off", init_src)
        self.assertIsNone(PRIVATE.search(init_src))

        mk_src = (pon_app / "Makefile").read_text()
        self.assertIn("/etc/config/zwrt-olt", mk_src)
        self.assertNotIn("zwrt-olt enable", mk_src)
        self.assertNotIn("zwrt-olt start", mk_src)

    def test_no_dev_boast_or_changelog_copy_in_frontend(self):
        bad = []
        for app in list(ZTE.glob("luci-app-zte-*")) + list(ZTE.glob("luci-theme-*")):
            for pattern in ("htdocs/**/*.js", "ucode/**/*.ut", "root/usr/share/luci/menu.d/*.json", "po/**/*.po"):
                for path in app.glob(pattern):
                    if not path.is_file():
                        continue
                    for lineno, raw in enumerate(path.read_text().splitlines(), 1):
                        text = raw.strip()
                        if not text or text.startswith(("//", "/*", "*", "#")):
                            continue
                        if path.suffix == ".po" and not text.startswith(("msgstr", '"')):
                            continue
                        m = DEV_BOAST_COPY.search(text)
                        if m:
                            bad.append(f"{path.relative_to(REPO)}:{lineno} ({m.group(0)})")
        self.assertEqual(bad, [], f"Frontend UI copy must not contain dev boast / changelog / architecture-selling text: {bad}")

    def test_ferroos_branding_and_backward_compat(self):
        theme_dir = ZTE / "luci-theme-zwrt"
        home_dir = ZTE / "luci-app-zte-home"
        self.assertIn("<strong>FerroOS</strong>", (theme_dir / "ucode/template/themes/zwrt/header.ut").read_text())
        self.assertIn("<strong>FerroOS</strong>", (theme_dir / "ucode/template/themes/zwrt/sysauth.ut").read_text())
        self.assertIn("FerroOS{% if (footer_ver):", (theme_dir / "ucode/template/themes/zwrt/footer.ut").read_text())
        self.assertIn("text: 'FerroOS'", (home_dir / "htdocs/luci-static/resources/view/zte-home/index.js").read_text())
        # Package & UCI theme keys remain backward-compatible for seamless OTA upgrades
        self.assertIn("PKG_NAME:=luci-theme-zwrt", (theme_dir / "Makefile").read_text())
        self.assertIn("uci -q set luci.themes.ZWRT=/luci-static/zwrt", (theme_dir / "root/etc/uci-defaults/99_zwrt-theme").read_text())
