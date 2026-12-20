"""Run with a Linux Space-Analyzer binary and Playwright."""
import pathlib
import subprocess
import sys
import tempfile
from playwright.sync_api import sync_playwright, expect


def smoke(url):
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as pw:
        root = pathlib.Path(directory)
        (root / "a").write_text("abcdef")
        (root / "b").write_text("abcdef")
        (root / "c").hardlink_to(root / "a")
        (root / "folder").mkdir()
        (root / "folder" / "<hi>.txt").write_text("hi")
        browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
        tab = browser.new_page()
        errors = []
        tab.on("pageerror", lambda error: errors.append(str(error)))
        tab.goto(url)
        tab.fill("#roots", directory)
        tab.click("#scan")
        expect(tab.locator("#metrics")).to_contain_text("14 B")
        for kind in ["Pie", "Bars", "3D treemap", "Treemap"]:
            tab.select_option("#kind", label=kind)
            expect(tab.locator("#chart button").first).to_be_visible()
        tab.click('td a:text("folder")')
        expect(tab.locator("#grid")).to_contain_text("<hi>.txt")
        tab.click("#back")
        with tab.expect_download() as event:
            tab.click("#save")
        (root / "b").write_text("abc")
        tab.click("#scan")
        expect(tab.locator("#metrics")).to_contain_text("11 B")
        tab.set_input_files("#file", event.value.path())
        expect(tab.locator("#grid")).to_contain_text("-3")
        (root / "b").write_text("abcdef")
        tab.select_option("#hash", "sha256")
        tab.click("#scan")
        expect(tab.locator("#grid")).to_contain_text("12 B")
        tab.click("td a")
        expect(tab.locator("tbody tr")).to_have_count(2)
        assert not errors, errors
        browser.close()


with subprocess.Popen([sys.argv[1]], stdout=subprocess.PIPE, text=True) as app:
    try:
        smoke(app.stdout.readline().split()[1])
    finally:
        app.terminate()
