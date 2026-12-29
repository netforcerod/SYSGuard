#!/usr/bin/python3
"""Verify bilingual Wiki sources and optionally render a new flat Wiki tree.
No network, Git operation or update to a live Wiki. Python standard library.
"""
from pathlib import Path
import argparse
import os
import re
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
GITHUB = "https://github.com/netforcerod/SYSGuard"
PAIRS = {
    "Home": "Home-en",
    "Installazione": "Installation",
    "Utilizzo": "Usage",
    "AIDE-multiprofilo": "AIDE-multiprofile",
    "Report-e-diagnostica": "Reports-and-diagnostics",
    "Architettura": "Architecture",
    "Community-e-sviluppo": "Community-and-development",
}
PAGES = {f"it/{it}.md": it for it in PAIRS}
PAGES.update({f"en/{en}.md": en for en in PAIRS.values()})
SHARED = {"_Sidebar.md": "_Sidebar", "_Footer.md": "_Footer"}
SOURCES = PAGES | SHARED
LINK = re.compile(r"\]\(([^)\s]+)\)")
OFFICIAL = {GITHUB, GITHUB + "/issues", GITHUB + "/releases",
            GITHUB + "/security",
            "https://www.sysguard.dev/"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def slug(text):
    return re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")


def check_external(url):
    u = urlsplit(url)
    require(u.scheme == "https" and not u.query and not u.username
            and not u.password, f"Unexpected URL: {url}")
    if url in OFFICIAL:
        return
    for kind in ("blob", "tree"):
        prefix = GITHUB + "/" + kind + "/main/"
        if url.startswith(prefix):
            rel = unquote(u.path.split("/main/", 1)[1])
            target = REPO / rel
            require(target.resolve().is_relative_to(REPO) and
                    (target.is_file() if kind == "blob" else target.is_dir()),
                    f"Missing or invalid canonical target: {rel}")
            if u.fragment:
                require(kind == "blob", f"Fragment on directory: {url}")
                heads = re.findall(r"^#{1,6}\s+(.+)$",
                                   target.read_text(encoding="utf-8"), re.M)
                require(unquote(u.fragment) in {slug(h) for h in heads},
                        f"Unknown canonical heading: {url}")
            return
    raise ValueError(f"Unknown external resource: {url}")


def render():
    require({p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*.md")}
            == set(SOURCES) | {"README.md"}, "Unexpected Wiki source inventory")
    require(len(set(SOURCES.values())) == len(SOURCES), "Duplicate Wiki slug")
    contents = {}
    links = {}
    for rel, name in SOURCES.items():
        path = ROOT / rel
        require(path.is_file() and not path.is_symlink() and
                path.resolve() == path, f"Unsafe source: {rel}")
        text = path.read_text(encoding="utf-8")
        require(bool(text.strip()) and (rel in SHARED or text.startswith("# ")),
                f"Invalid Markdown structure: {rel}")
        linked = set()

        def rewrite(match):
            url = match.group(1)
            if urlsplit(url).scheme:
                check_external(url)
                return match.group(0)
            require(not url.startswith("/") and not urlsplit(url).fragment
                    and not urlsplit(url).query, f"Invalid relative link: {url}")
            target = (path.parent / url).resolve()
            require(target.is_relative_to(ROOT), f"Link escapes Wiki: {url}")
            key = target.relative_to(ROOT).as_posix()
            require(key in PAGES, f"Unknown Wiki page: {url}")
            linked.add(key)
            return "](" + GITHUB + "/wiki/" + PAGES[key] + ")"

        result = LINK.sub(rewrite, text)
        contents[name + ".md"] = result
        links[rel] = linked
    for it, en in PAIRS.items():
        a, b = f"it/{it}.md", f"en/{en}.md"
        require(b in links[a] and a in links[b], f"Missing language switch: {it}")
    require(links["_Sidebar.md"] == set(PAGES), "Incomplete bilingual sidebar")
    for lang, home in (("it", "Home"), ("en", "Home-en")):
        require({k for k in PAGES if k.startswith(lang + "/") and
                 k != f"{lang}/{home}.md"} <= links[f"{lang}/{home}.md"],
                f"Incomplete navigation: {lang}")
    require("GPL-3.0-only" in contents["_Footer.md"], "Missing license reference")
    return contents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="New directory for flat Wiki preview")
    args = parser.parse_args()
    try:
        if os.geteuid() == 0:
            raise ValueError("Run as operator, not root")
        contents = render()
        if args.output:
            output = args.output.absolute()
            require(output.resolve() == output and
                    not output.is_relative_to(REPO),
                    "Output must be outside source repository, no symlinks")
            output.mkdir(mode=0o700, parents=False, exist_ok=False)
            for name, text in sorted(contents.items()):
                with (output / name).open("x", encoding="utf-8", newline="\n") as f:
                    f.write(text)
            print(f"[OK] Flat Wiki preview: {output}")
        print(f"[OK] {len(PAIRS)} Italian + {len(PAIRS)} English pages; 2 shared pages")
        print("[OK] Language switches, navigation, canonical targets and license verified")
        print("Scope: local files only; external availability not tested.")
        return 0
    except (OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
