#!/usr/bin/env python3
"""Capture screenshots and HTML of the directory pages of a site reached over Tor.

Written for authorised incident response work: documenting what a leak site
publishes about a client without downloading the leaked files.

The script asks for the start URL, follows every directory link below it and
saves, for each directory, a full-page PNG, the HTML and a JSON record with the
URL, timestamps and SHA-256 hashes. Files are listed in the JSON, never opened.
Progress is written to disk after every page, so a run can be stopped with
Ctrl+C and picked up later.

Run it with no arguments to get a window with every option, or pass options
on the command line for a one-shot run.

Needs Python 3.9+, `pip install playwright` and `python -m playwright install chromium`.

Disclaimer: provided for informational purposes only, as is, without warranty.
The author accepts no liability for how it is used. Run it only where you are
authorised to, and check the law that applies to you first.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import logging
import os
import re
import socket
import sys
import time
import unicodedata
from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

try:
    from playwright.sync_api import Error as PWError
    from playwright.sync_api import TimeoutError as PWTimeout
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover
    sys.exit("Playwright is not installed. Run:\n"
             "  pip install playwright\n  python -m playwright install chromium")

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:  # some minimal Linux Pythons ship without Tk; the menu is then skipped
    tk = None

__version__ = "1.3"

# Names of the files written in each folder. The "__" prefix keeps them apart
# from screenshots already there and from directory names on the remote site.
PNG_NAME = "__page.png"
HTML_NAME = "__page.html"        # response body as the server sent it
DOM_NAME = "__page_dom.html"     # DOM after rendering, which is what the screenshot shows
META_NAME = "__page.json"

STATE_FILE = "_capture_state.json"
INDEX_FILE = "_capture_index.csv"
FILE_LIST = "_file_list.csv"    # one row per file seen in a listing (never downloaded)
LOG_FILE = "_capture.log"

INDEX_HEADER = ["timestamp_utc", "url", "relative_path", "http_status", "local_folder",
                "screenshot", "screenshot_sha256", "html", "html_sha256", "metadata",
                "subfolder_count", "file_count"]
FILE_LIST_HEADER = ["timestamp_utc", "remote_folder", "local_folder", "file_name", "url", "link_text"]

# The server refused access. Logged once, never retried.
DENIED = {401, 402, 403, 407, 451}
# Temporary trouble on the server side. Wait (honouring Retry-After) and try again.
RETRY = {408, 425, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524}

log = logging.getLogger("ransomware_leak_site_snapshot")


# --------------------------------------------------------------------------- #
# Files and paths
# --------------------------------------------------------------------------- #
def long_path(path: Path | str) -> str:
    """Return an absolute path, with the \\\\?\\ prefix on Windows so paths past 260 characters work."""
    full = os.path.abspath(str(path))
    if os.name == "nt" and not full.startswith("\\\\?\\"):
        full = "\\\\?\\UNC\\" + full[2:] if full.startswith("\\\\") else "\\\\?\\" + full
    return full


_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
             *(f"LPT{i}" for i in range(1, 10))}


def safe_name(segment: str) -> str:
    """Turn one URL path segment into a folder name that Windows accepts."""
    name = unicodedata.normalize("NFC", segment)
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).rstrip(" .")
    if not name:
        name = "_"
    if name.split(".")[0].upper() in _RESERVED:
        name = "_" + name
    if len(name) > 120:
        name = name[:110] + "~" + hashlib.sha1(segment.encode("utf-8")).hexdigest()[:8]
    return name


def write_new(folder: Path, name: str, data: bytes, stamp: str) -> str:
    """Write `data` to `folder/name` without ever replacing an existing file.

    If the name is taken, the new copy gets a timestamp suffix. Returns the name used.
    """
    stem, ext = os.path.splitext(name)
    candidates = [name, f"{stem}_{stamp}{ext}"] + [f"{stem}_{stamp}_{i}{ext}" for i in range(2, 100)]
    for candidate in candidates:
        try:
            with open(long_path(folder / candidate), "xb") as handle:
                handle.write(data)
        except FileExistsError:
            continue
        if candidate != name:
            log.info("  %s already exists and was left alone; new copy saved as %s", name, candidate)
        return candidate
    raise RuntimeError(f"No free file name for {name} in {folder}")


def replace_with_retry(src: str, dst: str, attempts: int = 10) -> None:
    """os.replace, retried for a few seconds. Sync clients and antivirus scanners sometimes hold a brief lock."""
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            time.sleep(0.5 * (i + 1))
    os.replace(src, dst)


def sha256(data: bytes) -> str:
    """Hex SHA-256 of `data`."""
    return hashlib.sha256(data).hexdigest()


def utc_now() -> dt.datetime:
    """Current time, timezone-aware, in UTC."""
    return dt.datetime.now(dt.timezone.utc)


# --------------------------------------------------------------------------- #
# URLs and scope
# --------------------------------------------------------------------------- #
def normalize(url: str) -> str:
    """Canonical form used to spot duplicates: no fragment, no query, consistent percent-encoding."""
    parts = urlsplit(url)
    path = quote(unquote(parts.path or "/"), safe="/:@!$&'()*+,;=~")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))


class Scope:
    """Same host as the start URL, and only paths below the start path."""

    def __init__(self, start_url: str):
        self.start_url = normalize(start_url)
        parts = urlsplit(self.start_url)
        self.scheme, self.netloc = parts.scheme, parts.netloc
        path = parts.path or "/"
        if not path.endswith("/"):
            last = path.rsplit("/", 1)[-1]
            # ".../index.html" means its folder; ".../leak" means ".../leak/".
            path = path.rsplit("/", 1)[0] + "/" if "." in last else path + "/"
        self.prefix = path

    def relative(self, url: str) -> str | None:
        """Path of `url` relative to the start path, or None if it is out of scope."""
        parts = urlsplit(url)
        if (parts.scheme, parts.netloc) != (self.scheme, self.netloc):
            return None
        path = parts.path or "/"
        if path + "/" == self.prefix:
            return ""
        if not path.startswith(self.prefix):
            return None
        return path[len(self.prefix):]

    def absolute(self, rel: str) -> str:
        """Full URL for a relative path."""
        if rel == "":
            return self.start_url
        return urlunsplit((self.scheme, self.netloc, self.prefix + rel, "", ""))


class LinkParser(HTMLParser):
    """Collects every <a href> with its text, and the <base href> if the page sets one."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.links: list[list[str]] = []
        self._in_anchor = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "base" and attributes.get("href") and self.base is None:
            self.base = attributes["href"]
        elif tag == "a" and attributes.get("href"):
            self.links.append([attributes["href"], ""])
            self._in_anchor = True

    def handle_endtag(self, tag):
        if tag == "a":
            self._in_anchor = False

    def handle_data(self, data):
        if self._in_anchor and self.links:
            self.links[-1][1] += data


# --------------------------------------------------------------------------- #
# Saved progress
# --------------------------------------------------------------------------- #
class State:  # pylint: disable=too-many-instance-attributes
    """Progress, written to disk after every page.

    Keys are paths relative to the start path rather than full URLs. If the
    .onion address changes but the tree stays the same, a resume still works.
    """

    def __init__(self, path: Path):
        self.path = path
        self.origin: dict = {"base_url": None, "prefix": None}
        self.captured: dict[str, dict] = {}
        self.skipped: dict[str, dict] = {}
        self.failed: dict[str, dict] = {}
        self.folders: dict[str, str] = {}   # local folder (lowercase) -> relative path that owns it
        self.queue: deque[str] = deque()
        self._queued: set[str] = set()

    @classmethod
    def load(cls, path: Path) -> "State":
        """Read the state file if there is one, otherwise start empty."""
        state = cls(path)
        if os.path.exists(long_path(path)):
            with open(long_path(path), "r", encoding="utf-8") as handle:
                data = json.load(handle)
            state.origin = {"base_url": data.get("base_url"), "prefix": data.get("prefix")}
            state.captured = data.get("captured", {})
            state.skipped = data.get("skipped", {})
            state.failed = data.get("failed", {})
            state.folders = data.get("folders", {})
            for rel in data.get("queue", []):
                state.enqueue(rel)
        return state

    def enqueue(self, rel: str) -> bool:
        """Queue a page unless it was already captured or skipped."""
        if rel in self.captured or rel in self.skipped or rel in self._queued:
            return False
        self.queue.append(rel)
        self._queued.add(rel)
        return True

    def dequeue(self) -> str:
        """Drop the first queued page and return it."""
        rel = self.queue.popleft()
        self._queued.discard(rel)
        return rel

    def save(self) -> None:
        """Write the state to a temp file and swap it in, so a crash never leaves half a file."""
        data = {
            "script_version": __version__,
            "updated_utc": utc_now().isoformat(),
            **self.origin,
            "captured": self.captured,
            "skipped": self.skipped,
            "failed": self.failed,
            "folders": self.folders,
            "queue": list(self.queue),
        }
        tmp = long_path(str(self.path) + ".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=1)
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(tmp, long_path(self.path))
        log.debug("  State saved: %d captured, %d queued", len(self.captured), len(self.queue))


# --------------------------------------------------------------------------- #
# Settings, results, errors
# --------------------------------------------------------------------------- #
class Retryable(Exception):
    """A failure worth another attempt, optionally after a server-specified wait."""

    def __init__(self, reason: str, wait: float | None = None):
        super().__init__(reason)
        self.wait = wait


class TorUnavailable(Exception):
    """The Tor SOCKS port stayed closed for longer than --tor-wait-max."""


@dataclass
class Outcome:
    """What happened to one page.

    kind is one of: captured, denied, http_error, not_html, out_of_scope,
    download_blocked, duplicate, failed.
    """
    kind: str
    reason: str = ""
    rel: str | None = None
    subdirs: list | None = None
    local_dir: list | None = None


@dataclass
class Config:  # pylint: disable=too-many-instance-attributes  # one field per CLI option
    """Run settings, filled from the command line."""
    url: str
    dest: Path
    proxy: str | None
    tor_host: str
    tor_port: int | None
    timeout: int
    attempts: int
    delay: float
    max_depth: int
    max_pages: int
    headed: bool
    pause_first: bool
    no_js: bool
    extensionless_dirs: bool
    retry_failed: bool
    check_tor: bool
    tor_wait_max: int


# --------------------------------------------------------------------------- #
# Browser
# --------------------------------------------------------------------------- #
class BrowserSession:
    """Chromium routed through the Tor SOCKS proxy. Can be restarted after a crash."""

    def __init__(self, playwright, cfg: Config):
        self.playwright = playwright
        self.cfg = cfg
        self.browser = None
        self.context = None
        self.page = None
        self.storage = None   # cookies and local storage, carried over a restart

    def start(self) -> None:
        """Launch Chromium and open one tab."""
        options = {"headless": not self.cfg.headed}
        if self.cfg.proxy:
            options["proxy"] = {"server": self.cfg.proxy}
            options["args"] = [
                # No local DNS lookups: Tor resolves every name.
                f"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {self.cfg.tor_host}",
                # No WebRTC traffic outside the proxy.
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]
        self.browser = self.playwright.chromium.launch(**options)
        context_options = {
            "accept_downloads": False,      # never save the leaked files
            "viewport": {"width": 1600, "height": 1000},
            "java_script_enabled": not self.cfg.no_js,
            "ignore_https_errors": True,    # some .onion sites use self-signed certificates
        }
        if self.storage:
            context_options["storage_state"] = self.storage
        self.context = self.browser.new_context(**context_options)
        self.context.set_default_timeout(self.cfg.timeout * 1000)
        self.page = self.context.new_page()
        log.info("Browser started: Chromium %s%s", self.browser.version,
                 f" via {self.cfg.proxy}" if self.cfg.proxy else " (NO proxy)")

    def close(self) -> None:
        """Close the browser, ignoring errors from one that already died."""
        for obj in (self.context, self.browser):
            if obj is None:
                continue
            try:
                obj.close()
            except PWError:
                pass
        self.browser = self.context = self.page = None

    def restart(self) -> None:
        """Close and start again, keeping cookies from the last good page."""
        log.warning("Restarting the browser")
        self.close()
        self.start()

    def healthy(self) -> bool:
        """True if the browser is connected and the tab is open."""
        try:
            return bool(self.browser and self.browser.is_connected()
                        and self.page and not self.page.is_closed())
        except PWError:
            return False

    def remember_storage(self) -> None:
        """Keep a copy of cookies and local storage for the next restart."""
        try:
            self.storage = self.context.storage_state()
        except PWError:
            pass


# --------------------------------------------------------------------------- #
# Crawler
# --------------------------------------------------------------------------- #
class Archiver:
    """Walks the directory tree and saves each page."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.scope = Scope(cfg.url)
        self.state = State.load(cfg.dest / STATE_FILE)
        self.session: BrowserSession | None = None
        self.counts: dict[str, int] = {}

    # ---- Tor ----
    def tor_up(self) -> bool:
        """True if the Tor SOCKS port accepts connections."""
        if not self.cfg.proxy:
            return True
        try:
            with socket.create_connection((self.cfg.tor_host, self.cfg.tor_port), timeout=5):
                return True
        except OSError:
            return False

    def wait_for_tor(self) -> None:
        """Block until Tor answers again, or raise TorUnavailable after --tor-wait-max seconds."""
        if self.tor_up():
            return
        log.warning("Tor proxy %s:%s is not answering; waiting for it to come back",
                    self.cfg.tor_host, self.cfg.tor_port)
        deadline = time.monotonic() + self.cfg.tor_wait_max
        while time.monotonic() < deadline:
            time.sleep(15)
            if self.tor_up():
                log.info("Tor proxy is back.")
                return
        raise TorUnavailable(f"Tor unreachable for {self.cfg.tor_wait_max} s")

    def check_tor(self) -> dict:
        """Ask check.torproject.org whether traffic leaves through Tor. Stops the run if it does not."""
        try:
            resp = self.session.page.goto("https://check.torproject.org/api/ip", wait_until="domcontentloaded")
            info = json.loads(resp.text())
        except (PWError, ValueError, AttributeError) as exc:
            log.warning("Could not reach check.torproject.org (%s). Carrying on: .onion addresses "
                        "only resolve through Tor anyway.", exc)
            return {"verified": False, "error": str(exc)}
        if not info.get("IsTor"):
            raise SystemExit(f"Traffic is NOT going through Tor ({info}). Stopped.")
        log.info("Tor check passed, exit IP %s", info.get("IP"))
        return {"verified": True, **info}

    # ---- local folders ----
    def local_dir(self, rel: str) -> list[str]:
        """Local folder (as a list of names) for a relative path.

        Two remote names that Windows would treat as the same folder (case,
        forbidden characters) get a short hash suffix on the second one.
        """
        segments = [s for s in rel.split("/") if s]
        if not segments:
            return []
        parent_rel = "/".join(segments[:-1]) + ("/" if len(segments) > 1 else "")
        parent_entry = self.state.captured.get(parent_rel)
        parent = parent_entry["local_dir"] if parent_entry else self.local_dir(parent_rel)
        name = safe_name(unquote(segments[-1]))
        candidate = parent + [name]
        owner = self.state.folders.get("/".join(candidate).lower())
        if owner is not None and owner != rel.rstrip("/"):
            candidate = parent + [f"{name}~{hashlib.sha1(rel.encode()).hexdigest()[:8]}"]
        return candidate

    # ---- links ----
    def classify_links(self, html: str, page_url: str):
        """Split the page's links into in-scope directories, in-scope files and a count of the rest."""
        parser = LinkParser()
        parser.feed(html)
        base = urljoin(page_url, parser.base) if parser.base else page_url
        subdirs, files, external, seen = [], [], 0, set()
        for href, text in parser.links:
            href = href.strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
                continue
            target = normalize(urljoin(base, href))
            if target in seen:
                continue
            seen.add(target)
            rel = self.scope.relative(target)
            if rel is None:
                log.debug("    out of scope, ignored: %s", target)
                external += 1
                continue
            last = rel.rstrip("/").rsplit("/", 1)[-1]
            if rel == "" or rel.endswith("/") or (self.cfg.extensionless_dirs and "." not in last):
                log.debug("    folder: %s", target)
                subdirs.append(rel)
            else:
                log.debug("    file (listed only): %s", target)
                files.append({"name": unquote(last), "url": target,
                              "link_text": " ".join(text.split())[:300]})
        return subdirs, files, external

    # ---- one page ----
    def capture(self, rel: str) -> Outcome:
        """Load one directory page and save its screenshot, HTML and metadata."""
        url = self.scope.absolute(rel)
        page = self.session.page
        try:
            resp = page.goto(url, wait_until="domcontentloaded", timeout=self.cfg.timeout * 1000)
        except PWError as exc:
            if "Download is starting" in str(exc):
                return Outcome("download_blocked", "link points to a file; download cancelled")
            raise
        try:
            page.wait_for_load_state("networkidle", timeout=20000)
        except PWTimeout:
            pass

        verdict = self._check_response(rel, resp)
        if isinstance(verdict, Outcome):
            return verdict
        snap = self._snapshot(url, resp)
        local = self.local_dir(verdict)
        self._save(verdict, snap, local)
        log.info("  OK: %d subfolders, %d files listed (not downloaded) -> %s",
                 len(snap["subdirs"]), len(snap["files"]), "/".join(local) or "(root)")
        return Outcome("captured", rel=verdict, subdirs=snap["subdirs"], local_dir=local)

    def _check_response(self, rel: str, resp):
        """Return an Outcome if the page should not be saved, or the in-scope path to save it under."""
        if resp is None:
            raise Retryable("no HTTP response")
        status = resp.status
        log.debug("  HTTP %s, content-type %r, final URL %s", status,
                  resp.headers.get("content-type", ""), self.session.page.url)
        if status in DENIED:
            return Outcome("denied", f"HTTP {status}: access refused by the server, not retried")
        if status in RETRY:
            retry_after = resp.headers.get("retry-after", "")
            raise Retryable(f"HTTP {status}", float(retry_after) if retry_after.isdigit() else None)
        if status >= 400:
            return Outcome("http_error", f"HTTP {status}")
        final_url = self.session.page.url
        final_rel = self.scope.relative(normalize(final_url))
        if final_rel is None:
            return Outcome("out_of_scope", f"redirected to {final_url}")
        if final_rel != rel and final_rel in self.state.captured:
            return Outcome("duplicate", f"redirected to a page already captured: {final_rel}", rel=final_rel)
        content_type = resp.headers.get("content-type", "")
        if content_type and "html" not in content_type.lower():
            return Outcome("not_html", f"content-type {content_type}; not saved")
        return final_rel

    def _snapshot(self, url: str, resp) -> dict:
        """Grab everything to be saved from the loaded page."""
        page = self.session.page
        try:
            body = resp.body()
        except PWError:
            body = None      # some responses have no retrievable body; fall back to the DOM
        dom = page.content()
        try:
            png = page.screenshot(full_page=True, timeout=self.cfg.timeout * 1000)
            png_note = "full page"
        except PWError as exc:
            log.warning("  Full-page screenshot failed (%s); saving the visible area only", exc)
            png = page.screenshot(timeout=self.cfg.timeout * 1000)
            png_note = "visible area only (full page failed)"
        try:
            title = page.title()
        except PWError:
            title = ""
        subdirs, files, external = self.classify_links(dom, page.url)
        return {
            "requested_url": url, "url": page.url, "status": resp.status,
            "content_type": resp.headers.get("content-type", ""), "server": resp.headers.get("server"),
            "title": title, "png": png, "png_note": png_note,
            "html": body if body is not None else dom.encode("utf-8"),
            "html_note": "HTTP response body" if body is not None else "DOM (body not available)",
            "dom": dom.encode("utf-8"),
            "subdirs": subdirs, "files": files, "external": external,
        }

    def _save(self, rel: str, snap: dict, local: list[str]) -> None:
        """Write PNG, HTML, DOM and JSON to the local folder and add rows to the CSV files."""
        folder = self.cfg.dest.joinpath(*local)
        os.makedirs(long_path(folder), exist_ok=True)
        now = utc_now()
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        names = {
            "png": write_new(folder, PNG_NAME, snap["png"], stamp),
            "html": write_new(folder, HTML_NAME, snap["html"], stamp),
            "dom": write_new(folder, DOM_NAME, snap["dom"], stamp),
        }
        hashes = {key: sha256(snap[key]) for key in ("png", "html", "dom")}
        meta = {
            "url": snap["url"],
            "requested_url": snap["requested_url"],
            "relative_path": rel,
            "captured_utc": now.isoformat(),
            "captured_local": now.astimezone().isoformat(),
            "http_status": snap["status"],
            "content_type": snap["content_type"],
            "server": snap["server"],
            "title": snap["title"],
            "saved_files": {
                "screenshot": {"name": names["png"], "sha256": hashes["png"], "note": snap["png_note"]},
                "html": {"name": names["html"], "sha256": hashes["html"], "note": snap["html_note"]},
                "rendered_dom": {"name": names["dom"], "sha256": hashes["dom"]},
            },
            "subfolders": [self.scope.absolute(d) for d in snap["subdirs"]],
            "files_listed_not_downloaded": snap["files"],
            "external_links_ignored": snap["external"],
            "tool": f"ransomware_leak_site_snapshot {__version__} / Chromium {self.session.browser.version}",
            "proxy": self.cfg.proxy,
        }
        meta_name = write_new(folder, META_NAME,
                              json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8"), stamp)
        self._append_csv(INDEX_FILE, INDEX_HEADER, [[
            now.isoformat(), snap["url"], rel, snap["status"], "/".join(local),
            names["png"], hashes["png"], names["html"], hashes["html"], meta_name,
            len(snap["subdirs"]), len(snap["files"])]])
        self._append_csv(FILE_LIST, FILE_LIST_HEADER, [
            [now.isoformat(), "/" + rel, "/".join(local), item["name"], item["url"], item["link_text"]]
            for item in snap["files"]])

    def _append_csv(self, name: str, header: list[str], rows: list[list]) -> None:
        """Append rows to a CSV in the output folder, writing the header if the file is new."""
        path = long_path(self.cfg.dest / name)
        is_new = not os.path.exists(path)
        if not rows and not is_new:
            return
        with open(path, "a", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle, delimiter=";")
            if is_new:
                writer.writerow(header)
            writer.writerows(rows)

    def backfill_file_list(self) -> None:
        """Build the file list from the __page.json records already on disk, if it does not exist yet.

        Output folders started before the file list existed are resumed without
        their earlier pages, so those rows are rebuilt from the JSON records.
        The file is written under a temporary name and renamed when complete,
        so an interrupted rebuild is simply done again on the next run.
        """
        target = long_path(self.cfg.dest / FILE_LIST)
        base = long_path(self.cfg.dest)
        if os.path.exists(target) or not os.path.isdir(base):
            return
        stem, ext = os.path.splitext(META_NAME)
        pattern = re.compile(re.escape(stem) + r"(_\d{8}T\d{6}Z(_\d+)?)?" + re.escape(ext) + "$")
        rows, records = [], 0
        for root, _dirs, files in os.walk(base):
            local = os.path.relpath(root, base).replace(os.sep, "/")
            local = "" if local == "." else local
            for name in files:
                if not pattern.match(name):
                    continue
                try:
                    with open(os.path.join(root, name), "r", encoding="utf-8") as handle:
                        meta = json.load(handle)
                    listed = meta["files_listed_not_downloaded"]
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    log.warning("File list rebuild: skipped %s/%s (%s)", local or ".", name, exc)
                    continue
                records += 1
                for item in listed:
                    rows.append([meta.get("captured_utc", ""), "/" + meta.get("relative_path", ""), local,
                                 item.get("name", ""), item.get("url", ""), item.get("link_text", "")])
        if not records:
            return
        rows.sort(key=lambda row: (row[0], row[1]))
        tmp = target + ".tmp"
        with open(tmp, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle, delimiter=";")
            writer.writerow(FILE_LIST_HEADER)
            writer.writerows(rows)
        replace_with_retry(tmp, target)
        log.info("Rebuilt %s from %d earlier page records: %d files.", FILE_LIST, records, len(rows))

    def capture_with_retries(self, rel: str) -> Outcome:
        """Call capture() up to --attempts times, with growing pauses and a browser restart if it died."""
        last_error = ""
        for attempt in range(1, self.cfg.attempts + 1):
            try:
                if not self.session.healthy():
                    self.session.restart()
                return self.capture(rel)
            except Retryable as exc:
                last_error = str(exc)
                if exc.wait is not None:
                    log.debug("  Server asked to wait %.0f s (Retry-After)", exc.wait)
                wait = exc.wait if exc.wait is not None else min(30 * attempt, 300)
            except PWTimeout as exc:
                last_error = f"timeout: {str(exc).splitlines()[0]}"
                wait = 15 * attempt
            except PWError as exc:
                last_error = str(exc).splitlines()[0]
                wait = 15 * attempt
                if not self.session.healthy():
                    self.session.restart()
            log.warning("  Attempt %d/%d failed (%s). Next try in %.0f s",
                        attempt, self.cfg.attempts, last_error, wait)
            if attempt < self.cfg.attempts:
                self.wait_for_tor()
                time.sleep(wait)
        return Outcome("failed", last_error)

    # ---- the run ----
    def prepare_state(self) -> bool:
        """Reconcile saved progress with this run's start URL. Returns False if the user backs out."""
        state = self.state
        if state.origin["base_url"]:
            old_host = urlsplit(state.origin["base_url"]).netloc
            if old_host != self.scope.netloc:
                log.warning("Address changed (%s -> %s); resuming by relative path.",
                            old_host, self.scope.netloc)
            if state.origin["prefix"] and state.origin["prefix"] != self.scope.prefix:
                log.warning("Start path differs from the previous run (%s -> %s).",
                            state.origin["prefix"], self.scope.prefix)
                if input("Carry on with the existing state? [y/N] ").strip().lower() != "y":
                    return False
            log.info("Resuming: %d captured, %d queued, %d failed, %d skipped.",
                     len(state.captured), len(state.queue), len(state.failed), len(state.skipped))
        state.origin = {"base_url": self.scope.start_url, "prefix": self.scope.prefix}
        if self.cfg.retry_failed:
            for rel in list(state.failed):
                state.enqueue(rel)
        if not state.captured and not state.queue:
            state.enqueue("")
        state.save()
        return True

    def crawl(self) -> None:
        """Work through the queue until it is empty or --max-pages is reached."""
        state = self.state
        done_now = 0
        while state.queue:
            if self.cfg.max_pages and done_now >= self.cfg.max_pages:
                log.info("Reached --max-pages (%d) for this run.", self.cfg.max_pages)
                break
            rel = state.queue[0]
            if rel in state.captured or rel in state.skipped:
                state.dequeue()
                continue
            url = self.scope.absolute(rel)
            log.info("[%d captured | %d queued] %s", len(state.captured), len(state.queue), url)
            self.wait_for_tor()
            outcome = self.capture_with_retries(rel)
            self.counts[outcome.kind] = self.counts.get(outcome.kind, 0) + 1
            if outcome.kind == "captured":
                done_now += 1
            self._record(rel, url, outcome)
            state.dequeue()   # only now, so a crash mid-page retries the same page
            state.save()
            time.sleep(self.cfg.delay)

    def _record(self, rel: str, url: str, outcome: Outcome) -> None:
        """Store the outcome of one page in the state and queue its subfolders."""
        state = self.state
        now = utc_now().isoformat()
        if outcome.kind == "captured":
            entry = {"url": url, "timestamp_utc": now, "local_dir": outcome.local_dir}
            state.captured[outcome.rel] = entry
            state.folders["/".join(outcome.local_dir).lower()] = outcome.rel.rstrip("/")
            if outcome.rel != rel:
                state.captured[rel] = {**entry, "alias_of": outcome.rel}
            for key in (rel, outcome.rel):
                state.failed.pop(key, None)
            for child in outcome.subdirs:
                if len([s for s in child.split("/") if s]) <= self.cfg.max_depth:
                    state.enqueue(child)
                else:
                    log.warning("  Past --max-depth, not following: %s", child)
            self.session.remember_storage()
        elif outcome.kind == "failed":
            runs = state.failed.get(rel, {}).get("failed_runs", 0) + 1
            state.failed[rel] = {"url": url, "reason": outcome.reason, "timestamp_utc": now, "failed_runs": runs}
            log.error("  FAILED after %d attempts: %s (will be retried next run)",
                      self.cfg.attempts, outcome.reason)
        else:
            state.skipped[rel] = {"url": url, "outcome": outcome.kind, "reason": outcome.reason,
                                  "timestamp_utc": now}
            state.failed.pop(rel, None)
            log.info("  %s: %s", outcome.kind.upper(), outcome.reason)

    def run(self) -> int:
        """Full run: start the browser, check Tor, crawl, save. Returns the process exit code."""
        if not self.prepare_state():
            return 1
        self.backfill_file_list()
        code = 0
        with sync_playwright() as playwright:
            self.session = BrowserSession(playwright, self.cfg)
            try:
                self.session.start()
                tor_info = self.check_tor() if (self.cfg.proxy and self.cfg.check_tor) else None
                self.write_session_record(tor_info)
                if self.cfg.pause_first:
                    self.session.page.goto(self.scope.start_url, wait_until="domcontentloaded")
                    input("\nStart page is open. Once the directory listing is visible, "
                          "press ENTER to start the capture... ")
                    self.session.remember_storage()
                self.crawl()
            except KeyboardInterrupt:
                log.warning("Stopped by user. Progress saved; run the script again to resume.")
                code = 130
            except TorUnavailable as exc:
                log.error("%s. Progress saved; run the script again once Tor is up.", exc)
                code = 2
            finally:
                try:
                    self.state.save()
                except OSError as exc:
                    log.error("Could not save state: %s", exc)
                self.session.close()
        self._summary()
        return code

    def _summary(self) -> None:
        """Log what this run did and what is left."""
        state = self.state
        log.info("This run: %s",
                 ", ".join(f"{k}={v}" for k, v in sorted(self.counts.items())) or "no pages processed")
        log.info("Total: %d captured, %d queued, %d failed, %d skipped.",
                 len(state.captured), len(state.queue), len(state.failed), len(state.skipped))
        if not state.queue and not state.failed:
            log.info("Capture complete.")

    def write_session_record(self, tor_info: dict | None) -> None:
        """Save a small JSON describing this run: when, from where, through which exit."""
        now = utc_now()
        record = {
            "started_utc": now.isoformat(),
            "start_url": self.scope.start_url,
            "scope": f"{self.scope.scheme}://{self.scope.netloc}{self.scope.prefix}",
            "proxy": self.cfg.proxy,
            "tor_check": tor_info,
            "browser": f"Chromium {self.session.browser.version}",
            "script": f"ransomware_leak_site_snapshot {__version__}",
            "operator_host": socket.gethostname(),
            "operator_user": os.environ.get("USERNAME") or os.environ.get("USER"),
        }
        write_new(self.cfg.dest, f"_session_{now.strftime('%Y%m%dT%H%M%SZ')}.json",
                  json.dumps(record, ensure_ascii=False, indent=2).encode("utf-8"), now.strftime("%f"))


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def find_tor_port(host: str) -> int | None:
    """Return 9150 (Tor Browser) or 9050 (tor service), whichever is open first."""
    for port in (9150, 9050):
        try:
            with socket.create_connection((host, port), timeout=3):
                return port
        except OSError:
            continue
    return None


def ask_url(given: str | None, confirm_clearnet: bool = True) -> str:
    """Prompt until we get an http(s) URL. Asks for confirmation if the host is not .onion."""
    while True:
        url = given or input("Start URL (e.g. http://xxxxx.onion/path/): ").strip()
        given = None
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.netloc:
            if parts.hostname.endswith(".onion") or not confirm_clearnet:
                return url
            answer = input(f"'{parts.hostname}' is not a .onion address. Use it over Tor anyway? [y/N] ")
            if answer.strip().lower() == "y":
                return url
            continue
        print("Not a valid URL: it must start with http:// or https://")


def ask_dest(given: str | None) -> str:
    """Prompt for the output folder until we get a non-empty path."""
    while not given:
        given = input("Output folder for screenshots and HTML: ").strip().strip('"')
    return given


def setup_logging(dest: Path, verbose: bool = False) -> None:
    """Log to the console and to _capture.log in the destination folder."""
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    for handler in (logging.StreamHandler(sys.stdout),
                    logging.FileHandler(long_path(dest / LOG_FILE), encoding="utf-8")):
        handler.setFormatter(fmt)
        log.addHandler(handler)


def build_parser() -> argparse.ArgumentParser:
    """Command-line options."""
    parser = argparse.ArgumentParser(
        description="Capture screenshots and HTML of a site's directory pages over Tor.")
    add = parser.add_argument
    add("--url", help="start URL, e.g. http://xxxxx.onion/path/ (asked at startup if omitted)")
    add("--dest", help="output folder (asked at startup if omitted)")
    add("--tor-host", default="127.0.0.1", help="host of the Tor SOCKS proxy (default 127.0.0.1)")
    add("--tor-port", type=int, help="Tor SOCKS port (default: detect 9150 or 9050)")
    add("--timeout", type=int, default=120, help="page load timeout in seconds (default 120)")
    add("--attempts", type=int, default=4, help="attempts per page (default 4)")
    add("--delay", type=float, default=2.0, help="pause between pages in seconds (default 2)")
    add("--max-depth", type=int, default=50, help="maximum folder depth, guards against loops (default 50)")
    add("--max-pages", type=int, default=0, help="stop after this many pages in one run (0 = no limit)")
    add("--headed", action="store_true", help="show the browser window")
    add("--pause-first", action="store_true",
        help="open the start page and wait for ENTER before crawling (implies --headed)")
    add("--no-js", action="store_true", help="disable JavaScript on the site")
    add("--extensionless-dirs", action="store_true",
        help="treat in-scope links with no trailing slash and no extension as folders")
    add("--no-retry-failed", action="store_true", help="do not retry pages that failed in earlier runs")
    add("--skip-tor-check", action="store_true", help="do not query check.torproject.org at startup")
    add("--tor-wait-max", type=int, default=900,
        help="seconds to wait for Tor to come back before stopping (default 900)")
    add("-v", "--verbose", action="store_true", help="log HTTP details and every link found")
    return parser


def menu(parser: argparse.ArgumentParser) -> list[str] | None:
    """Window with one field or checkbox per command-line option.

    Returns the equivalent argument list, or None if the window was closed.
    Built from the parser itself, so a new option shows up here without extra code.
    """
    root = tk.Tk()
    root.title(f"ransomware-leak-site-snapshot {__version__}")
    frame = ttk.Frame(root, padding=12)
    frame.grid(sticky="nsew")
    root.columnconfigure(0, weight=1)
    frame.columnconfigure(1, weight=1)
    fields: dict[str, tuple] = {}
    row = 0
    actions = [a for a in parser._actions if a.dest != "help"]  # pylint: disable=protected-access
    actions.sort(key=lambda a: a.nargs == 0)   # text fields first, checkboxes after
    for action in actions:
        flag = max(action.option_strings, key=len)
        help_text = action.help.replace(" (asked at startup if omitted)", "")
        if action.nargs == 0:      # store_true
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(frame, text=f"{flag}   {help_text}", variable=var).grid(
                row=row, column=0, columnspan=3, sticky="w", pady=1)
        else:
            var = tk.StringVar(value="" if action.default is None else str(action.default))
            ttk.Label(frame, text=flag).grid(row=row, column=0, sticky="w", padx=(0, 8))
            ttk.Entry(frame, textvariable=var, width=70).grid(row=row, column=1, sticky="we")
            if action.dest == "dest":
                ttk.Button(frame, text="Browse...",
                           command=lambda v=var: v.set(filedialog.askdirectory() or v.get())).grid(
                               row=row, column=2, padx=(6, 0))
            row += 1
            ttk.Label(frame, text=help_text, foreground="gray").grid(row=row, column=1, sticky="w", pady=(0, 4))
        fields[flag] = (action, var)
        row += 1

    result: list[list[str]] = []

    def start():
        argv = []
        for flag, (action, var) in fields.items():
            value = var.get()
            if action.nargs == 0:
                if value:
                    argv.append(flag)
            elif value.strip() and value.strip() != str(action.default):
                argv += [flag, value.strip()]
        url = fields["--url"][1].get().strip()
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            messagebox.showerror("Start URL", "Enter a URL starting with http:// or https://")
            return
        if not parts.hostname.endswith(".onion") and not messagebox.askyesno(
                "Start URL", f"'{parts.hostname}' is not a .onion address. Use it over Tor anyway?"):
            return
        if not fields["--dest"][1].get().strip():
            messagebox.showerror("Output folder", "Choose an output folder.")
            return
        try:
            parser.parse_args(argv)
        except SystemExit:
            messagebox.showerror("Options", "A numeric field has an invalid value. Details are in the console.")
            return
        result.append(argv)
        root.destroy()

    ttk.Button(frame, text="Start", command=start).grid(row=row, column=1, sticky="e", pady=(10, 0))
    root.mainloop()
    return result[0] if result else None


def main() -> int:
    """No arguments: show the menu. Otherwise a one-shot run from the command line."""
    parser = build_parser()
    from_menu = len(sys.argv) == 1 and tk is not None
    if from_menu:
        argv = menu(parser)
        if argv is None:
            return 0
        args = parser.parse_args(argv)
    else:
        args = parser.parse_args()
    dest = Path(ask_dest(args.dest))
    os.makedirs(long_path(dest), exist_ok=True)
    setup_logging(dest, args.verbose)

    url = ask_url(args.url, confirm_clearnet=not from_menu)
    port = args.tor_port or find_tor_port(args.tor_host)
    if not port:
        log.error("No Tor proxy on %s:9150 or :9050. Start Tor Browser, click Connect, then run this again.",
                  args.tor_host)
        return finish(2, from_menu)
    proxy = f"socks5://{args.tor_host}:{port}"

    cfg = Config(
        url=url, dest=dest, proxy=proxy, tor_host=args.tor_host, tor_port=port,
        timeout=args.timeout, attempts=max(1, args.attempts), delay=args.delay,
        max_depth=args.max_depth, max_pages=args.max_pages,
        headed=args.headed or args.pause_first, pause_first=args.pause_first,
        no_js=args.no_js, extensionless_dirs=args.extensionless_dirs,
        retry_failed=not args.no_retry_failed, check_tor=not args.skip_tor_check,
        tor_wait_max=args.tor_wait_max,
    )
    log.info("ransomware_leak_site_snapshot %s | output: %s | proxy: %s", __version__, dest, proxy)
    return finish(Archiver(cfg).run(), from_menu)


def finish(code: int, from_menu: bool) -> int:
    """When started from the menu (often a double-click), keep the console open so the log can be read."""
    if from_menu:
        input("\nDone. Press ENTER to close this window...")
    return code


if __name__ == "__main__":
    sys.exit(main())
