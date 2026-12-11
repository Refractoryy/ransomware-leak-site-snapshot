#!/usr/bin/env python3
"""Capture screenshots and HTML of the directory pages of a site reached over Tor.

Written for authorised incident response work: documenting what a leak site
publishes about a client without downloading the leaked files.

The script asks for the start URL, follows every directory link below it and
saves, for each directory, a full-page PNG, the HTML and a JSON record with the
URL, timestamps and SHA-256 hashes. Files are listed in the JSON, never opened.
Progress is written to disk after every page, so a run can be stopped with
Ctrl+C and picked up later.

With --download, a separate mode reads a finished capture offline, lets you
choose files by folder, type, name or saved group, and downloads only those,
over Tor, from the site's current address. Files are only written to disk:
never opened, run or extracted.

Run it with no arguments to get a window with every option, or pass options
on the command line for a one-shot run.

Needs Python 3.9+, `pip install playwright` and `python -m playwright install chromium`.

Disclaimer: provided for informational and defensive purposes only, as is,
without warranty. The author accepts no liability for how it is used. Use it
only with written authorisation and a lawful basis, check the law that applies
to you first (criminal, data protection, trade secrets), and treat every
downloaded file as malicious and confidential. Not legal advice; see README.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import fnmatch
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import stat
import sys
import time
import unicodedata
import xml.etree.ElementTree as ET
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
    from tkinter import filedialog, messagebox, simpledialog, ttk
except ImportError:  # some minimal Linux Pythons ship without Tk; the menu is then skipped
    tk = None

__version__ = "1.8"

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
TREE_FILE = "_tree.csv"         # every folder and file in one table, rebuilt at the start and end of each run
RECORDS_CACHE = "_records_cache.json"   # copy of the page records' useful fields, so they are not all re-read each run
REPORT_FILE = "_report.xml"     # portable report with integrity check, rebuilt on request (question, --report)
# Fields of a page record that the file list, the download window and _tree.csv use.
RECORD_FIELDS = ("url", "relative_path", "captured_utc", "http_status", "saved_files", "subfolders",
                 "files_listed_not_downloaded")

INDEX_HEADER = ["timestamp_utc", "url", "relative_path", "http_status", "local_folder",
                "screenshot", "screenshot_sha256", "html", "html_sha256", "metadata",
                "subfolder_count", "file_count"]
FILE_LIST_HEADER = ["timestamp_utc", "remote_folder", "local_folder", "file_name", "url", "link_text",
                    "listed_size", "size_bytes", "listed_date"]
TREE_HEADER = ["type", "path", "parent", "name", "depth", "status", "reason", "url", "local_folder",
               "http_status", "captured_utc", "subfolder_count", "file_count", "screenshot",
               "screenshot_sha256", "html_sha256", "download", "download_path", "download_size",
               "download_sha256", "download_utc", "listed_size", "size_bytes", "listed_date",
               "listed_date_iso", "files_below", "files_below_with_size"]

# Selective download (--download). Files are only saved, never opened.
DOWNLOAD_DIR = "__downloads"                 # default download root, inside the output folder
DOWNLOAD_STATE = "_download_state.json"      # also marks a folder as a download root: never read as capture
DOWNLOAD_MANIFEST = "_download_manifest.csv"
SELECTIONS_DIR = "_selections"               # saved groups of files
MANIFEST_HEADER = ["timestamp_utc", "file_rel", "url_used", "layout", "local_path", "size", "sha256",
                   "content_type", "http_status", "result", "note"]
LAYOUTS = ("tree", "flat")
# Extensions for which an HTML answer is the file itself rather than an error page.
HTML_EXTS = {".htm", ".html", ".xhtml", ".shtml", ".php", ".asp", ".aspx", ".jsp"}

# The server refused access. Logged once, never retried.
DENIED = {401, 402, 403, 407, 451}
# Temporary trouble on the server side. Wait (honouring Retry-After) and try again.
RETRY = {408, 425, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524}

# Limits against a hostile or broken server, and against filling the disk.
MAX_RETRY_AFTER = 600               # seconds: longest Retry-After honoured
MAX_PAGE_BYTES = 50 * 1024 * 1024   # a directory page larger than this is not saved (outcome too_large)
MIN_FREE_BYTES = 1024 ** 3          # below this much free disk space the run saves its progress and stops
MAX_FILE_BYTES = 20 * 1024 ** 3     # a downloaded file larger than this is cancelled (outcome too_large)
MAX_INLINE_BYTES = MAX_PAGE_BYTES   # a file the browser shows instead of downloading is read into memory: keep it small
DOWNLOAD_STALL_SECONDS = 300        # a download that receives nothing for this long is cancelled and tried again
DOWNLOAD_MAX_SECONDS = 6 * 3600     # a download still running after this long is cancelled (outcome failed)
INCOMING_DIR = "_incoming"          # inside the download root: where Chromium writes a file while it arrives
# Extensions that Windows Explorer acts on just because a folder is shown (icons, links, locations), and types that
# run when opened. A downloaded file whose name ends in one of them gets ".download" appended, so that browsing the
# download folder does nothing and a double-click does not run it. The original name stays in the manifest.
INERT_SUFFIX = ".download"
RISKY_EXTS = {
    ".url", ".lnk", ".library-ms", ".searchconnector-ms", ".scf", ".website", ".desktop", ".settingcontent-ms",
    ".appref-ms", ".application", ".theme", ".themepack", ".deskthemepack", ".msc", ".cpl", ".inf", ".reg",
    ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".wsh", ".hta", ".msi", ".msp", ".msix", ".appx", ".appinstaller", ".jar", ".dll", ".sys", ".ocx", ".gadget",
    ".iso", ".img", ".vhd", ".vhdx", ".xll", ".sh", ".command", ".app", ".py", ".pyw",
}
# A folder name ending in ".{GUID}" is opened by Explorer as the shell object of that GUID, not as a folder.
_SHELL_JUNCTION_RE = re.compile(r"\.\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$", re.IGNORECASE)

log = logging.getLogger("ransomware_leak_site_snapshot")

# True when the run was started from the menu window: questions asked during the
# run then appear as dialog boxes instead of in the console.
GUI_PROMPTS = False
# Filled at the end of a capture or download, shown in the closing pop-up.
RUN_SUMMARY: dict = {"lines": [], "complete": False, "stuck": False, "tree": "", "report": "", "changes": ""}


def _dialog(show):
    """Run a messagebox call on a hidden, topmost Tk root so it is not lost behind other windows."""
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        return show(root)
    finally:
        root.destroy()


def ask_yes_no(title: str, question: str) -> bool:
    """Yes/no question: a dialog box when started from the menu, otherwise a console prompt (default No)."""
    if GUI_PROMPTS and tk is not None:
        log.info("%s (answer in the dialog box)", question)
        answer = _dialog(lambda root: messagebox.askyesno(title, question, default="no", parent=root))
        log.info("  Answer: %s", "yes" if answer else "no")
        return answer
    try:
        return input(f"{question} [y/N] ").strip().lower() == "y"
    except EOFError:      # no console to answer from (input redirected or closed): the default, No
        log.info("%s No console input: taken as no.", question)
        return False


REHASH_QUESTION = ("At the end of this run, re-hash every saved file and rebuild _report.xml? On a large capture "
                   "this can take a long time. You can also do it later, offline, with --report.")


def wait_for_user(title: str, message: str) -> None:
    """Hold until the user confirms: an OK dialog from the menu, otherwise ENTER in the console."""
    if GUI_PROMPTS and tk is not None:
        log.info("%s (click OK in the dialog box)", message)
        _dialog(lambda root: messagebox.showinfo(title, message, parent=root))
        return
    input(f"\n{message} Press ENTER to continue... ")


# --------------------------------------------------------------------------- #
# Files and paths
# --------------------------------------------------------------------------- #
def long_path(path: Path | str) -> str:
    """Return an absolute path, with the \\\\?\\ prefix on Windows so paths past 260 characters work."""
    full = os.path.abspath(str(path))
    if os.name == "nt" and not full.startswith("\\\\?\\"):
        full = "\\\\?\\UNC\\" + full[2:] if full.startswith("\\\\") else "\\\\?\\" + full
    return full


_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
             *(f"{dev}{n}" for dev in ("COM", "LPT") for n in (*"123456789", "\u00b9", "\u00b2", "\u00b3"))}
# Characters Windows refuses in a name, control characters, and the invisible
# direction marks a remote name can use to disguise its extension
# ("invoice" + U+202E + "fdp.exe" is shown as "invoiceexe.pdf").
_UNSAFE_CHARS = r'<>:"/\\|?*\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069'
_UNSAFE_RE = re.compile(f"[{_UNSAFE_CHARS}]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe_name(segment: str) -> str:
    """Turn one URL path segment into a folder name that Windows accepts and that shows what it is."""
    name = unicodedata.normalize("NFC", segment)
    name = _UNSAFE_RE.sub("_", name).rstrip(" .")
    if not name:
        name = "_"
    if name.split(".")[0].rstrip(" ").upper() in _RESERVED:
        name = "_" + name
    if _SHELL_JUNCTION_RE.search(name):    # "Invoices.{21EC2020-...}" would open as Control Panel in Explorer
        name += "_"
    if len(name) > 120:
        name = name[:110] + "~" + hashlib.sha1(segment.encode("utf-8")).hexdigest()[:8]
    return name


def safe_file_name(name: str) -> str:
    """safe_name() for a file: keeps the extension even when a long name has to be shortened."""
    name = _CONTROL_RE.sub("_", name)
    stem, ext = os.path.splitext(name)
    if not stem or len(ext) > 16:
        return safe_name(name)
    ext = _UNSAFE_RE.sub("_", ext).rstrip(" .")
    return safe_name(stem) + ext


def inert_name(name: str) -> str:
    """`name` with INERT_SUFFIX appended when its extension is one Explorer acts on or one that runs when opened."""
    ext = os.path.splitext(name)[1].lower()
    if ext in RISKY_EXTS or name.lower() == "desktop.ini":
        return name + INERT_SUFFIX
    return name


def ascii_int(value: str) -> int | None:
    """The integer written in `value` with ASCII digits only, or None.

    A superscript two passes str.isdigit() but int() rejects it: a header must not stop the run that way.
    """
    value = value.strip()
    return int(value) if re.fullmatch(r"[0-9]{1,20}", value) else None


def printable(text: object, keep: str = "") -> str:
    """`text` with control characters and direction marks shown as escapes (\\x1b, \\u202e).

    Names and addresses come from the site: printed as they are, an ANSI escape
    sequence could rewrite the console and a direction mark could disguise a name.
    """
    def escape(match: re.Match) -> str:
        char = match.group()
        if char in keep:
            return char
        return f"\\x{ord(char):02x}" if ord(char) < 256 else f"\\u{ord(char):04x}"
    return _CONTROL_RE.sub(escape, str(text))


class SafeFormatter(logging.Formatter):
    """Log formatter that never lets a control character through (newlines and tabs excepted)."""

    def format(self, record: logging.LogRecord) -> str:
        return printable(super().format(record), keep="\n\t")


def csv_safe(value):
    """A cell that Excel would read as a formula (=, +, -, @, tab, CR) gets a leading apostrophe."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def csv_rows(rows):
    """Rows with every cell passed through csv_safe()."""
    return ([csv_safe(cell) for cell in row] for row in rows)


class UnsafePath(Exception):
    """A path that would land outside the folder it belongs to."""


def ensure_inside(base: Path | str, path: Path | str) -> None:
    """Raise UnsafePath unless `path`, with links and junctions resolved, is `base` or below it."""
    root = os.path.normcase(os.path.realpath(long_path(base)))
    target = os.path.normcase(os.path.realpath(long_path(path)))
    try:
        inside = os.path.commonpath([root, target]) == root
    except ValueError:   # different drives
        inside = False
    if not inside:
        raise UnsafePath(f"{printable(path)} is outside {printable(base)}")


def valid_segment(segment: object) -> bool:
    """True for one plain folder name: no separators, no '.' or '..', nothing that makes a path absolute."""
    return (isinstance(segment, str) and segment not in ("", ".", "..")
            and not any(c in segment for c in "/\\:\x00"))


_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


def is_link(entry: os.DirEntry) -> bool:
    """True for a symbolic link or a Windows junction: walks never follow them out of the output folder."""
    try:
        if entry.is_symlink():
            return True
        info = entry.stat(follow_symlinks=False)
    except OSError:
        return True
    return getattr(info, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT


def move_no_replace(src: str, dst: str) -> None:
    """Give `src` the name `dst`. Raises FileExistsError if `dst` exists: nothing is ever replaced."""
    for i in range(10):
        try:
            if os.name == "nt":
                os.rename(src, dst)        # refuses an existing target
                return
            try:
                os.link(src, dst)          # refuses an existing target, unlike os.rename on POSIX
            except FileExistsError:
                raise
            except OSError:                # file system without hard links (FAT, some shares)
                if os.path.lexists(dst):
                    raise FileExistsError(dst) from None
                os.rename(src, dst)
                return
            os.unlink(src)
            return
        except PermissionError:            # sync clients and antivirus scanners sometimes hold a brief lock
            if i == 9:
                raise
            time.sleep(0.5 * (i + 1))


def fsync_file(path: str) -> None:
    """Flush a file's content to disk."""
    with open(path, "rb+") as handle:
        os.fsync(handle.fileno())


def make_private_dirs(root: Path, folder: Path) -> None:
    """Create `folder` (below `root`). On Linux and macOS, `root` and every folder down to `folder` are
    made accessible to this user only: downloaded files are confidential."""
    os.makedirs(long_path(folder), exist_ok=True)
    if os.name == "nt":
        return
    path = Path(os.path.abspath(folder))
    top = Path(os.path.abspath(root))
    try:
        steps = len(path.relative_to(top).parts)
    except ValueError:      # not below root: touch nothing but the folder itself
        steps = 0
    for _ in range(steps + 1):
        os.chmod(path, stat.S_IRWXU)
        path = path.parent


def incoming_names(folder: Path | None, sizes: bool = False):
    """Names of the files in the incoming download folder (a set), or {name: size} with sizes=True."""
    found: dict[str, int] = {}
    if folder is not None:
        try:
            for entry in os.scandir(long_path(folder)):
                if entry.is_file(follow_symlinks=False):
                    try:
                        found[entry.name] = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        found[entry.name] = 0
        except OSError:
            pass
    return found if sizes else set(found)


def clear_incoming(folder: Path) -> None:
    """Delete what an interrupted download run left in the incoming folder: unfinished transfers of the browser,
    never evidence (a finished file is copied out and its incoming copy deleted at once)."""
    names = incoming_names(folder)
    for name in names:
        try:
            os.remove(long_path(folder / name))
        except OSError as exc:
            log.warning("Could not delete %s/%s left by an interrupted download (%s)", INCOMING_DIR, name, exc)
    if names:
        log.info("Deleted %d unfinished transfers left in %s by an interrupted download.", len(names), INCOMING_DIR)


def free_disk_bytes(path: Path) -> int | None:
    """Free space on the disk holding `path`, or None if it cannot be read."""
    try:
        return shutil.disk_usage(long_path(path)).free
    except OSError:
        return None


def name_candidates(name: str, stamp: str):
    """`name`, then the same name with a timestamp suffix, then numbered variants of that."""
    stem, ext = os.path.splitext(name)
    yield name
    yield f"{stem}_{stamp}{ext}"
    for i in range(2, 100):
        yield f"{stem}_{stamp}_{i}{ext}"


def free_name(folder: Path, name: str, stamp: str) -> str:
    """First name from name_candidates() that is not taken in `folder`."""
    for candidate in name_candidates(name, stamp):
        if not os.path.lexists(long_path(folder / candidate)):
            return candidate
    raise RuntimeError(f"No free file name for {name} in {folder}")


def append_csv(path: str, header: list[str], rows: list[list]) -> None:
    """Append rows to a semicolon-separated CSV, writing the header if the file is new."""
    is_new = not os.path.exists(path)
    if not rows and not is_new:
        return
    with open(path, "a", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle, delimiter=";")
        if is_new:
            writer.writerow(header)
        writer.writerows(csv_rows(rows))
        handle.flush()
        os.fsync(handle.fileno())


def write_json_atomic(path: Path, data: dict) -> None:
    """Write JSON to a temp file and swap it in, so a crash never leaves half a file."""
    tmp = long_path(str(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=1)
        handle.flush()
        os.fsync(handle.fileno())
    replace_with_retry(tmp, long_path(path))


def file_sha256(path: str, progress=None) -> tuple[int, str]:
    """Size and hex SHA-256 of a file, read in chunks. progress(bytes), if given, is called after each chunk."""
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
            if progress:
                progress(len(chunk))
    return size, digest.hexdigest()


def mark_of_the_web(path: str) -> None:
    """On Windows, tag a downloaded file as coming from the internet, so opening it shows a warning."""
    if os.name != "nt":
        return
    try:
        with open(path + ":Zone.Identifier", "wb") as handle:
            handle.write(b"[ZoneTransfer]\r\nZoneId=3\r\n")
    except OSError as exc:   # not NTFS, or the stream is refused
        log.debug("  Could not write Zone.Identifier on %s: %s", path, exc)


def iter_page_records(dest: Path, stats: dict | None = None):
    """Yield (local folder, file name, record) for every __page*.json saved under `dest`.

    Download roots (folders holding a download state or manifest) are skipped:
    they hold files from the site, and one of those could be named __page.json.

    Records are kept in _records_cache.json with the size and modification time
    of their file. A record whose file has not changed is taken from there; new
    or changed ones are read from disk. The cache is only a shortcut: the folder
    tree is still walked every time, and a missing or damaged cache only means
    every record is read again. `stats`, if given, gets the counts "cached",
    "read" and "skipped".
    """
    stem, ext = os.path.splitext(META_NAME)
    pattern = re.compile(re.escape(stem) + r"(_\d{8}T\d{6}Z(_\d+)?)?" + re.escape(ext) + "$")
    base = long_path(dest)
    if not os.path.isdir(base):
        return
    cache_path = dest / RECORDS_CACHE
    try:
        with open(long_path(cache_path), "r", encoding="utf-8") as handle:
            cached = json.load(handle)
        old = cached.get("records", {}) if cached.get("version") == 1 else {}
    except (OSError, ValueError, AttributeError):
        old = {}
    new: dict[str, dict] = {}
    counts = {"cached": 0, "read": 0, "skipped": 0, "listed": 0, "noted": 0}
    last_note = last_save = time.monotonic()
    # Records of the cache with no sizes and dates yet: about how many saved pages are read again below.
    to_list = sum(1 for hit in old.values() if isinstance(hit, dict) and "listing" not in hit and "error" not in hit)
    stack = [""]
    while stack:
        local = stack.pop()
        folder = os.path.join(base, *local.split("/")) if local else base
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as exc:
            log.warning("Could not list %s (%s)", local or ".", exc)
            continue
        names = {e.name for e in entries}
        if DOWNLOAD_STATE in names or DOWNLOAD_MANIFEST in names:
            continue
        subdirs = []
        for entry in entries:
            if is_link(entry):     # never follow a link or junction out of the output folder
                continue
            if entry.is_dir(follow_symlinks=False):
                subdirs.append(f"{local}/{entry.name}" if local else entry.name)
                continue
            if not pattern.match(entry.name):
                continue
            key = f"{local}/{entry.name}" if local else entry.name
            try:
                info = entry.stat()
                sig = [info.st_size, info.st_mtime_ns]
            except OSError:
                sig = None
            hit = old.get(key)
            if sig and hit and hit.get("sig") == sig:
                counts["cached"] += 1
                new[key] = hit
            else:
                counts["read"] += 1
                try:
                    with open(entry.path, "r", encoding="utf-8") as handle:
                        meta = json.load(handle)
                    if not isinstance(meta, dict) or not isinstance(meta.get("files_listed_not_downloaded"), list):
                        raise ValueError("not a page record")
                    hit = {"sig": sig, "meta": {k: meta[k] for k in RECORD_FIELDS if k in meta}}
                except (OSError, ValueError) as exc:
                    hit = {"sig": sig, "error": str(exc)}
                if sig:
                    new[key] = hit
                if time.monotonic() - last_note > 10:
                    last_note = time.monotonic()
                    log.info("  ... %d page records read from disk, %d from cache so far",
                             counts["read"], counts["cached"])
            if "error" in hit:
                counts["skipped"] += 1
                log.warning("Skipped %s/%s (%s)", local or ".", entry.name, hit["error"])
                continue
            if "listing" not in hit:     # records from before 1.6, or a cache written by an earlier version
                listing = saved_listing(folder, hit["meta"])
                hit["listing"] = listing or {}
                counts["listed"] += listing is not None
                counts["noted"] += 1
                if sig:
                    new[key] = hit
                if listing is not None and time.monotonic() - last_note > 10:
                    last_note = time.monotonic()
                    log.info("  ... reading sizes and dates from saved pages: %d %s", counts["listed"],
                             f"of {to_list}" if counts["listed"] <= to_list else "so far")
                if time.monotonic() - last_save > 60:
                    # Every minute, so that an interrupted first pass does not start again from zero.
                    # Entries not reached yet keep what the cache had.
                    last_save = time.monotonic()
                    try:
                        write_json_atomic(cache_path, {"version": 1, "records": {**old, **new}})
                    except OSError as exc:
                        log.debug("Could not save %s: %s", RECORDS_CACHE, exc)
            yield local, entry.name, {**hit["meta"], "_listing": hit["listing"]}
        stack.extend(reversed(subdirs))
    noted = counts.pop("noted")
    if stats is not None:
        stats.update(counts)
    if counts["listed"]:
        log.info("  Sizes and dates of listed files read from %d saved pages (once: they are kept in %s).",
                 counts["listed"], RECORDS_CACHE)
    if counts["read"] or noted or len(new) != len(old):
        try:
            write_json_atomic(cache_path, {"version": 1, "records": new})
        except OSError as exc:
            log.debug("Could not save %s: %s", RECORDS_CACHE, exc)


def saved_listing(folder: str, meta: dict) -> dict | None:
    """Size and date of each listed file, read again from the page as it was saved.

    For page records written before the tool kept size and date (before 1.6).
    The saved page is used only if its SHA-256 still matches the one in the record,
    so the figures come from the evidence and nothing else. Returns None when the
    record already has them (nothing is read), {} when no saved page can be trusted.
    """
    items = meta.get("files_listed_not_downloaded") or []
    if not items or all(isinstance(i, dict) and "listed_size" in i for i in items):
        return None
    saved = meta.get("saved_files") or {}
    for role in ("rendered_dom", "html"):      # the DOM is what the links were taken from
        entry = saved.get(role)
        if not isinstance(entry, dict) or not entry.get("sha256") or not valid_segment(str(entry.get("name") or "")):
            continue
        path = os.path.join(folder, str(entry["name"]))
        try:
            with open(path, "rb") as handle:
                data = handle.read(MAX_PAGE_BYTES + 1)
        except OSError:
            continue
        if sha256(data) != entry["sha256"]:
            log.warning("  %s does not match the hash in its record: sizes and dates not read from it",
                        printable(path))
            continue
        try:
            return listing_details(data.decode("utf-8", "replace"), str(meta.get("url") or ""))
        except Exception as exc:  # pylint: disable=broad-exception-caught  # a page the site wrote must not stop the run
            log.warning("  Could not read sizes and dates from %s (%s)", printable(path), exc)
            return {}
    return {}


def item_listing(item: dict, meta: dict) -> list:
    """[size as shown, bytes or None, date as shown, ISO date] of a listed file.

    Taken from its page record, or, for records written before 1.6, from the
    saved page (the "_listing" that iter_page_records() adds).
    """
    if "listed_size" in item:
        found = [item.get("listed_size"), item.get("size_bytes"), item.get("listed_date"), item.get("listed_date_iso")]
    else:
        found = (meta.get("_listing") or {}).get(str(item.get("url") or "")) or []
    found = (list(found) + ["", None, "", ""])[:4]
    size = found[1] if isinstance(found[1], int) and not isinstance(found[1], bool) and found[1] >= 0 else None
    return [str(found[0] or ""), size, str(found[2] or ""), str(found[3] or "")]


def write_new(folder: Path, name: str, data: bytes, stamp: str) -> str:
    """Write `data` to `folder/name` without ever replacing an existing file.

    The data goes to a .part file first, is flushed to disk, and only then gets
    its final name: an interrupted write leaves a .part file, never a truncated
    file that looks complete. If the name is taken, the new copy gets a
    timestamp suffix. Returns the name used.
    """
    part = long_path(folder / free_name(folder, name + ".part", stamp))
    try:
        with open(part, "xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        for candidate in name_candidates(name, stamp):
            try:
                move_no_replace(part, long_path(folder / candidate))
            except FileExistsError:
                continue
            if candidate != name:
                log.info("  %s already exists and was left alone; new copy saved as %s", name, candidate)
            return candidate
        raise RuntimeError(f"No free file name for {name} in {folder}")
    finally:
        if os.path.exists(part):   # only when the write itself failed: the half-written .part is not evidence
            os.remove(part)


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
    """Collects every <a href> with its text and the text around it, and the <base href> if the page sets one.

    The text around a link is where directory listings put a file's size and date:
    the rest of the table row or list item holding the link, or, outside a row or
    in a row with several different links, the text after the link up to the next one.
    """

    _ROWS = ("tr", "li")

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.links: list[list[str]] = []    # [href, link text, text around it]
        self._in_anchor = False
        self._after_link = False            # text now follows the last link
        self._rows: list[list] = []         # open rows: [tag, index of their first link, their text]
        self._skip = 0                      # inside <script> or <style>

    def _close_row(self) -> None:
        _tag, first, text = self._rows.pop()
        if len({link[0] for link in self.links[first:]}) == 1 and text.strip():
            self.links[first][2] = text     # one link in the row: the whole row describes it
        self._after_link = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "base" and attributes.get("href") and self.base is None:
            self.base = attributes["href"]
        elif tag == "a" and attributes.get("href"):
            self.links.append([attributes["href"], "", ""])
            self._in_anchor = True
            self._after_link = False
        elif tag in self._ROWS:
            if self._rows and self._rows[-1][0] == tag:     # <tr> and <li> may be left unclosed
                self._close_row()
            self._rows.append([tag, len(self.links), ""])
            self._after_link = False
        elif tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "a":
            if self._in_anchor:
                self._in_anchor = False
                self._after_link = True
        elif tag in self._ROWS and any(row[0] == tag for row in self._rows):
            while self._rows[-1][0] != tag:
                self._close_row()
            self._close_row()
        elif tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_anchor and self.links:
            self.links[-1][1] += data
            return
        data = " " + data     # text from separate cells or tags must not run together ("08:01:33" "2.1G")
        if self._rows and len(self._rows[-1][2]) < 2000:
            self._rows[-1][2] += data
        if self._after_link and self.links and len(self.links[-1][2]) < 400:
            self.links[-1][2] += data

    def close(self):
        super().close()
        while self._rows:
            self._close_row()


def page_links(html: str, page_url: str):
    """Yield (href, absolute URL or None, link text, text around it) for every usable link of a page.

    Links are resolved against the page's <base href> when it has a usable one.
    The URL is None when the link cannot be parsed: a site must not be able to stop the crawl with it.
    """
    parser = LinkParser()
    parser.feed(html)
    parser.close()
    base = page_url
    if parser.base:
        try:
            base = urljoin(page_url, parser.base)
        except ValueError:     # e.g. <base href="http://[x/">
            log.debug("    malformed <base href>, ignored: %s", parser.base[:200])
    for href, text, around in parser.links:
        href = href.strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
            continue
        try:
            target = normalize(urljoin(base, href))
        except ValueError:
            target = None
        yield href, target, text, around


# Dates as directory listings show them. Each pattern comes with the order of its groups;
# None means day and month cannot be told apart (03/04/2024), so only the text is kept.
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun",
                                        "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_TIME = r"(?:[ T,]\s*(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s*([AaPp])[Mm]\b)?)?"
# Only real month names: "Version 2 2024" is not a date.
_MONTH = (r"(?i:(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|"
          r"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?))")
_DATE_PATTERNS = [
    (re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})" + _TIME + r"(?!\d)"), "ymd"),
    (re.compile(r"(?<!\d)(\d{1,2})-" + _MONTH + r"-(\d{4})" + _TIME + r"(?!\d)"), "dmy"),
    (re.compile(r"(?<!\d)(\d{4})-" + _MONTH + r"-(\d{1,2})" + _TIME + r"(?!\d)"), "ymd"),
    (re.compile(r"(?<!\d)\d{1,2}[/.]\d{1,2}[/.]\d{2,4}(?:,?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AaPp][Mm])?)?"), None),
    (re.compile(r"(?<!\d)(\d{1,2})\s+" + _MONTH + r"\.?\s+(\d{4})" + _TIME + r"(?!\d)"), "dmy"),
    (re.compile(r"\b" + _MONTH + r"\.?\s+(\d{1,2}),?\s+(\d{4})" + _TIME + r"(?!\d)"), "mdy"),
]
# A size with its unit. The number may use , or . for decimals or thousands.
_SIZE_RE = re.compile(r"(?<![\w.,])(\d{1,3}(?:[,.']\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)\s?"
                      r"(bytes?|[KMGTP]i?B|[KMGTP]|B)(?!\w)", re.IGNORECASE)
_BARE_NUMBER_RE = re.compile(r"(?<![\w.,:/-])(\d{1,15})(?![\w.,:/])")


def _iso_date(match: re.Match, order: str) -> str:
    """ISO form of a matched date, or "" if it is not a real date. No time zone: the site does not say."""
    first, second, third, hour, minute, sec, half = match.groups()
    year, month, day = {"ymd": (first, second, third), "dmy": (third, second, first),
                        "mdy": (third, first, second)}[order]
    if not month.isdigit():
        month = _MONTHS.get(month[:3].lower())
    try:
        hour_24 = int(hour or 0)
        if half and 1 <= hour_24 <= 12:
            hour_24 = hour_24 % 12 + (12 if half.lower() == "p" else 0)
        when = dt.datetime(int(year), int(month), int(day), hour_24, int(minute or 0), int(sec or 0))
    except (TypeError, ValueError):
        return ""
    if hour is None:
        return when.strftime("%Y-%m-%d")
    return when.strftime("%Y-%m-%d %H:%M:%S" if sec else "%Y-%m-%d %H:%M")


def _listed_number(text: str, whole: bool) -> float:
    """A number as listings write it: "1.2", "1,2", "1,234,567", "1.536,5", "1'024".

    A byte count is whole, so every separator in it is a thousands separator, and so is
    an apostrophe. One kind of separator repeated, or once with exactly three digits after
    it ("1,234 KB", as Windows shows sizes), groups thousands. Otherwise the last
    separator is the decimal point.
    """
    if whole:
        return float(re.sub(r"[,.']", "", text))
    text = text.replace("'", "")
    seps = [c for c in text if c in ",."]
    if not seps:
        return float(text)
    last = max(text.rfind(","), text.rfind("."))
    if len(set(seps)) == 1 and (len(seps) > 1 or len(text) - last - 1 == 3):
        return float(re.sub(r"[,.]", "", text))
    return float(re.sub(r"[,.]", "", text[:last]) + "." + text[last + 1:])


def listed_size_date(text: str) -> list:
    """Size and date that a directory listing shows next to a file.

    Returns [size as shown, size in bytes or None, date as shown, ISO date or ""].
    K, M, G and T are read as powers of 1024, as Apache and nginx use them; a site
    that means powers of 1000 makes the byte count about 2-10% too high. A plain
    number counts as bytes only when a date was found too (nginx with exact sizes).
    """
    text = " ".join(text.split())[:400]
    date_text, date_iso, rest = "", "", text
    for regex, order in _DATE_PATTERNS:
        match = regex.search(text)
        if match:
            date_text = match.group(0).strip(" ,")
            date_iso = _iso_date(match, order) if order else ""
            rest = text[:match.start()] + " " + text[match.end():]
            break
    match = _SIZE_RE.search(rest)
    if match:
        unit = match.group(2).lower()
        power = "kmgtp".index(unit[0]) + 1 if unit[0] in "kmgtp" else 0
        return [match.group(0), int(_listed_number(match.group(1), power == 0) * 1024 ** power), date_text, date_iso]
    bare = _BARE_NUMBER_RE.findall(rest) if date_text else []
    if bare:
        return [bare[-1], int(bare[-1]), date_text, date_iso]
    return ["", None, date_text, date_iso]


def listing_details(html: str, page_url: str) -> dict[str, list]:
    """listed_size_date() for every link of a saved page that shows a size or a date, keyed by URL."""
    found: dict[str, list] = {}
    for _href, target, _text, around in page_links(html, page_url):
        if target and target not in found:
            details = listed_size_date(around)
            if details[0] or details[2]:
                found[target] = details
    return found


def human_size(size: int) -> str:
    """Bytes as a short figure in decimal (SI) units, 1 GB = 10^9 bytes: 512 bytes, 1.5 KB, 340.2 GB."""
    value = float(size)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            return f"{size} bytes" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1000
    return f"{size} bytes"     # not reached


# --------------------------------------------------------------------------- #
# Saved progress
# --------------------------------------------------------------------------- #
class StateError(Exception):
    """A progress file that cannot be used. It is left untouched."""

    def __init__(self, path: Path, problem: str):
        super().__init__(f"{path} cannot be used: {problem}. The file was left untouched. Restore it from a "
                         f"backup, or move it out of the folder to start that part again from scratch.")


def read_state_file(path: Path) -> dict | None:
    """JSON object stored in a progress file; None if there is no such file. Raises StateError if unreadable."""
    if not os.path.exists(long_path(path)):
        return None
    try:
        with open(long_path(path), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise StateError(path, f"it could not be read ({exc})") from None
    if not isinstance(data, dict):
        raise StateError(path, "it does not hold a JSON object")
    return data


def _opt_str(value) -> str | None:
    """`value` if it is a string or None; ValueError otherwise."""
    if value is not None and not isinstance(value, str):
        raise ValueError(f"expected text, found {type(value).__name__}")
    return value


def _dict_of_dicts(value, what: str) -> dict:
    """`value` if it maps strings to objects; ValueError otherwise."""
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, dict) for k, v in value.items()):
        raise ValueError(f"'{what}' is not a map of entries")
    return value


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
        self.updated: str | None = None     # when the file was last saved, as read at load time
        self.rounds: list[dict] = []        # recaptures: {"started_utc", "completed_utc"}

    @classmethod
    def load(cls, path: Path) -> "State":
        """Read the state file if there is one, otherwise start empty. Raises StateError if it is unusable."""
        state = cls(path)
        data = read_state_file(path)
        if data is None:
            return state
        try:
            state.origin = {"base_url": _opt_str(data.get("base_url")), "prefix": _opt_str(data.get("prefix"))}
            state.updated = _opt_str(data.get("updated_utc"))
            state.captured = _dict_of_dicts(data.get("captured", {}), "captured")
            state.skipped = _dict_of_dicts(data.get("skipped", {}), "skipped")
            state.failed = _dict_of_dicts(data.get("failed", {}), "failed")
            folders = data.get("folders", {})
            if not isinstance(folders, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in folders.items()):
                raise ValueError("'folders' is not a map of folder names")
            state.folders = folders
            for rel, entry in state.captured.items():
                local = entry.get("local_dir")
                if not isinstance(local, list) or not all(valid_segment(s) for s in local):
                    raise ValueError(f"'local_dir' of {rel!r} is not a plain list of folder names")
            queue = data.get("queue", [])
            if not isinstance(queue, list) or not all(isinstance(rel, str) for rel in queue):
                raise ValueError("'queue' is not a list of paths")
            rounds = data.get("rounds", [])
            if not isinstance(rounds, list) or not all(
                    isinstance(r, dict) and isinstance(r.get("started_utc"), str) for r in rounds):
                raise ValueError("'rounds' is not a list of recaptures")
            state.rounds = rounds
        except ValueError as exc:
            raise StateError(path, str(exc)) from None
        for rel in queue:
            state.enqueue(rel)
        return state

    def round_start(self) -> str | None:
        """Start time of the recapture in progress, or None if there is none."""
        last = self.rounds[-1] if self.rounds else None
        return last["started_utc"] if last and not last.get("completed_utc") else None

    def current(self, table: dict, rel: str) -> bool:
        """True if `rel` is in `table` (captured or skipped) and, during a recapture, got there in this recapture."""
        entry = table.get(rel)
        start = self.round_start()
        return entry is not None and (start is None or str(entry.get("timestamp_utc") or "") >= start)

    def done(self, rel: str) -> bool:
        """True if a page needs no visit: captured or skipped (in this recapture, if one is running), and not
        failed since. A page captured before that failed in a later recapture is retried like any failed page."""
        return (self.current(self.captured, rel) or self.current(self.skipped, rel)) and rel not in self.failed

    def enqueue(self, rel: str) -> bool:
        """Queue a page unless it needs no visit or is queued already."""
        if self.done(rel) or rel in self._queued:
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
        write_json_atomic(self.path, {
            "script_version": __version__,
            "updated_utc": utc_now().isoformat(),
            **self.origin,
            "captured": self.captured,
            "skipped": self.skipped,
            "failed": self.failed,
            "folders": self.folders,
            "queue": list(self.queue),
            "rounds": self.rounds,
        })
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


class DiskFull(Exception):
    """Free disk space fell below MIN_FREE_BYTES."""


class SessionExpired(Exception):
    """With --pause-first, the site answers with HTML pages instead of files: the captcha has to be solved again."""


def retry_after_seconds(value: str) -> float | None:
    """Wait asked for by a Retry-After header in seconds, capped at MAX_RETRY_AFTER; None if absent."""
    seconds = ascii_int(value)
    return None if seconds is None else float(min(seconds, MAX_RETRY_AFTER))


@dataclass
class Outcome:
    """What happened to one page.

    kind is one of: captured, denied, http_error, not_html, out_of_scope,
    download_blocked, duplicate, too_large, unsafe_path, failed; in download
    mode also ok and suspect.
    """
    kind: str
    reason: str = ""
    rel: str | None = None
    subdirs: list | None = None
    local_dir: list | None = None
    info: dict | None = None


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
    recapture: bool = False


# --------------------------------------------------------------------------- #
# Browser
# --------------------------------------------------------------------------- #
class BrowserSession:  # pylint: disable=too-many-instance-attributes
    """Chromium routed through the Tor SOCKS proxy. Can be restarted after a crash.

    With downloads=True (download mode) the browser accepts downloads, runs no
    JavaScript and loads nothing but the top-level document, so a file shown
    in the tab instead of downloaded cannot run code or pull in other content.
    """

    def __init__(self, playwright, cfg: Config, downloads: bool = False, downloads_path: Path | None = None):
        self.playwright = playwright
        self.cfg = cfg
        self.downloads = downloads
        self.downloads_path = downloads_path   # where Chromium writes a file while it arrives (download mode)
        self.browser = None
        self.context = None
        self.page = None
        self.storage = None   # cookies and local storage, carried over a restart
        self.headless = not cfg.headed   # download mode with --pause-first: no window once the captcha is passed
        self.user_agent: str | None = None   # kept from the window the captcha was solved in, see download mode
        self.seen_downloads: list = []
        self.nav_responses: list = []

    def start(self) -> None:
        """Launch Chromium and open one tab."""
        options = {"headless": self.headless}
        if self.downloads_path:
            # On the disk of the download folder, where the free space is watched, not in the system temp folder.
            options["downloads_path"] = str(self.downloads_path)
        if self.cfg.proxy:
            options["proxy"] = {"server": self.cfg.proxy}
            options["args"] = [
                # No local DNS lookups: Tor resolves every name.
                f"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {self.cfg.tor_host}",
                # Loopback addresses go through Tor too (which refuses them), so a page
                # cannot reach services on this machine. Recent Playwright versions do
                # this already; older ones do not.
                "--proxy-bypass-list=<-loopback>",
                # No WebRTC traffic outside the proxy.
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]
        self.browser = self.playwright.chromium.launch(**options)
        context_options = {
            "accept_downloads": self.downloads,     # capture mode: never save the leaked files
            "viewport": {"width": 1600, "height": 1000},
            "java_script_enabled": not (self.cfg.no_js or self.downloads),
            "ignore_https_errors": True,    # some .onion sites use self-signed certificates
            "service_workers": "block",     # nothing from the site keeps running in the background
            "permissions": [],              # no camera, microphone, location, notifications...
        }
        if self.storage:
            context_options["storage_state"] = self.storage
        if self.user_agent:
            context_options["user_agent"] = self.user_agent
        self.context = self.browser.new_context(**context_options)
        self.context.set_default_timeout(self.cfg.timeout * 1000)
        self.page = self.context.new_page()
        if self.downloads:
            self.seen_downloads.clear()
            self.page.on("download", self._on_download)
            self.page.on("response", self._on_response)
            self.context.route("**/*", self._only_top_document)
        else:
            self.context.route("**/*", self._no_local_targets)
        log.info("Browser started: Chromium %s%s%s", self.browser.version,
                 f" via {self.cfg.proxy}" if self.cfg.proxy else " (NO proxy)",
                 " | download mode, JavaScript off" if self.downloads else "")

    def blocked_target(self, url: str) -> str | None:
        """Why a request must not leave the browser, or None if it may.

        Refused: schemes other than http(s), data and blob (file:, chrome:, ...),
        and addresses on this machine or its network (loopback, private,
        link-local), unless that is the very host the run was started on.
        """
        parts = urlsplit(url)
        if parts.scheme in ("data", "blob"):
            return None
        if parts.scheme not in ("http", "https", "ws", "wss"):
            return f"scheme {parts.scheme or '(none)'}"
        if parts.netloc.lower() == urlsplit(self.cfg.url).netloc.lower():
            return None
        host = (parts.hostname or "").lower()
        if host == "localhost" or host.endswith(".localhost"):
            return "localhost"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        ip = getattr(ip, "ipv4_mapped", None) or ip     # ::ffff:127.0.0.1 is 127.0.0.1
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return f"local address {host}"
        return None

    def _no_local_targets(self, route) -> None:
        """Capture mode: drop requests the page makes to this machine or its network."""
        reason = self.blocked_target(route.request.url)
        if reason:
            log.warning("  Blocked a request from the page to %s (%s)", route.request.url[:200], reason)
            route.abort()
        else:
            route.continue_()

    def _only_top_document(self, route) -> None:
        """Download mode: let through the top-level navigation only; images, scripts, frames are dropped."""
        request = route.request
        try:
            top = request.is_navigation_request() and request.frame.parent_frame is None
        except PWError:
            top = False
        if top and not self.blocked_target(request.url):
            route.continue_()
        else:
            route.abort()

    def _on_download(self, download) -> None:
        """Download mode: remember downloads started by the tab."""
        self.seen_downloads.append(download)

    def _on_response(self, response) -> None:
        """Download mode: remember top-level navigation responses, for status and content type."""
        try:
            if response.request.is_navigation_request():
                self.nav_responses.append(response)
        except PWError:
            pass

    def take_download(self, wait: float):
        """The download started by the last navigation, waiting up to `wait` seconds; None if there is none."""
        if self.seen_downloads:
            download = self.seen_downloads[-1]
        elif wait <= 0:
            return None
        else:
            try:
                download = self.page.wait_for_event("download", timeout=wait * 1000)
            except PWTimeout:
                return None
        self.seen_downloads.clear()
        return download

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
        self.unsaved_records: dict[str, tuple[str, str, dict]] = {}
        self.rehash = False                 # asked at the start of the run: rebuild _report.xml at the end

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

    def check_disk(self, folder: Path) -> None:
        """Raise DiskFull if the disk holding `folder` has less than MIN_FREE_BYTES free."""
        free = free_disk_bytes(folder)
        if free is not None and free < MIN_FREE_BYTES:
            raise DiskFull(f"Only {free / 1024 ** 2:.0f} MB free on the disk holding {folder} "
                           f"(the run stops below {MIN_FREE_BYTES / 1024 ** 3:.0f} GB)")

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
        parent = list(parent_entry["local_dir"]) if parent_entry else self.local_dir(parent_rel)
        name = safe_name(unquote(segments[-1]))
        candidate = parent + [name]
        owner = self.state.folders.get("/".join(candidate).lower())
        if owner is not None and owner != rel.rstrip("/"):
            candidate = parent + [f"{name}~{hashlib.sha1(rel.encode()).hexdigest()[:8]}"]
        return candidate

    # ---- links ----
    def classify_links(self, html: str, page_url: str):
        """Split the page's links into in-scope directories, in-scope files and a count of the rest.

        Each file keeps the size and date the listing shows next to it, as text and parsed.
        """
        subdirs, files, external, seen = [], [], 0, set()
        for href, target, text, around in page_links(html, page_url):
            try:
                rel = self.scope.relative(target) if target else None
            except ValueError:
                target = None
            if target is None:     # a malformed link is skipped, not allowed to stop the page
                log.debug("    malformed link, ignored: %s", href[:200])
                external += 1
                continue
            if target in seen:
                continue
            seen.add(target)
            if rel is None:
                log.debug("    out of scope, ignored: %s", target)
                external += 1
                continue
            last = rel.rstrip("/").rsplit("/", 1)[-1]
            if rel == "" or rel.endswith("/") or (self.cfg.extensionless_dirs and "." not in last):
                log.debug("    folder: %s", target)
                subdirs.append(rel)
            else:
                listed = listed_size_date(around)
                log.debug("    file (listed only): %s  [%s | %s]", target, listed[0] or "no size",
                          listed[2] or "no date")
                files.append({"name": unquote(last), "url": target, "link_text": " ".join(text.split())[:300],
                              **dict(zip(("listed_size", "size_bytes", "listed_date", "listed_date_iso"), listed))})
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
        if isinstance(snap, Outcome):
            return snap
        local = self.local_dir(verdict)
        try:
            self._save(verdict, snap, local)
        except UnsafePath as exc:
            return Outcome("unsafe_path", f"not saved: {exc}")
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
            raise Retryable(f"HTTP {status}", retry_after_seconds(resp.headers.get("retry-after", "")))
        if status >= 400:
            return Outcome("http_error", f"HTTP {status}")
        length = ascii_int(resp.headers.get("content-length", ""))
        if length is not None and length > MAX_PAGE_BYTES:
            return Outcome("too_large", f"page of {length} bytes, over the {MAX_PAGE_BYTES // 1024 ** 2} MB "
                                        f"limit; not saved")
        final_url = self.session.page.url
        final_rel = self.scope.relative(normalize(final_url))
        if final_rel is None:
            return Outcome("out_of_scope", f"redirected to {final_url}")
        if final_rel != rel and self.state.current(self.state.captured, final_rel):
            return Outcome("duplicate", f"redirected to a page already captured: {final_rel}", rel=final_rel)
        content_type = resp.headers.get("content-type", "")
        if content_type and "html" not in content_type.lower():
            return Outcome("not_html", f"content-type {content_type}; not saved")
        return final_rel

    def _snapshot(self, url: str, resp) -> dict | Outcome:
        """Grab everything to be saved from the loaded page; an Outcome if it is too large to keep."""
        page = self.session.page
        try:
            body = resp.body()
        except PWError:
            body = None      # some responses have no retrievable body; fall back to the DOM
        dom = page.content()
        size = max(len(body) if body is not None else 0, len(dom))
        if size > MAX_PAGE_BYTES:
            return Outcome("too_large", f"page of {size} bytes, over the {MAX_PAGE_BYTES // 1024 ** 2} MB limit; "
                                        f"not saved")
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
        """Write PNG, HTML, DOM and JSON to the local folder and add rows to the CSV files.

        Each file is read back and its hash compared with the bytes captured.
        The JSON record is written last, so a record only exists once every
        file it names is complete.
        """
        if not all(valid_segment(s) for s in local):
            raise UnsafePath(f"local folder {printable('/'.join(local))} is not a plain folder path")
        folder = self.cfg.dest.joinpath(*local)
        ensure_inside(self.cfg.dest, folder)
        os.makedirs(long_path(folder), exist_ok=True)
        ensure_inside(self.cfg.dest, folder)      # again, now that it exists: a link would show here
        now = utc_now()
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        hashes = {key: sha256(snap[key]) for key in ("png", "html", "dom")}
        names = {}
        for key, base_name in (("png", PNG_NAME), ("html", HTML_NAME), ("dom", DOM_NAME)):
            names[key] = write_new(folder, base_name, snap[key], stamp)
            size, on_disk = file_sha256(long_path(folder / names[key]))
            if on_disk != hashes[key] or size != len(snap[key]):
                raise Retryable(f"{names[key]} on disk does not match what was captured (sha256 {on_disk[:16]}, "
                                f"expected {hashes[key][:16]})")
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
        append_csv(long_path(self.cfg.dest / INDEX_FILE), INDEX_HEADER, [[
            now.isoformat(), snap["url"], rel, snap["status"], "/".join(local),
            names["png"], hashes["png"], names["html"], hashes["html"], meta_name,
            len(snap["subdirs"]), len(snap["files"])]])
        append_csv(long_path(self.cfg.dest / FILE_LIST), FILE_LIST_HEADER, [
            [now.isoformat(), "/" + rel, "/".join(local), item["name"], item["url"], item["link_text"],
             item["listed_size"], "" if item["size_bytes"] is None else item["size_bytes"], item["listed_date"]]
            for item in snap["files"]])

    def backfill_file_list(self) -> None:
        """Build the file list from the __page.json records already on disk, if it does not exist yet.

        Output folders started before the file list existed are resumed without
        their earlier pages, so those rows are rebuilt from the JSON records.
        The file is written under a temporary name and renamed when complete,
        so an interrupted rebuild is simply done again on the next run.
        """
        target = long_path(self.cfg.dest / FILE_LIST)
        if os.path.exists(target):
            try:
                with open(target, "r", newline="", encoding="utf-8-sig") as handle:
                    header = next(csv.reader(handle, delimiter=";"), [])
            except (OSError, UnicodeDecodeError, csv.Error):
                header = FILE_LIST_HEADER      # unreadable: leave it alone rather than guess
            if header == FILE_LIST_HEADER:
                return
            log.info("%s has the columns of an earlier version: rebuilding it from the page records.", FILE_LIST)
        rows, records = [], 0
        for local, _name, meta in iter_page_records(self.cfg.dest):
            records += 1
            for item in meta["files_listed_not_downloaded"]:
                if isinstance(item, dict):
                    listed = item_listing(item, meta)
                    rows.append([meta.get("captured_utc", ""), "/" + meta.get("relative_path", ""), local,
                                 item.get("name", ""), item.get("url", ""), item.get("link_text", ""),
                                 listed[0], "" if listed[1] is None else listed[1], listed[2]])
        if not records:
            return
        rows.sort(key=lambda row: (row[0], row[1]))
        tmp = target + ".tmp"
        with open(tmp, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle, delimiter=";")
            writer.writerow(FILE_LIST_HEADER)
            writer.writerows(csv_rows(rows))
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(tmp, target)
        log.info("Rebuilt %s from %d earlier page records: %d files.", FILE_LIST, records, len(rows))

    def capture_with_retries(self, rel: str) -> Outcome:
        """Capture one page, with retries."""
        return self.with_retries(lambda: self.capture(rel))

    def with_retries(self, action) -> Outcome:
        """Call action() up to --attempts times, with growing pauses and a browser restart if it died."""
        last_error = ""
        for attempt in range(1, self.cfg.attempts + 1):
            try:
                if not self.session.healthy():
                    self.session.restart()
                return action()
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
            except (TorUnavailable, DiskFull, KeyboardInterrupt):
                raise
            except Exception as exc:  # pylint: disable=broad-exception-caught
                # Something the site sent that the code did not expect. Trying again gets the same answer, and
                # letting it out would stop the run on this page at every resume: record it as failed and go on.
                log.exception("  Unexpected error")
                return Outcome("failed", f"unexpected error: {type(exc).__name__}: {printable(exc)[:300]}")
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
                if not ask_yes_no("Resume earlier capture?",
                                  f"This output folder already holds a capture that started from "
                                  f"{state.origin['prefix']}, but this run starts from {self.scope.prefix}.\n\n"
                                  f"Carry on with the existing state (keep what was captured and "
                                  f"continue its queue)?"):
                    log.info("Stopped: choose another output folder or the earlier start URL.")
                    return False
            log.info("Resuming: %d captured, %d queued, %d failed, %d skipped.",
                     len(state.captured), len(state.queue), len(state.failed), len(state.skipped))
        state.origin = {"base_url": self.scope.start_url, "prefix": self.scope.prefix}
        start = state.round_start()
        if start:
            log.info("Carrying on with the recapture started %s: %d pages visited again so far.", start,
                     sum(1 for rel in state.captured if state.current(state.captured, rel)))
        elif self.cfg.recapture and state.captured:
            state.rounds.append({"started_utc": utc_now().isoformat(), "completed_utc": None})
            log.info("Recapture: every page is visited again. New versions are saved next to the old ones; "
                     "at the end, _changes_<time>.csv lists what changed.")
            state.enqueue("")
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
            if state.done(rel):
                state.dequeue()
                continue
            url = self.scope.absolute(rel)
            log.info("[%d captured | %d queued] %s", len(state.captured), len(state.queue), url)
            outcome = self.saved_before(rel)
            if outcome is not None:
                self.counts["recovered"] = self.counts.get("recovered", 0) + 1
            else:
                self.check_disk(self.cfg.dest)
                self.wait_for_tor()
                outcome = self.capture_with_retries(rel)
                self.counts[outcome.kind] = self.counts.get(outcome.kind, 0) + 1
                if outcome.kind == "captured":
                    done_now += 1
            self._record(rel, url, outcome)
            state.dequeue()   # only now, so a crash mid-page retries the same page
            state.save()
            time.sleep(self.cfg.delay)

    def find_saved_before(self) -> None:
        """Find page records written after the last state save: pages saved just before a crash.

        Such a page is complete on disk (its record is written last) but the
        state never learnt about it, so without this it would be captured a
        second time on resume.
        """
        self.unsaved_records = {}
        since = self.state.updated
        queued = {rel for rel in self.state.queue if not self.state.done(rel)}
        if not since or not queued:
            return
        for local, name, meta in iter_page_records(self.cfg.dest):
            rel = str(meta.get("relative_path") or "")
            when = str(meta.get("captured_utc") or "")
            if rel in queued and when >= since and record_prefix(meta) == self.scope.prefix:
                if rel not in self.unsaved_records or when > str(self.unsaved_records[rel][2].get("captured_utc")):
                    self.unsaved_records[rel] = (local, name, meta)
        if self.unsaved_records:
            log.info("%d pages were saved just before the last run stopped; they are not captured again.",
                     len(self.unsaved_records))

    def saved_before(self, rel: str) -> Outcome | None:
        """Outcome built from a page record left by an interrupted run, if its files are all intact."""
        found = self.unsaved_records.pop(rel, None)
        if found is None:
            return None
        local, name, meta = found
        folder = self.cfg.dest.joinpath(*[s for s in local.split("/") if s])
        for key in ("screenshot", "html", "rendered_dom"):
            saved = (meta.get("saved_files") or {}).get(key) or {}
            path = long_path(folder / str(saved.get("name") or ""))
            if not saved.get("name") or not os.path.isfile(path) or file_sha256(path)[1] != saved.get("sha256"):
                log.warning("  %s/%s names a %s that is missing or changed; capturing the page again.",
                            local or ".", name, key)
                return None
        prefix = self.scope.prefix
        subdirs = []
        for sub in meta.get("subfolders") or []:
            path = urlsplit(normalize(str(sub))).path
            if path.startswith(prefix) and path != prefix:
                subdirs.append(path[len(prefix):])
        log.info("  Already saved before the interruption (%s/%s); not captured again.", local or ".", name)
        return Outcome("captured", rel=rel, subdirs=subdirs, local_dir=[s for s in local.split("/") if s])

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
                state.skipped.pop(key, None)   # skipped in an earlier capture, there now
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
        write_tree(self.cfg.dest)
        log_leftovers(self.cfg.dest)
        self.find_saved_before()
        self.rehash = ask_yes_no("Re-hash at the end?", REHASH_QUESTION)
        code = 0
        with sync_playwright() as playwright:
            self.session = BrowserSession(playwright, self.cfg)
            try:
                self.session.start()
                tor_info = self.check_tor() if (self.cfg.proxy and self.cfg.check_tor) else None
                start = self.state.round_start()
                self.write_session_record(tor_info, extra={"mode": "recapture", "recapture_started_utc": start}
                                          if start else None)
                if self.cfg.pause_first:
                    self.session.page.goto(self.scope.start_url, wait_until="domcontentloaded")
                    wait_for_user("Start page open",
                                  "The start page is open in the browser. Once the directory listing "
                                  "is visible, confirm to start the capture.")
                    self.session.remember_storage()
                self.crawl()
            except KeyboardInterrupt:
                log.warning("Stopped by user. Progress saved; run the script again to resume.")
                code = 130
            except TorUnavailable as exc:
                log.error("%s. Progress saved; run the script again once Tor is up.", exc)
                code = 2
            except DiskFull as exc:
                log.error("%s. Progress saved; free some space and run the script again.", exc)
                code = 4
            finally:
                try:
                    self.state.save()
                except OSError as exc:
                    log.error("Could not save state: %s", exc)
                self.session.close()
                self.finish_round()     # first: _changes takes seconds, the re-hashing for the report can take hours
                tree_at_end(self.cfg.dest, self.rehash)
        self._summary()
        return code

    def finish_round(self) -> None:
        """Close the recapture in progress once its queue is empty, and write its _changes file.

        Also writes the file of the last recapture if a crash stopped the run between the two.
        Never stops the run: a failure is only logged.
        """
        state = self.state
        if not state.rounds:
            return
        last = state.rounds[-1]
        if not last.get("completed_utc"):
            if state.queue:
                log.info("Recapture not finished: %d pages queued. Run again to carry on (--recapture not needed).",
                         len(state.queue))
                return
            last["completed_utc"] = utc_now().isoformat()
            try:
                state.save()
            except OSError as exc:
                log.error("Could not save state: %s", exc)
                return
        elif os.path.exists(long_path(self.cfg.dest / changes_name(last))):
            return
        write_changes(self.cfg.dest, state, last)

    def _summary(self) -> None:
        """Log what this run did and what is left."""
        state = self.state
        lines = [f"This run: {', '.join(f'{k}={v}' for k, v in sorted(self.counts.items())) or 'no pages processed'}",
                 f"Total: {len(state.captured)} captured, {len(state.queue)} queued, "
                 f"{len(state.failed)} failed, {len(state.skipped)} skipped."]
        # Nothing queued and failed pages left out on purpose: running again with the same options changes nothing.
        stuck = not state.queue and bool(state.failed) and not self.cfg.retry_failed
        if stuck:
            lines.append(f"{len(state.failed)} failed pages were not retried, because --no-retry-failed is set. "
                         f"Run again without it to retry them.")
        for line in lines:
            log.info(line)
        complete = not state.queue and not state.failed
        if complete:
            log.info("Capture complete.")
        RUN_SUMMARY.update(lines=lines, complete=complete, stuck=stuck)

    def write_session_record(self, tor_info: dict | None, folder: Path | None = None,
                             extra: dict | None = None) -> None:
        """Save a small JSON describing this run: when, from where, through which exit."""
        now = utc_now()
        record = {
            "mode": "capture",
            "started_utc": now.isoformat(),
            "start_url": self.scope.start_url,
            "scope": f"{self.scope.scheme}://{self.scope.netloc}{self.scope.prefix}",
            "proxy": self.cfg.proxy,
            "tor_check": tor_info,
            "browser": f"Chromium {self.session.browser.version}",
            "script": f"ransomware_leak_site_snapshot {__version__}",
            "operator_host": socket.gethostname(),
            "operator_user": os.environ.get("USERNAME") or os.environ.get("USER"),
            **(extra or {}),
        }
        write_new(folder or self.cfg.dest, f"_session_{now.strftime('%Y%m%dT%H%M%SZ')}.json",
                  json.dumps(record, ensure_ascii=False, indent=2).encode("utf-8"), now.strftime("%f"))


# --------------------------------------------------------------------------- #
# Selective download: inventory of what the capture saw
# --------------------------------------------------------------------------- #
def folder_ancestors(folder: str) -> list[str]:
    """"" plus every folder from the top down to `folder` itself, e.g. ["", "a/", "a/b/"]."""
    segments = [s for s in folder.split("/") if s]
    return [""] + ["/".join(segments[:i]) + "/" for i in range(1, len(segments) + 1)]


def record_prefix(meta: dict) -> str | None:
    """Start path of the capture that wrote a page record, worked out from the record itself."""
    if not meta.get("url"):
        return None
    page_url = normalize(str(meta["url"]))
    folder = str(meta.get("relative_path") or "")
    if not folder:
        return Scope(page_url).prefix
    path = urlsplit(page_url).path or "/"
    return path[:-len(folder)] if path.endswith(folder) else None


def file_rel_of(url: str, prefix: str) -> str | None:
    """Path of a listed file below the start path, independent of the host; None if it is not usable."""
    path = urlsplit(normalize(url)).path
    if not path.startswith(prefix):
        return None
    rel = path[len(prefix):]
    if not rel or rel.endswith("/") or any(unquote(s) in ("", ".", "..") for s in rel.split("/")):
        return None
    return rel


@dataclass
class RemoteFile:  # pylint: disable=too-many-instance-attributes
    """One file seen in a directory listing during the capture."""
    rel: str            # path below the start path, percent-encoded as in the URL
    name: str           # decoded file name
    ext: str            # lowercase extension with the dot, or ""
    folder: str         # remote folder below the start path: "" or "a/b/"
    local_dir: str      # capture folder for that remote folder, "/"-separated
    captured_utc: str
    link_text: str
    listed_size: str = ""          # size as the listing showed it
    size_bytes: int | None = None  # the same in bytes, None if the listing showed none
    listed_date: str = ""          # date as the listing showed it
    listed_date_iso: str = ""      # the same as YYYY-MM-DD[ HH:MM[:SS]], site time zone unknown


class Inventory:
    """Every folder and file the capture recorded, read from the __page.json files. Works offline."""

    def __init__(self):
        self.files: dict[str, RemoteFile] = {}
        self.folders: dict[str, str] = {}      # remote folder -> local folder
        self.pages: dict[str, tuple[str, dict]] = {}   # remote folder -> (local folder, latest page record)
        self.prefix: str | None = None         # start path of the most recent capture
        self.base_url: str | None = None       # start URL of the most recent capture
        self.records = 0

    @classmethod
    def load(cls, dest: Path, stats: dict | None = None) -> "Inventory":  # pylint: disable=too-many-locals
        """Read every page record under `dest`. Where a file was listed more than once, the latest wins."""
        inv = cls()
        latest = ""
        for local, name, meta in iter_page_records(dest, stats):
            prefix = record_prefix(meta)
            if prefix is None:
                log.warning("Skipped %s/%s (start path not recognised)", local or ".", name)
                continue
            inv.records += 1
            when = str(meta.get("captured_utc") or "")
            folder = str(meta.get("relative_path") or "")
            inv.folders.setdefault(folder, local)
            if folder not in inv.pages or when >= str(inv.pages[folder][1].get("captured_utc") or ""):
                inv.pages[folder] = (local, {**meta, "_prefix": prefix})
            if when >= latest:
                latest = when
                inv.prefix = prefix
                parts = urlsplit(normalize(str(meta["url"])))
                inv.base_url = urlunsplit((parts.scheme, parts.netloc, prefix, "", ""))
            for item in meta["files_listed_not_downloaded"]:
                if not isinstance(item, dict) or not item.get("url"):
                    continue
                rel = file_rel_of(str(item["url"]), prefix)
                if rel is None:
                    log.debug("Not downloadable (outside the start path): %s", item.get("url"))
                    continue
                old = inv.files.get(rel)
                if old and old.captured_utc > when:
                    continue
                name_ = unquote(rel.rsplit("/", 1)[-1])
                ext = os.path.splitext(name_)[1].lower()
                size_text, size, date_text, date_iso = item_listing(item, meta)
                inv.files[rel] = RemoteFile(
                    rel=rel, name=name_, ext=ext if 1 < len(ext) <= 12 else "",
                    folder=rel.rsplit("/", 1)[0] + "/" if "/" in rel else "",
                    local_dir="", captured_utc=when, link_text=str(item.get("link_text") or ""),
                    listed_size=size_text, size_bytes=size, listed_date=date_text, listed_date_iso=date_iso)
        for item in inv.files.values():
            item.local_dir = inv.local_folder(item.folder)
        return inv

    def local_folder(self, folder: str) -> str:
        """Capture folder for a remote folder; derived from its nearest captured parent if it was never captured."""
        if folder in self.folders:
            return self.folders[folder]
        segments = [s for s in folder.split("/") if s]
        if not segments:
            return ""
        parent = self.local_folder("/".join(segments[:-1]) + "/" if len(segments) > 1 else "")
        name = safe_name(unquote(segments[-1]))
        return f"{parent}/{name}" if parent else name

    def sizes_by(self, keys) -> dict[str, list[int]]:
        """[files, how many of them show a size, their total bytes] for every key that keys(file) yields.

        keys returns one key (e.g. the extension) or a list of them (e.g. every folder above the file).
        """
        totals: dict[str, list[int]] = {}
        for item in self.files.values():
            found = keys(item)
            for key in found if isinstance(found, list) else [found]:
                entry = totals.setdefault(key, [0, 0, 0])
                entry[0] += 1
                if item.size_bytes is not None:
                    entry[1] += 1
                    entry[2] += item.size_bytes
        return totals

    def sizes_below(self) -> dict[str, list[int]]:
        """For every folder: [files below it, how many of them show a size, their total bytes]."""
        return self.sizes_by(lambda item: folder_ancestors(item.folder))

    def all_folders(self) -> set[str]:
        """Every remote folder: captured ones plus every parent of a listed file."""
        found = set(self.folders) | {""}
        for item in self.files.values():
            found.update(folder_ancestors(item.folder))
        return found


def load_group(path: Path) -> list[str]:
    """File paths from a saved group: JSON with a "files" list, or one path per line."""
    with open(long_path(path), "r", encoding="utf-8-sig") as handle:
        text = handle.read()
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        files = data.get("files", []) if isinstance(data, dict) else data
        if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
            raise ValueError(f"{path} does not hold a list of file paths")
        return files
    return [line.strip() for line in text.splitlines() if line.strip()]


def save_group(dest: Path, name: str, rels: list[str]) -> Path:
    """Write a group of file paths to _selections/<name>.json in the output folder."""
    folder = dest / SELECTIONS_DIR
    os.makedirs(long_path(folder), exist_ok=True)
    ensure_inside(dest, folder)
    path = folder / (safe_name(name) + ".json")
    write_json_atomic(path, {"name": name, "created_utc": utc_now().isoformat(),
                             "count": len(rels), "files": sorted(rels)})
    return path


# --------------------------------------------------------------------------- #
# Selective download: state and engine
# --------------------------------------------------------------------------- #
@dataclass
class DownloadRequest:
    """What to download, from where, and how to lay it out."""
    url: str                 # the site's start URL as it is now (the "master" link)
    layout: str              # "tree" or "flat"
    root: Path               # download root
    rels: list[str]          # files, as paths below the start path
    redownload: bool = False


class DownloadState:
    """What has been downloaded into one download root, and what is still pending."""

    def __init__(self, root: Path):
        self.path = root / DOWNLOAD_STATE
        self.done: dict[str, dict[str, dict]] = {layout: {} for layout in LAYOUTS}
        self.claims: dict[str, str] = {}       # local path (lowercase) -> file that owns it
        self.pending: dict = {"layout": None, "files": []}

    @classmethod
    def load(cls, root: Path) -> "DownloadState":
        """Read the state of a download root, or start empty. Raises StateError if it is unusable."""
        state = cls(root)
        data = read_state_file(state.path)
        if data is None:
            return state
        try:
            done = data.get("done", {})
            if not isinstance(done, dict):
                raise ValueError("'done' is not a map")
            for layout in LAYOUTS:
                state.done[layout] = _dict_of_dicts(done.get(layout, {}), f"done/{layout}")
            claims = data.get("claims", {})
            if not isinstance(claims, dict) or not all(isinstance(v, str) for v in claims.values()):
                raise ValueError("'claims' is not a map of paths")
            state.claims = claims
            pending = data.get("pending", state.pending)
            if not isinstance(pending, dict) or not isinstance(pending.get("files", []), list):
                raise ValueError("'pending' does not hold a list of files")
            state.pending = pending
        except ValueError as exc:
            raise StateError(state.path, str(exc)) from None
        return state

    def done_any(self) -> set[str]:
        """Files downloaded in any layout."""
        return set().union(*(set(d) for d in self.done.values()))

    def save(self) -> None:
        """Write the state atomically."""
        write_json_atomic(self.path, {"script_version": __version__, "updated_utc": utc_now().isoformat(),
                                      "done": self.done, "claims": self.claims, "pending": self.pending})


def _tree_key(rel: str, is_file: bool) -> list[tuple[int, str]]:
    """Sort key that puts every folder before its content, its files before its subfolders."""
    segments = [unquote(x).lower() for x in rel.split("/") if x]
    if is_file:
        return [(1, x) for x in segments[:-1]] + [(0, segments[-1])]
    return [(1, x) for x in segments]


def _tree_parent(rel: str) -> str:
    """Remote folder holding `rel` ("" for the top), or None for the start folder itself."""
    segments = [x for x in rel.split("/") if x]
    return "/".join(segments[:-1]) + "/" if len(segments) > 1 else ""


def write_tree(dest: Path, download_root: Path | None = None, inventory: "Inventory | None" = None,
               report: bool = False) -> None:
    """Rebuild _tree.csv: one row per folder and per file, with capture and download status.

    Always rebuilt from scratch from the page records, the capture state and the
    download state, so it is aligned with them whatever happened before (no file,
    an old version, a crash). Never stops the run: a failure is only logged.
    With report=True, _report.xml is rebuilt too, from the same data.
    """
    log.info("Updating %s ...", TREE_FILE)
    started = time.monotonic()
    try:
        line, stats, data = _write_tree(dest, download_root or dest / DOWNLOAD_DIR, inventory)
    except Exception as exc:  # pylint: disable=broad-exception-caught  # a side table must not stop the run
        log.warning("Could not write %s (%s). If it is open in Excel, close it: it is rebuilt at the next "
                    "start or end of a run.", TREE_FILE, exc)
        try:
            os.remove(long_path(dest / (TREE_FILE + ".tmp")))
        except OSError:
            pass
        return
    if line:
        RUN_SUMMARY["tree"] = line
        log.info("%s (%.1f s%s)", line, time.monotonic() - started,
                 f"; page records: {stats['read']} read from disk, {stats['cached']} from cache" if stats else "")
    if report and data:
        write_report(dest, data)


def file_status(inv: "Inventory", item: RemoteFile) -> tuple[str, str]:
    """("listed", "") or, for a file the latest capture of its folder no longer lists, ("unlisted", why)."""
    page = inv.pages.get(item.folder)
    latest = str(page[1].get("captured_utc") or "") if page else ""
    if latest > item.captured_utc:
        return "unlisted", f"not in the latest listing of its folder ({latest}); last listed {item.captured_utc}"
    return "listed", ""


def _write_tree(dest: Path, download_root: Path,  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
                inventory: "Inventory | None") -> tuple[str | None, dict, dict | None]:
    """Body of write_tree(). Returns the summary line (None if there is nothing to write yet), the
    page-record read counts (empty when the inventory was passed in) and the data the report needs."""
    stats: dict = {}
    inv = inventory or Inventory.load(dest, stats)
    state_path = dest / STATE_FILE
    state = State.load(state_path) if os.path.exists(long_path(state_path)) else None
    if not inv.pages and not state:
        return None, stats, None
    base_url = (state.origin.get("base_url") if state else None) or inv.base_url
    scope = Scope(base_url) if base_url else None
    dstate = DownloadState.load(download_root) if os.path.isdir(long_path(download_root)) else None
    pending = set(dstate.pending.get("files", [])) if dstate else set()

    folders: dict[str, dict] = {}

    def folder(rel: str) -> dict:
        if rel not in folders:
            folders[rel] = {"status": "", "reason": "",
                            "url": scope.absolute(rel) if scope else ""}
        return folders[rel]

    # Folders seen in page records: captured, plus the subfolders they link to.
    for rel, (local, meta) in inv.pages.items():
        row = folder(rel)
        saved = meta.get("saved_files") or {}
        row.update(status="captured", reason="", url=str(meta.get("url") or row["url"]), local_folder=local,
                   http_status=meta.get("http_status", ""), captured_utc=meta.get("captured_utc", ""),
                   subfolder_count=len(meta.get("subfolders") or []),
                   file_count=len(meta.get("files_listed_not_downloaded") or []),
                   screenshot="/".join(x for x in (local, (saved.get("screenshot") or {}).get("name", "")) if x),
                   screenshot_sha256=(saved.get("screenshot") or {}).get("sha256", ""),
                   html_sha256=(saved.get("html") or {}).get("sha256", ""))
        prefix = meta["_prefix"]
        for sub in meta.get("subfolders") or []:
            path = urlsplit(normalize(str(sub))).path
            if path.startswith(prefix) and path != prefix:
                sub_row = folder(path[len(prefix):])
                if not sub_row["status"]:
                    sub_row.update(status="not_followed", url=str(sub),
                                   reason="linked from a captured page, never queued (e.g. past --max-depth)")

    # Capture state: what was queued, failed or skipped, and pages captured as an alias of another.
    if state:
        for rel in state.queue:
            folder(rel).update(status="queued", reason="waiting in the queue for the next run")
        for rel, entry in state.failed.items():
            folder(rel).update(status="failed", url=entry.get("url") or folder(rel)["url"],
                               reason=f"{entry.get('reason', '')} (failed runs: {entry.get('failed_runs', 1)}; "
                                      f"retried at the next run)", captured_utc=entry.get("timestamp_utc", ""))
        for rel, entry in state.skipped.items():
            folder(rel).update(status=entry.get("outcome", "skipped"), url=entry.get("url") or folder(rel)["url"],
                               reason=entry.get("reason", ""), captured_utc=entry.get("timestamp_utc", ""))
        for rel, entry in state.captured.items():
            row = folder(rel)
            if entry.get("alias_of") is not None:
                row.update(status="alias", reason=f"same page as /{unquote(entry['alias_of'])}",
                           url=entry.get("url") or row["url"], local_folder="/".join(entry.get("local_dir") or []))
            elif row["status"] != "captured" and rel not in state.failed and rel not in state.skipped:
                row.update(status="captured", url=entry.get("url") or row["url"],
                           local_folder="/".join(entry.get("local_dir") or []),
                           captured_utc=entry.get("timestamp_utc", ""), reason="page record not found")

    # Every parent of a known folder or file exists too, even if nothing else says so.
    for rel in list(folders) + [item.folder for item in inv.files.values()]:
        for parent in folder_ancestors(rel):
            row = folder(parent)
            if not row["status"]:
                row.update(status="implied", reason="known only as the parent of a listed folder or file")

    downloaded: dict[str, list[tuple[str, dict]]] = {}
    if dstate:
        for layout in LAYOUTS:
            for rel, info in dstate.done[layout].items():
                downloaded.setdefault(rel, []).append((layout, info))

    below = inv.sizes_below()
    rows: list[tuple[list, list]] = []
    for rel, row in folders.items():
        segments = [x for x in rel.split("/") if x]
        n_files, n_sized, n_bytes = below.get(rel, [0, 0, 0])
        rows.append((_tree_key(rel, False), [
            "folder", "/" + unquote(rel), ("/" + unquote(_tree_parent(rel))) if segments else "",
            unquote(segments[-1]) if segments else "(start folder)", len(segments),
            row["status"], row["reason"], row["url"], row.get("local_folder", inv.local_folder(rel)),
            row.get("http_status", ""), row.get("captured_utc", ""), row.get("subfolder_count", ""),
            row.get("file_count", ""), row.get("screenshot", ""), row.get("screenshot_sha256", ""),
            row.get("html_sha256", ""), "", "", "", "", "",
            human_size(n_bytes) if n_sized else "", n_bytes if n_sized else "", "", "", n_files, n_sized]))
    for rel, item in inv.files.items():
        done = downloaded.get(rel, [])
        info = done[0][1] if done else {}
        status = "downloaded (" + "+".join(layout for layout, _ in done) + ")" if done else (
            "pending" if rel in pending else "")
        url = scope.absolute(rel) if scope else ""
        listed, reason = file_status(inv, item)
        rows.append((_tree_key(rel, True), [
            "file", "/" + unquote(rel), "/" + unquote(item.folder), item.name, len(rel.split("/")),
            listed, reason, url, item.local_dir, "", item.captured_utc, "", "", "", "", "",
            status, info.get("local_path", ""), info.get("size", ""), info.get("sha256", ""),
            info.get("timestamp_utc", ""), item.listed_size, "" if item.size_bytes is None else item.size_bytes,
            item.listed_date, item.listed_date_iso, "", ""]))
    rows.sort(key=lambda pair: pair[0])

    target = long_path(dest / TREE_FILE)
    tmp = target + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle, delimiter=";")
        writer.writerow(TREE_HEADER)
        writer.writerows(csv_rows(row for _key, row in rows))
        handle.flush()
        os.fsync(handle.fileno())
    replace_with_retry(tmp, target, attempts=3)   # short: a lock here is usually Excel, which will not let go

    by_status: dict[str, int] = {}
    for row in folders.values():
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
    n_down = sum(1 for rel in inv.files if rel in downloaded)
    data = {"inv": inv, "state": state, "dstate": dstate, "download_root": download_root, "scope": scope,
            "folders": folders, "downloaded": downloaded, "pending": pending, "below": below}
    _n, n_sized, n_bytes = below.get("", [0, 0, 0])
    return (f"{TREE_FILE}: {len(folders)} folders ("
            + ", ".join(f"{k} {v}" for k, v in sorted(by_status.items(), key=lambda kv: -kv[1]))
            + f"), {len(inv.files)} files ({n_down} downloaded)"
            + (f", {human_size(n_bytes)} listed ({n_sized} of {len(inv.files)} files show a size)" if n_sized else "")
            + "."), stats, data


# --------------------------------------------------------------------------- #
# Recapture: what changed since the last capture
# --------------------------------------------------------------------------- #
CHANGES_HEADER = ["change", "path", "folder", "name", "listed_size", "size_bytes", "listed_date", "listed_date_iso",
                  "previous_listed_size", "previous_size_bytes", "previous_listed_date", "seen_before_utc",
                  "seen_now_utc", "note"]


def changes_name(rnd: dict) -> str:
    """File name of the changes found by one recapture: _changes_<its start, UTC>.csv."""
    start = dt.datetime.fromisoformat(rnd["started_utc"]).astimezone(dt.timezone.utc)
    return f"_changes_{start.strftime('%Y%m%dT%H%M%SZ')}.csv"


def _listed_files(meta: dict) -> dict[str, list]:
    """{file path below the start path: item_listing()} for every file one page record lists."""
    prefix = record_prefix(meta)
    found: dict[str, list] = {}
    for item in meta.get("files_listed_not_downloaded") or []:
        if isinstance(item, dict) and item.get("url") and prefix:
            rel = file_rel_of(str(item["url"]), prefix)
            if rel is not None:
                found[rel] = item_listing(item, meta)
    return found


def _not_seen_reason(state: State, folder: str, start: str, now: dict[str, dict]) -> str:
    """Why a folder captured before has no page record from the recapture that started at `start`."""
    for table in (state.failed, state.skipped):
        entry = table.get(folder)
        if entry and str(entry.get("timestamp_utc") or "") >= start:
            return f"{entry.get('outcome', 'failed')} in this recapture: {entry.get('reason', '')}"
    if not folder:
        return "the start page was not captured in this recapture"
    parent = _tree_parent(folder)
    if parent not in now:
        return "its parent folder was not seen in this recapture either"
    prefix = record_prefix(now[parent]) or ""
    linked = {urlsplit(normalize(str(sub))).path for sub in now[parent].get("subfolders") or []}
    if prefix + folder not in linked:
        return "no longer linked from its parent folder"
    return "linked from its parent folder but not visited (e.g. past --max-depth)"


def round_changes(dest: Path, state: State, start: str) -> tuple[list[list], dict]:  # pylint: disable=too-many-locals
    """Rows of the changes file and their counts, for the recapture that started at `start`.

    For every folder, its latest page record from before the recapture is compared with its
    latest record from the recapture: folders added or not seen again, files added, removed
    or listed with another size or date. Files of a folder not seen again are "file_not_seen":
    whether they are gone cannot be told.
    """
    before: dict[str, dict] = {}
    now: dict[str, dict] = {}
    for _local, _name, meta in iter_page_records(dest):
        if record_prefix(meta) is None:
            continue
        when = str(meta.get("captured_utc") or "")
        side = now if when >= start else before
        folder = str(meta.get("relative_path") or "")
        if folder not in side or when > str(side[folder].get("captured_utc") or ""):
            side[folder] = meta
    counts = dict.fromkeys(("folder_added", "folder_not_seen", "file_added", "file_removed", "file_changed",
                            "file_not_seen", "bytes_added", "bytes_removed"), 0)
    counts["since"] = max((str(m.get("captured_utc") or "") for m in before.values()), default="")
    rows: list[list] = []
    for folder in sorted(before.keys() | now.keys(), key=lambda r: _tree_key(r, False)):
        old, new = before.get(folder), now.get(folder)
        seen = [str(m.get("captured_utc") or "") if m else "" for m in (old, new)]
        if old is None or new is None:
            change = "folder_added" if old is None else "folder_not_seen"
            counts[change] += 1
            rows.append([change, "/" + unquote(folder), "/" + unquote(_tree_parent(folder)) if folder else "",
                         unquote(folder.rstrip("/").rsplit("/", 1)[-1]) if folder else "(start folder)",
                         "", "", "", "", "", "", "", *seen,
                         _not_seen_reason(state, folder, start, now) if new is None else ""])
        old_files = _listed_files(old) if old else {}
        new_files = _listed_files(new) if new else {}
        for rel in sorted(old_files.keys() | new_files.keys(), key=lambda r: _tree_key(r, True)):
            prev, cur = old_files.get(rel), new_files.get(rel)
            if prev and cur:
                if not ((prev[1] is not None and cur[1] is not None and prev[1] != cur[1])
                        or (prev[2] and cur[2] and prev[2] != cur[2])):
                    continue
                change = "file_changed"
            elif cur:
                change = "file_added"
                counts["bytes_added"] += cur[1] or 0
            else:
                change = "file_removed" if new else "file_not_seen"
                counts["bytes_removed"] += (prev[1] or 0) if new else 0
            counts[change] += 1
            cur, prev = cur or ["", None, "", ""], prev or ["", None, "", ""]
            rows.append([change, "/" + unquote(rel), "/" + unquote(_tree_parent(rel)), unquote(rel.rsplit("/", 1)[-1]),
                         cur[0], "" if cur[1] is None else cur[1], cur[2], cur[3],
                         prev[0], "" if prev[1] is None else prev[1], prev[2], *seen,
                         "folder not seen in this recapture" if change == "file_not_seen" else ""])
    return rows, counts


def write_changes(dest: Path, state: State, rnd: dict) -> None:
    """Write _changes_<start>.csv for a finished recapture and log what it found. Never stops the run."""
    name = changes_name(rnd)
    target = long_path(dest / name)
    try:
        rows, counts = round_changes(dest, state, rnd["started_utc"])
        tmp = target + ".tmp"
        with open(tmp, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle, delimiter=";")
            writer.writerow(CHANGES_HEADER)
            writer.writerows(csv_rows(rows))
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(tmp, target, attempts=3)
    except Exception as exc:  # pylint: disable=broad-exception-caught  # a side file must not stop the run
        log.warning("Could not write %s (%s). It is written at the end of the next run.", name, exc)
        try:
            os.remove(target + ".tmp")
        except OSError:
            pass
        return
    line = (f"{name}: since the previous capture (last page {counts['since'] or 'unknown'}): "
            f"{counts['folder_added']} folders added, {counts['folder_not_seen']} not seen again; "
            f"{counts['file_added']} files added"
            + (f" ({human_size(counts['bytes_added'])} listed)" if counts["bytes_added"] else "")
            + f", {counts['file_removed']} removed"
            + (f" ({human_size(counts['bytes_removed'])} listed)" if counts["bytes_removed"] else "")
            + f", {counts['file_changed']} listed with another size or date"
            + (f", {counts['file_not_seen']} in folders not seen again" if counts["file_not_seen"] else "") + ".")
    RUN_SUMMARY["changes"] = line
    log.info("Recapture finished. %s", line)


# --------------------------------------------------------------------------- #
# Leftovers of interrupted runs, and the XML report
# --------------------------------------------------------------------------- #
PAGE_RECORD_RE = re.compile(r"^__page(_\d{8}T\d{6}Z(_\d+)?)?\.json$")
PAGE_FILE_RE = re.compile(r"^__page(_dom)?(_\d{8}T\d{6}Z(_\d+)?)?\.(png|html)$")
# Characters XML 1.0 does not allow, even escaped. A site can put them in titles and names.
_XML_INVALID_RE = re.compile(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _walk(base: Path, stop_at_download_roots: bool):
    """Yield (folder below `base` as "a/b", file names in it) for every folder, links and junctions skipped.

    With stop_at_download_roots, a folder holding a download state or manifest
    is yielded with None instead of its files, and not entered.
    """
    top = long_path(base)
    stack = [""]
    while stack:
        local = stack.pop()
        folder = os.path.join(top, *local.split("/")) if local else top
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as exc:
            log.warning("Could not list %s (%s)", local or ".", exc)
            continue
        if stop_at_download_roots and {DOWNLOAD_STATE, DOWNLOAD_MANIFEST} & {e.name for e in entries}:
            yield local, None
            continue
        files = []
        for entry in entries:
            if is_link(entry):
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(f"{local}/{entry.name}" if local else entry.name)
            else:
                files.append(entry.name)
        yield local, files


def _shown(dest: Path, path: Path) -> str:
    """`path` relative to the output folder with "/" separators, or absolute if it lies elsewhere."""
    try:
        return Path(os.path.abspath(path)).relative_to(os.path.abspath(dest)).as_posix()
    except ValueError:
        return str(path)


def find_leftovers(dest: Path, download_root: Path) -> list[dict]:
    """Files left behind by interrupted runs. Only listed: nothing is deleted or renamed.

    In capture folders: .part and .tmp files of the tool, page files that no
    __page.json names (the save stopped before the record was written) and
    page records that cannot be read. In download folders: .part files and
    files the download state does not know (the run stopped before saving it).
    """
    referenced: dict[str, set[str]] = {}
    readable: set[tuple[str, str]] = set()
    for local, name, meta in iter_page_records(dest):
        readable.add((local, name))
        for saved in (meta.get("saved_files") or {}).values():
            if isinstance(saved, dict) and saved.get("name"):
                referenced.setdefault(local, set()).add(str(saved["name"]))
    items: list[dict] = []
    roots: list[Path] = []
    for local, files in _walk(dest, stop_at_download_roots=True):
        if files is None:
            roots.append(dest.joinpath(*local.split("/")) if local else dest)
            continue
        for name in files:
            reason = None
            if name.startswith("__page") and name.endswith(".part"):
                reason = "left over by an interrupted write"
            elif name.startswith("_") and name.endswith(".tmp"):
                reason = "left over by an interrupted write"
            elif PAGE_FILE_RE.match(name) and name not in referenced.get(local, set()):
                reason = "page file not named by any __page.json (the save stopped before its record was written)"
            elif PAGE_RECORD_RE.match(name) and (local, name) not in readable:
                reason = "page record that cannot be read"
            if reason:
                items.append({"path": f"{local}/{name}" if local else name, "reason": reason})
    if os.path.isdir(long_path(download_root)) and not any(
            os.path.abspath(r) == os.path.abspath(download_root) for r in roots):
        roots.append(download_root)
    for root in roots:
        items += _download_leftovers(dest, root)
    return items


def _download_leftovers(dest: Path, root: Path) -> list[dict]:
    """find_leftovers() for one download root."""
    try:
        dstate = DownloadState.load(root)
    except StateError:
        return [{"path": _shown(dest, root / DOWNLOAD_STATE), "reason": "download state that cannot be read"}]
    done = {str(info.get("local_path")) for layout in LAYOUTS for info in dstate.done[layout].values()}
    items = []
    try:
        for entry in os.scandir(long_path(root)):
            if entry.name.startswith("_") and entry.name.endswith(".tmp"):
                items.append({"path": _shown(dest, root / entry.name), "reason": "left over by an interrupted write"})
    except OSError:
        pass
    for name in sorted(incoming_names(root / INCOMING_DIR)):
        items.append({"path": _shown(dest, root / INCOMING_DIR / name),
                      "reason": "unfinished transfer of an interrupted download (deleted at the next download run)"})
    for layout in LAYOUTS:
        base = root / layout
        if not os.path.isdir(long_path(base)):
            continue
        for local, files in _walk(base, stop_at_download_roots=False):
            for name in files or []:
                rel = "/".join(x for x in (layout, local, name) if x)
                if rel in done:
                    continue
                reason = ("left over by an interrupted download" if name.endswith(".part") else
                          "in the download folder but not in _download_state.json (the run stopped before saving it)")
                items.append({"path": _shown(dest, root / rel), "reason": reason})
    return items


def log_leftovers(dest: Path) -> None:
    """Log what interrupted runs left behind. Never stops the run."""
    try:
        items = find_leftovers(dest, dest / DOWNLOAD_DIR)
    except Exception as exc:  # pylint: disable=broad-exception-caught  # a check must not stop the run
        log.debug("Could not look for leftovers of interrupted runs: %s", exc)
        return
    if not items:
        return
    log.warning("%d files left by interrupted runs; left untouched and listed in %s:", len(items), REPORT_FILE)
    for item in items[:10]:
        log.warning("  %s (%s)", item["path"], item["reason"])
    if len(items) > 10:
        log.warning("  ... and %d more", len(items) - 10)


def _xml(parent, tag: str, **attrs) -> ET.Element:
    """Child element with the given attributes; empty ones left out, invalid XML characters removed."""
    element = ET.SubElement(parent, tag)
    for key, value in attrs.items():
        if value is None or value == "":
            continue
        element.set(key, _XML_INVALID_RE.sub("", str(value)))
    return element


class HashProgress:  # pylint: disable=too-few-public-methods
    """Files and bytes re-hashed for _report.xml so far; logs how far it is every 10 seconds."""

    def __init__(self, paths: list[Path]):
        self.files_total, self.bytes_total = len(paths), 0
        for path in paths:      # sizes only, nothing is read: a quick look, so the log can say how much is left
            try:
                self.bytes_total += os.stat(long_path(path), follow_symlinks=False).st_size
            except OSError:
                pass
        self.files = self.bytes = 0
        self.last = time.monotonic()

    def add(self, size: int) -> None:
        """Count bytes just read, and log every 10 seconds."""
        self.bytes += size
        if time.monotonic() - self.last >= 10:
            self.last = time.monotonic()
            log.info("  re-hashing: %d of %d files, %s of %s", self.files, self.files_total,
                     human_size(self.bytes), human_size(self.bytes_total))


def check_file(path: Path, recorded: str | None, progress: HashProgress | None = None) -> dict:
    """Integrity of one saved file against the SHA-256 recorded when it was saved.

    integrity is verified, modified, missing, unrecorded (no hash was recorded)
    or link (a link or junction, not followed).
    """
    full = long_path(path)
    if progress:
        progress.files += 1
    if os.path.islink(full):
        return {"integrity": "link"}
    if not os.path.isfile(full):
        return {"integrity": "missing"}
    size, digest = file_sha256(full, progress.add if progress else None)
    if not recorded:
        verdict = "unrecorded"
    else:
        verdict = "verified" if digest == recorded else "modified"
    return {"size": size, "sha256_now": digest, "integrity": verdict}


def tree_at_end(dest: Path, rehash: bool, download_root: Path | None = None,
                inventory: "Inventory | None" = None) -> None:
    """End of a capture or download run: _tree.csv always, _report.xml (which re-hashes every saved
    file) only if the user asked for it at the start of the run."""
    write_tree(dest, download_root, inventory, report=rehash)
    if not rehash:
        report_skipped()


def report_skipped() -> None:
    """Say that _report.xml was left as it was, and how to rebuild it."""
    line = (f"{REPORT_FILE} not rebuilt and nothing re-hashed, as chosen at the start of this run. Rebuild it "
            f"offline at any time with --report (menu: Report).")
    RUN_SUMMARY["report"] = line
    log.info("%s", line)


def write_report(dest: Path, data: dict) -> None:
    """Rebuild _report.xml from the data write_tree() gathered. Never stops the run."""
    log.info("Updating %s (re-hashing every saved file) ...", REPORT_FILE)
    started = time.monotonic()
    try:
        line, problems = _write_report(dest, data)
    except Exception as exc:  # pylint: disable=broad-exception-caught  # a side file must not stop the run
        log.warning("Could not write %s (%s). Rebuild it with --report.", REPORT_FILE, exc)
        try:
            os.remove(long_path(dest / (REPORT_FILE + ".tmp")))
        except OSError:
            pass
        return
    RUN_SUMMARY["report"] = line
    (log.warning if problems else log.info)("%s (%.1f s)", line, time.monotonic() - started)


def _session_records(folder: Path) -> list[tuple[str, dict]]:
    """(file name, content) of every _session_*.json directly in `folder`."""
    found = []
    try:
        names = sorted(e.name for e in os.scandir(long_path(folder))
                       if e.name.startswith("_session_") and e.name.endswith(".json") and e.is_file())
    except OSError:
        return found
    for name in names:
        try:
            with open(long_path(folder / name), "r", encoding="utf-8") as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            record = None
        found.append((name, record if isinstance(record, dict) else {}))
    return found


def _files_to_hash(dest: Path, records: dict, inv: Inventory, downloaded: dict, download_root: Path) -> list[Path]:
    """Every file _write_report() re-hashes, in no particular order: the same choice as its loops make."""
    paths = []
    for entries in records.values():
        for local, _name, meta in entries:
            for saved in (meta.get("saved_files") or {}).values():
                if isinstance(saved, dict) and valid_segment(str(saved.get("name") or "")):
                    paths.append(dest.joinpath(*[s for s in local.split("/") if s], str(saved["name"])))
    for rel in inv.files:
        for _layout, info in downloaded.get(rel, []):
            local_path = str(info.get("local_path") or "")
            if all(valid_segment(s) for s in local_path.split("/")):
                paths.append(download_root.joinpath(*local_path.split("/")))
    return paths


def _write_report(dest: Path, data: dict) -> tuple[str, bool]:  # pylint: disable=too-many-locals,too-many-statements
    """Body of write_report(). Returns the summary line and whether any check failed."""
    inv: Inventory = data["inv"]
    download_root: Path = data["download_root"]
    dstate: DownloadState | None = data["dstate"]
    folders: dict = data["folders"]
    tally = {"verified": 0, "modified": 0, "missing": 0, "unrecorded": 0, "link": 0, "invalid_path": 0}

    report = ET.Element("capture_report", schema_version="1", generated_utc=utc_now().isoformat(),
                        tool=f"ransomware_leak_site_snapshot {__version__}")
    scope = data["scope"]
    _xml(report, "capture", output_folder=os.path.abspath(dest),
         start_url=scope.start_url if scope else "",
         scope=f"{scope.scheme}://{scope.netloc}{scope.prefix}" if scope else "",
         download_folder=_shown(dest, download_root) if dstate else "")

    sessions = _xml(report, "sessions")
    for folder in dict.fromkeys([dest, download_root]):
        for name, record in _session_records(folder):
            tor = record.get("tor_check") if isinstance(record.get("tor_check"), dict) else {}
            _xml(sessions, "session", file=_shown(dest, folder / name), mode=record.get("mode"),
                 started_utc=record.get("started_utc"), start_url=record.get("start_url"),
                 tor_verified=str(tor.get("verified", "")).lower() if tor else "not checked",
                 exit_ip=tor.get("IP"), browser=record.get("browser"), script=record.get("script"),
                 operator_host=record.get("operator_host"), operator_user=record.get("operator_user"),
                 layout=record.get("layout"), files_requested=record.get("files_requested"))

    summary = _xml(report, "summary")
    by_ext_el = _xml(report, "by_extension")
    below: dict = data.get("below") or {}

    # Every page record, grouped under its remote folder: the hashes written at capture time
    # compared with the files as they are now.
    records: dict[str, list[tuple[str, str, dict]]] = {}
    for local, name, meta in iter_page_records(dest):
        records.setdefault(str(meta.get("relative_path") or ""), []).append((local, name, meta))
    downloaded: dict = data["downloaded"]
    progress = HashProgress(_files_to_hash(dest, records, inv, downloaded, download_root))
    folders_el = _xml(report, "folders")
    for rel in sorted(folders, key=lambda r: _tree_key(r, False)):
        row = folders[rel]
        folder_el = _xml(folders_el, "folder", path="/" + unquote(rel), status=row["status"], reason=row["reason"],
                         url=row["url"], local_folder=row.get("local_folder", ""),
                         http_status=row.get("http_status", ""), captured_utc=row.get("captured_utc", ""),
                         subfolders=row.get("subfolder_count", ""), files=row.get("file_count", ""),
                         files_below=below.get(rel, [0])[0],
                         bytes_below=below[rel][2] if below.get(rel, [0, 0])[1] else "")
        for local, name, meta in sorted(records.get(rel, []), key=lambda r: str(r[2].get("captured_utc") or "")):
            local_path = dest.joinpath(*[s for s in local.split("/") if s])
            record_el = _xml(folder_el, "record", file="/".join(x for x in (local, name) if x),
                             captured_utc=meta.get("captured_utc"), url=meta.get("url"),
                             http_status=meta.get("http_status"))
            for role, saved in sorted((meta.get("saved_files") or {}).items()):
                if not isinstance(saved, dict):
                    continue
                file_name = str(saved.get("name") or "")
                attrs = {"role": role, "path": "/".join(x for x in (local, file_name) if x),
                         "sha256_recorded": saved.get("sha256"), "note": saved.get("note")}
                if not valid_segment(file_name):
                    attrs["integrity"] = "invalid_path"
                else:
                    attrs.update(check_file(local_path / file_name, saved.get("sha256"), progress))
                tally[attrs["integrity"]] += 1
                _xml(record_el, "artifact", **attrs)

    # Every file the listings showed, with the downloads made of it.
    files_el = _xml(report, "files")
    for rel in sorted(inv.files, key=lambda r: _tree_key(r, True)):
        item = inv.files[rel]
        file_el = _xml(files_el, "file", path="/" + unquote(rel), folder="/" + unquote(item.folder),
                       name=item.name, ext=item.ext, status=file_status(inv, item)[0], listed_utc=item.captured_utc,
                       listed_size=item.listed_size, size_bytes=item.size_bytes,
                       listed_date=item.listed_date, listed_date_iso=item.listed_date_iso,
                       url=scope.absolute(rel) if scope else "",
                       download="pending" if rel in data["pending"] and rel not in downloaded else "")
        for layout, info in downloaded.get(rel, []):
            local_path = str(info.get("local_path") or "")
            attrs = {"layout": layout, "path": _shown(dest, download_root / local_path),
                     "sha256_recorded": info.get("sha256"), "downloaded_utc": info.get("timestamp_utc")}
            if not all(valid_segment(s) for s in local_path.split("/")):
                attrs["integrity"] = "invalid_path"
            else:
                attrs.update(check_file(download_root.joinpath(*local_path.split("/")), info.get("sha256"), progress))
            tally[attrs["integrity"]] += 1
            _xml(file_el, "download", **attrs)

    leftovers = find_leftovers(dest, download_root)
    incomplete_el = _xml(report, "incomplete")
    for item in leftovers:
        _xml(incomplete_el, "item", path=item["path"], reason=item["reason"])

    by_ext = inv.sizes_by(lambda item: item.ext)
    for ext, (n_files, n_sized, n_bytes) in sorted(by_ext.items(), key=lambda kv: (-kv[1][2], -kv[1][0], kv[0])):
        _xml(by_ext_el, "ext", name=ext or "(none)", files=n_files, files_with_size=n_sized,
             bytes=n_bytes if n_sized else "", size=human_size(n_bytes) if n_sized else "")

    by_status: dict[str, int] = {}
    for row in folders.values():
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
    all_files, all_sized, all_bytes = below.get("", [len(inv.files), 0, 0])
    for key, value in [("folders", len(folders)), *sorted(by_status.items()),
                       ("files_listed", all_files), ("files_with_size", all_sized),
                       ("listed_bytes", all_bytes), ("listed_size", human_size(all_bytes)),
                       ("files_downloaded", sum(1 for rel in inv.files if rel in downloaded)),
                       *((f"artifacts_{k}", v) for k, v in tally.items()),
                       ("incomplete", len(leftovers))]:
        summary.set(re.sub(r"[^a-z0-9_]", "_", key.lower()) or "unknown", str(value))

    ET.indent(report, space=" ")
    target = long_path(dest / REPORT_FILE)
    tmp = target + ".tmp"
    with open(tmp, "wb") as handle:
        ET.ElementTree(report).write(handle, encoding="utf-8", xml_declaration=True)
        handle.write(b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    replace_with_retry(tmp, target, attempts=3)

    problems = sum(tally[k] for k in ("modified", "missing", "link", "invalid_path")) + len(leftovers)
    line = (f"{REPORT_FILE}: {tally['verified']} files verified, {tally['modified']} modified, "
            f"{tally['missing']} missing, {len(leftovers)} incomplete"
            + (f", {tally['unrecorded']} without a recorded hash" if tally["unrecorded"] else "")
            + (f", {tally['link'] + tally['invalid_path']} not checked (link or invalid path)"
               if tally["link"] + tally["invalid_path"] else "") + ".")
    return line, bool(problems)


def inline_problem(headers: dict, body: bytes, item: RemoteFile) -> str | None:
    """Why the body of a file shown in the tab is not the file, or None if nothing says so.

    A browser with a PDF viewer (headed Chromium, Chrome) shows a PDF instead of downloading it,
    and the body Playwright returns is then the viewer's own HTML page, about 600 bytes, while the
    headers still describe the PDF. Two signs of that, or of anything like it:
    - the body is not as long as the Content-Length the server announced (only checked when the
      response is not compressed: Content-Length then counts the compressed bytes);
    - the server said it was not HTML, yet the body is an HTML document.
    """
    length = ascii_int(headers.get("content-length", ""))
    encoding = headers.get("content-encoding", "").strip().lower()
    if length is not None and encoding in ("", "identity") and len(body) != length:
        return f"the server announced {length} bytes but the browser gave {len(body)}"
    content_type = headers.get("content-type", "").lower()
    if ("html" not in content_type and item.ext not in HTML_EXTS
            and body.lstrip(b"\xef\xbb\xbf \t\r\n")[:14].lower() == b"<!doctype html"):
        return f"the server sent {content_type or 'no content type'} but the browser gave an HTML page"
    return None


def listing_mismatch(item: RemoteFile, size: int) -> str | None:
    """Note for a downloaded file under half or over twice the size its listing showed, else None."""
    listed = item.size_bytes
    if not listed or size * 2 >= listed and size <= listed * 2:
        return None
    return f"size differs from listing (listed {item.listed_size}, got {size} bytes)"


class Downloader(Archiver):  # pylint: disable=too-many-instance-attributes
    """Downloads chosen files over Tor. Files are only written to disk: never opened, run or extracted."""

    def __init__(self, cfg: Config, inventory: Inventory, request: DownloadRequest):
        # pylint: disable=super-init-not-called  # the capture state is not used here
        self.cfg = cfg
        self.scope = Scope(cfg.url)
        self.session: BrowserSession | None = None
        self.counts: dict[str, int] = {}
        self.inventory = inventory
        self.request = request
        self.root = request.root
        self.dstate = DownloadState.load(self.root)
        self.stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
        self.incoming_before: set[str] = set()
        self.rehash = False

    def run(self) -> int:
        """Download every requested file that is not done yet. Returns the process exit code."""
        req = self.request
        make_private_dirs(self.root, self.root)
        missing = [rel for rel in req.rels if rel not in self.inventory.files]
        if missing:
            log.warning("%d selected files are not in the capture and are ignored, e.g. %s",
                        len(missing), missing[0])
        wanted = [rel for rel in dict.fromkeys(req.rels) if rel in self.inventory.files]
        todo = [rel for rel in wanted if req.redownload or rel not in self.dstate.done[req.layout]]
        if len(todo) < len(wanted):
            log.info("%d files were already downloaded in '%s' layout and are skipped.",
                     len(wanted) - len(todo), req.layout)
        self.dstate.pending = {"layout": req.layout, "files": todo}
        self.dstate.save()
        if not todo:
            log.info("Nothing to download.")
            return 0
        log.info("Download: %d files, layout '%s', into %s, from %s", len(todo), req.layout,
                 self.root, self.scope.start_url)
        self.rehash = ask_yes_no("Re-hash at the end?", REHASH_QUESTION)
        incoming = self.root / INCOMING_DIR
        make_private_dirs(self.root, incoming)
        ensure_inside(self.root, incoming)
        clear_incoming(incoming)
        code = 0
        with sync_playwright() as playwright:
            self.session = BrowserSession(playwright, self.cfg, downloads=not self.cfg.pause_first,
                                          downloads_path=incoming)
            try:
                self.session.start()
                tor_info = self.check_tor() if (self.cfg.proxy and self.cfg.check_tor) else None
                self.write_session_record(tor_info, folder=self.root, extra={
                    "mode": "download", "layout": req.layout, "files_requested": len(todo)})
                if self.cfg.pause_first:
                    self.session.page.goto(self.scope.start_url, wait_until="domcontentloaded")
                    wait_for_user("Start page open",
                                  "The start page is open in the browser. Once the site lets you in, "
                                  "confirm to start downloading (JavaScript will then be switched off).")
                    self.follow_address_after_captcha()
                    self.headless_after_captcha()
                self.download_all(todo)
            except KeyboardInterrupt:
                log.warning("Stopped by user. Progress saved; run the download again to resume.")
                code = 130
            except TorUnavailable as exc:
                log.error("%s. Progress saved; run the download again once Tor is up.", exc)
                code = 2
            except DiskFull as exc:
                log.error("%s. Progress saved; free some space and run the download again.", exc)
                code = 4
            except SessionExpired as exc:
                log.error("%s", exc)
                code = 5
            finally:
                try:
                    self.dstate.save()
                except OSError as exc:
                    log.error("Could not save download state: %s", exc)
                self.session.close()
                tree_at_end(self.cfg.dest, self.rehash, download_root=self.root, inventory=self.inventory)
        left = len(self.dstate.pending["files"])
        lines = [f"This run: {', '.join(f'{k}={v}' for k, v in sorted(self.counts.items())) or 'no files processed'}",
                 f"Manifest: {self.root / DOWNLOAD_MANIFEST}"]
        if left:
            lines.append(f"{left} files not downloaded yet (select them again to retry).")
        for line in lines:
            log.info(line)
        RUN_SUMMARY.update(lines=lines, complete=not left)
        return code

    def follow_address_after_captcha(self) -> None:
        """--pause-first: if the captcha left the browser on another address, offer to download from there.

        Some sites send you, once through, to a new address (another host, or another first part of
        the path) under which the tree is the same. If the user agrees, files are looked for below it.
        When the page is a folder of the capture rather than the start page, that folder's path is
        taken off the end, so that .../new/HR/ gives .../new/ as the start address.
        """
        try:
            here = normalize(self.session.page.url)
            query = urlsplit(self.session.page.url).query
        except (PWError, ValueError):
            return
        if urlsplit(here).scheme not in ("http", "https") or not urlsplit(here).netloc:
            return
        scope = Scope(here)
        for folder in sorted(self.inventory.folders, key=len, reverse=True):
            if folder and scope.prefix.endswith("/" + folder):
                scope = Scope(urlunsplit((scope.scheme, scope.netloc, scope.prefix[:-len(folder)], "", "")))
                break
        if (scope.netloc, scope.prefix) == (self.scope.netloc, self.scope.prefix):
            return
        log.warning("After the captcha the browser is on %s, not on %s.", printable(here), self.scope.start_url)
        if query:
            log.warning("That address ends with a query string (?%s). It is not carried over to the downloads: if "
                        "the site needs it, the run stops after two files.", printable(query[:100]))
        if not ask_yes_no("New address", f"After the captcha the browser is on\n{here}\n\nLook for the files below\n"
                                         f"{scope.start_url}\ninstead of\n{self.scope.start_url}?"):
            log.info("Keeping %s as the start address.", self.scope.start_url)
            return
        self.scope = scope
        self.cfg.url = scope.start_url
        log.info("Files are now looked for below %s.", scope.start_url)

    def headless_after_captcha(self) -> None:
        """--pause-first: once the user is through, carry the session over to a browser without a window.

        A visible Chromium opens PDFs in its viewer instead of downloading them. The cookies and
        storage of the window are kept, and so is its user agent: a captcha cookie is often tied to
        the user agent it was issued to, and a headless Chromium would otherwise say HeadlessChrome.
        """
        session = self.session
        session.remember_storage()
        try:
            session.user_agent = session.page.evaluate("navigator.userAgent")
        except PWError as exc:
            log.warning("Could not read the browser's user agent (%s); the site may ask for the captcha again.", exc)
        log.info("Closing the window and carrying on without one, with the same cookies and user agent.")
        session.close()
        session.downloads = True
        session.headless = True
        session.start()

    def download_all(self, todo: list[str]) -> None:
        """Work through the list, saving state after every file.

        With --pause-first, two files in a row answered with an HTML page mean that the captcha session
        has expired: the run stops (SessionExpired) rather than going through the list for nothing.
        """
        not_done: list[str] = []
        html_answers = 0
        for i, rel in enumerate(todo, 1):
            item = self.inventory.files[rel]
            url = self.scope.absolute(rel)
            log.info("[%d/%d] %s", i, len(todo), url)
            self.check_disk(self.root)
            self.wait_for_tor()
            outcome = self.with_retries(lambda item=item, url=url: self.download_one(item, url))
            self.counts[outcome.kind] = self.counts.get(outcome.kind, 0) + 1
            self._record_download(item, url, outcome)
            if outcome.kind != "ok":
                not_done.append(rel)
            self.dstate.pending["files"] = not_done + todo[i:]
            self.dstate.save()
            html = outcome.kind in ("suspect", "denied") and "html" in str((outcome.info or {}).get("content_type"))
            html_answers = html_answers + 1 if html else 0
            if self.cfg.pause_first and html_answers >= 2:
                raise SessionExpired(
                    "The site answered the last two files with an HTML page instead of the file: the captcha session "
                    "has probably expired. Nothing wrong was saved and progress is saved; run the download again "
                    "with --pause-first and solve the captcha again. Files left are preselected.")
            time.sleep(self.cfg.delay)

    def download_one(self, item: RemoteFile, url: str) -> Outcome:
        """Fetch one file and write it to disk. Raises Retryable or a Playwright error for another try."""
        session = self.session
        session.seen_downloads.clear()
        session.nav_responses.clear()
        self.incoming_before = incoming_names(session.downloads_path)
        resp = None
        try:
            resp = session.page.goto(url, wait_until="load", timeout=self.cfg.timeout * 1000)
        except PWError as exc:
            if "Download is starting" not in str(exc) and "net::ERR_ABORTED" not in str(exc):
                raise
        download = session.take_download(wait=0 if resp is not None else 30)
        nav = session.nav_responses[-1] if session.nav_responses else resp
        info = {"http_status": nav.status if nav else "",
                "content_type": nav.headers.get("content-type", "") if nav else ""}
        if download is not None:
            info["url_used"] = download.url
            try:
                stopped = self.wait_for_transfer(download)
                if stopped is not None:
                    stopped.info = info
                    return stopped
                failure = download.failure()      # the transfer has ended: this returns at once
                if failure:
                    raise Retryable(f"download failed: {failure}")
                try:
                    info.update(self._store(item, download.save_as))
                except UnsafePath as exc:
                    return Outcome("unsafe_path", f"not saved: {exc}", info=info)
                return Outcome("ok", info=info)
            finally:
                try:
                    download.delete()             # the copy in _incoming; the saved file is elsewhere
                except PWError:
                    pass
        if resp is None:
            raise Retryable("navigation aborted and no download started")
        info["url_used"] = session.page.url
        status = resp.status
        if status in DENIED:
            return Outcome("denied", f"HTTP {status}: access refused by the server, not retried", info=info)
        if status in RETRY:
            raise Retryable(f"HTTP {status}", retry_after_seconds(resp.headers.get("retry-after", "")))
        if status >= 400:
            return Outcome("http_error", f"HTTP {status}", info=info)
        if "html" in info["content_type"].lower() and item.ext not in HTML_EXTS:
            return Outcome("suspect", "the server answered with an HTML page instead of the file; not saved",
                           info=info)
        # Shown in the tab rather than downloaded (text, images, ...): the body is read into memory, so keep it small.
        length = ascii_int(resp.headers.get("content-length", ""))
        too_big = Outcome("too_large", f"shown inline and over the {MAX_INLINE_BYTES // 1024 ** 2} MB limit for "
                                       f"such files; not saved", info=info)
        if length is not None and length > MAX_INLINE_BYTES:
            return too_big
        body = resp.body()
        if len(body) > MAX_INLINE_BYTES:
            return too_big
        if problem := inline_problem(resp.headers, body, item):
            return Outcome("suspect", f"{problem}; not saved", info=info)

        def write_body(path: str) -> None:
            with open(path, "xb") as handle:
                handle.write(body)
        try:
            info.update(self._store(item, write_body))
        except UnsafePath as exc:
            return Outcome("unsafe_path", f"not saved: {exc}", info=info)
        return Outcome("ok", info=info)

    def wait_for_transfer(self, download) -> Outcome | None:
        """Wait for a download to end. None when it ended (well or not); an Outcome when it was cancelled for good.

        Chromium writes the file as <id>.crdownload in the incoming folder and
        renames it to <id> at the end. Watching that file, instead of blocking
        on download.failure(), lets the run cancel a transfer that grows past
        MAX_FILE_BYTES, receives nothing for DOWNLOAD_STALL_SECONDS (tried
        again), lasts past DOWNLOAD_MAX_SECONDS, or leaves the disk short.
        """
        incoming = self.session.downloads_path
        if incoming is None:
            return None
        started = last_change = time.monotonic()
        last_size, seen_partial = -1, False

        def cancel() -> None:
            try:
                download.cancel()
                download.failure()
            except PWError:
                pass

        while True:
            sizes = incoming_names(incoming, sizes=True)
            for name in self.incoming_before:
                sizes.pop(name, None)
            partial = [n for n in sizes if n.endswith(".crdownload")]
            seen_partial = seen_partial or bool(partial)
            size = sum(sizes.values())
            if size > MAX_FILE_BYTES:            # checked first: a fast transfer can end between two looks
                cancel()
                return Outcome("too_large", f"stopped at {size} bytes, over the limit of {MAX_FILE_BYTES} bytes "
                                            f"for one file; not saved")
            if sizes and not partial:
                return None                      # complete
            now = time.monotonic()
            if not sizes and (seen_partial or now - started > 60):
                return None                      # failed and removed, or never written: failure() says which
            if size != last_size:
                last_size, last_change = size, now
            free = free_disk_bytes(self.root)
            if free is not None and free < MIN_FREE_BYTES:
                cancel()
                raise DiskFull(f"Only {free / 1024 ** 2:.0f} MB free on the disk holding {self.root} while "
                               f"downloading (the run stops below {MIN_FREE_BYTES / 1024 ** 3:.0f} GB)")
            if now - last_change > DOWNLOAD_STALL_SECONDS:
                cancel()
                raise Retryable(f"no data received for {DOWNLOAD_STALL_SECONDS} s; download cancelled")
            if now - started > DOWNLOAD_MAX_SECONDS:
                cancel()
                return Outcome("failed", f"still running after {DOWNLOAD_MAX_SECONDS // 3600} h; download cancelled")
            self.session.page.wait_for_timeout(1000)   # lets Playwright process its events meanwhile

    def _store(self, item: RemoteFile, writer) -> dict:
        """Have `writer` fill a .part file, then give it its final name. Never replaces an existing file."""
        layout = self.request.layout
        local = item.local_dir if layout == "tree" else ""
        segments = [s for s in local.split("/") if s]
        if not all(valid_segment(s) for s in segments):
            raise UnsafePath(f"local folder {printable(local)} is not a plain folder path")
        folder = self.root.joinpath(layout, *segments)
        ensure_inside(self.root, folder)
        make_private_dirs(self.root, folder)
        ensure_inside(self.root, folder)      # again, now that it exists: a link would show here
        name = self._claim(f"{layout}/{local}".rstrip("/"), inert_name(safe_file_name(item.name)), item.rel)
        part = long_path(folder / free_name(folder, name + ".part", self.stamp))
        try:
            writer(part)
            fsync_file(part)
            for candidate in name_candidates(name, self.stamp):
                try:
                    move_no_replace(part, long_path(folder / candidate))
                except FileExistsError:
                    continue
                name = candidate
                break
            else:
                raise RuntimeError(f"No free file name for {name} in {folder}")
        except BaseException:
            if os.path.exists(part):
                os.remove(part)
            raise
        final = long_path(folder / name)
        if os.name != "nt":
            os.chmod(final, 0o600)    # readable by this user only, never executable
        mark_of_the_web(final)
        size, digest = file_sha256(final)
        return {"local_path": "/".join(filter(None, [layout, local, name])), "size": size, "sha256": digest}

    def _claim(self, folder_key: str, name: str, rel: str) -> str:
        """Reserve a local name for a remote file. Two remote files that would share it: the second gets ~hash."""
        key = f"{folder_key}/{name}".lower()
        owner = self.dstate.claims.get(key)
        if owner is not None and owner != rel:
            stem, ext = os.path.splitext(name)
            name = f"{stem}~{hashlib.sha1(rel.encode('utf-8')).hexdigest()[:8]}{ext}"
            key = f"{folder_key}/{name}".lower()
        self.dstate.claims[key] = rel
        return name

    def _record_download(self, item: RemoteFile, url: str, outcome: Outcome) -> None:
        """Add the outcome to the manifest and, if the file was saved, to the state."""
        info = outcome.info or {}
        now = utc_now().isoformat()
        layout = self.request.layout
        note = listing_mismatch(item, info["size"]) if outcome.kind == "ok" else None
        if note:      # kept: the listing may be wrong, but the file deserves a look
            outcome.reason = note
            log.warning("  %s: %s", item.rel, note)
        append_csv(long_path(self.root / DOWNLOAD_MANIFEST), MANIFEST_HEADER, [[
            now, item.rel, info.get("url_used", url), layout, info.get("local_path", ""), info.get("size", ""),
            info.get("sha256", ""), info.get("content_type", ""), info.get("http_status", ""),
            outcome.kind, outcome.reason]])
        if outcome.kind == "ok":
            self.dstate.done[layout][item.rel] = {"local_path": info["local_path"], "size": info["size"],
                                                  "sha256": info["sha256"], "timestamp_utc": now}
            log.info("  OK: %s bytes, sha256 %s -> %s", info["size"], info["sha256"][:16], info["local_path"])
        else:
            log.warning("  %s: %s", outcome.kind.upper(), outcome.reason)


# --------------------------------------------------------------------------- #
# Selective download: selection window
# --------------------------------------------------------------------------- #
def checkbox_image(state: int):
    """13x13 checkbox drawn pixel by pixel: 0 empty, 1 ticked, 2 partly ticked."""
    size, border, fill, mark = 13, "#555555", "#1f6fd1", "#ffffff"
    img = tk.PhotoImage(width=size, height=size)
    img.put("#ffffff", to=(0, 0, size, size))
    img.put(border, to=(0, 0, size, 1))
    img.put(border, to=(0, size - 1, size, size))
    img.put(border, to=(0, 0, 1, size))
    img.put(border, to=(size - 1, 0, size, size))
    if state == 1:
        img.put(fill, to=(1, 1, size - 1, size - 1))
        for x, y in [(3, 6), (4, 7), (5, 8), (6, 7), (7, 6), (8, 5), (9, 4),
                     (3, 7), (4, 8), (5, 9), (6, 8), (7, 7), (8, 6), (9, 5)]:
            img.put(mark, to=(x, y, x + 1, y + 1))
    elif state == 2:
        img.put(fill, to=(3, 3, size - 3, size - 3))
    return img


class SelectionWindow:  # pylint: disable=too-many-instance-attributes
    """Folder tree with checkboxes, filters by type and name, saved groups, and the download dialog."""

    def __init__(self, inventory: Inventory, dest: Path, default_url: str, root_dir: Path,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 layout: str, redownload: bool, preselect: list[str]):
        self.inv = inventory
        self.dest = dest
        self.default_url = default_url or ""
        self.root_dir = root_dir
        self.layout = layout
        self.redownload = redownload
        self.done = DownloadState.load(root_dir).done_any()
        self.selected = {rel for rel in preselect if rel in inventory.files}
        self.result: DownloadRequest | None = None
        # folder structure
        self.subfolders: dict[str, list[str]] = {f: [] for f in inventory.all_folders()}
        for folder in self.subfolders:
            if folder:
                self.subfolders[folder_ancestors(folder)[-2]].append(folder)
        self.files_in: dict[str, list[str]] = {f: [] for f in self.subfolders}
        self.total: dict[str, int] = dict.fromkeys(self.subfolders, 0)
        self.chosen: dict[str, int] = dict.fromkeys(self.subfolders, 0)
        for rel, item in inventory.files.items():
            self.files_in[item.folder].append(rel)
            for anc in folder_ancestors(item.folder):
                self.total[anc] += 1
                if rel in self.selected:
                    self.chosen[anc] += 1
        self.below = inventory.sizes_below()
        for lst in self.subfolders.values():
            lst.sort(key=str.lower)
        for lst in self.files_in.values():
            lst.sort(key=lambda r: inventory.files[r].name.lower())
        self.key_of: dict[str, tuple[str, str]] = {}   # tree item id -> ("d", folder) or ("f", file)
        self._ids = 0
        # widgets, created in run()
        self.win = self.tree = self.ext_box = self.status = self.name_var = self.branch_var = None
        self.images: dict = {}
        self.ext_order: list[str] = []

    # ---- window ----
    def run(self) -> DownloadRequest | None:
        """Show the window; returns the confirmed request, or None if it was closed."""
        self.win = tk.Tk()
        self.win.title(f"ransomware-leak-site-snapshot {__version__} - choose files to download")
        self.win.geometry("1100x720")
        self.images = {state: checkbox_image(state) for state in (0, 1, 2)}
        self._build_filters()
        self._build_tree()
        self._build_footer()
        self._insert_folder("", "")
        self.refresh()
        self.win.mainloop()
        return self.result

    def _build_filters(self) -> None:
        """Filter filters: file types, name pattern, select and deselect buttons."""
        filters = ttk.LabelFrame(self.win, text="Filters", padding=8)
        filters.pack(fill="x", padx=8, pady=(8, 4))
        ttk.Label(filters, text="File types (none chosen = all):").grid(row=0, column=0, sticky="nw")
        counts: dict[str, int] = {}
        for item in self.inv.files.values():
            counts[item.ext] = counts.get(item.ext, 0) + 1
        self.ext_order = sorted(counts, key=lambda e: (-counts[e], e))
        self.ext_box = tk.Listbox(filters, selectmode="multiple", height=6, width=28, exportselection=False)
        for ext in self.ext_order:
            self.ext_box.insert("end", f"{ext or '(no extension)'}   {counts[ext]}")
        self.ext_box.grid(row=0, column=1, rowspan=4, sticky="nw", padx=(6, 0))
        scroll = ttk.Scrollbar(filters, orient="vertical", command=self.ext_box.yview)
        scroll.grid(row=0, column=2, rowspan=4, sticky="ns")
        self.ext_box.configure(yscrollcommand=scroll.set)
        ttk.Label(filters, text="Name (wildcards * ?):").grid(row=0, column=3, sticky="w", padx=(16, 4))
        self.name_var = tk.StringVar(value="*")
        ttk.Entry(filters, textvariable=self.name_var, width=30).grid(row=0, column=4, sticky="w")
        self.branch_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(filters, text="Only inside the highlighted folder", variable=self.branch_var).grid(
            row=1, column=3, columnspan=2, sticky="w", padx=(16, 0))
        buttons = ttk.Frame(filters)
        buttons.grid(row=2, column=3, columnspan=2, sticky="w", padx=(16, 0), pady=(6, 0))
        ttk.Button(buttons, text="Select matching", command=lambda: self.apply_filter(True)).pack(side="left")
        ttk.Button(buttons, text="Deselect matching", command=lambda: self.apply_filter(False)).pack(
            side="left", padx=4)
        ttk.Button(buttons, text="Clear all", command=lambda: self.set_files(list(self.selected), False)).pack(
            side="left")

    def _build_tree(self) -> None:
        """Tree of folders and files with a checkbox image on every row."""
        frame = ttk.Frame(self.win)
        frame.pack(fill="both", expand=True, padx=8)
        self.tree = ttk.Treeview(frame, columns=("files", "size", "date", "type", "status"), selectmode="browse")
        self.tree.heading("#0", text="Name (click the box to tick)")
        self.tree.heading("files", text="Files")
        self.tree.heading("size", text="Size (as listed)")
        self.tree.heading("date", text="Date (as listed)")
        self.tree.heading("type", text="Type")
        self.tree.heading("status", text="Already downloaded")
        self.tree.column("#0", width=430)
        self.tree.column("files", width=70, anchor="e")
        self.tree.column("size", width=110, anchor="e")
        self.tree.column("date", width=140)
        self.tree.column("type", width=90)
        self.tree.column("status", width=140)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewOpen>>", self.on_open)
        self.tree.bind("<Button-1>", self.on_click)
        self.tree.bind("<space>", lambda _e: self.toggle(self.tree.focus()) if self.tree.focus() else None)

    def _build_footer(self) -> None:
        """Selection summary and the group and download buttons."""
        foot = ttk.Frame(self.win, padding=8)
        foot.pack(fill="x")
        self.status = tk.StringVar()
        ttk.Label(foot, textvariable=self.status).pack(side="left")
        ttk.Button(foot, text="Download...", command=self.confirm).pack(side="right")
        ttk.Button(foot, text="Load group...", command=self.load_group).pack(side="right", padx=4)
        ttk.Button(foot, text="Save group...", command=self.save_group).pack(side="right")

    # ---- tree items, created when a folder is opened ----
    def _new_id(self, key: tuple[str, str]) -> str:
        """New tree item id, remembered with the folder or file it shows."""
        self._ids += 1
        iid = f"n{self._ids}"
        self.key_of[iid] = key
        return iid

    def _insert_folder(self, parent: str, folder: str) -> None:
        """Add a folder row; its content is added when it is opened."""
        iid = self._new_id(("d", folder))
        label = "/" if not folder else unquote(folder.rstrip("/").rsplit("/", 1)[-1]) + "/"
        self.tree.insert(parent, "end", iid=iid, text=" " + label, image=self.images[self._folder_state(folder)],
                         values=(self.total[folder], self._folder_size(folder), "", "", ""), open=not folder)
        if not folder:
            self._fill(iid, folder)
        elif self.subfolders[folder] or self.files_in[folder]:
            self.tree.insert(iid, "end", iid="x" + iid)     # placeholder, so the folder can be opened

    def _fill(self, iid: str, folder: str) -> None:
        """Add the subfolders and files of a folder under its row."""
        for sub in self.subfolders[folder]:
            self._insert_folder(iid, sub)
        for rel in self.files_in[folder]:
            item = self.inv.files[rel]
            fid = self._new_id(("f", rel))
            self.tree.insert(iid, "end", iid=fid, text=" " + item.name,
                             image=self.images[1 if rel in self.selected else 0],
                             values=("", item.listed_size, item.listed_date, item.ext,
                                     "yes" if rel in self.done else ""))

    def _folder_size(self, folder: str) -> str:
        """Total size of the files below a folder, marked when some of them show no size."""
        n_files, n_sized, n_bytes = self.below.get(folder, [0, 0, 0])
        if not n_sized:
            return ""
        return human_size(n_bytes) + ("" if n_sized == n_files else " +?")

    def on_open(self, _event=None) -> None:
        """A folder was opened: replace its placeholder with its content."""
        iid = self.tree.focus()
        if self.tree.exists("x" + iid):
            self.tree.delete("x" + iid)
            self._fill(iid, self.key_of[iid][1])

    def on_click(self, event):
        """A click on a checkbox toggles it without moving the highlight."""
        if self.tree.identify_element(event.x, event.y).endswith("image"):
            iid = self.tree.identify_row(event.y)
            if iid in self.key_of:
                self.toggle(iid)
                return "break"
        return None

    # ---- selection ----
    def _folder_state(self, folder: str) -> int:
        """0 nothing chosen, 1 everything chosen, 2 part of it."""
        chosen, total = self.chosen[folder], self.total[folder]
        return 0 if chosen == 0 else 1 if chosen == total else 2

    def files_under(self, folder: str) -> list[str]:
        """Every file in a folder and its subfolders."""
        return [rel for rel, item in self.inv.files.items() if item.folder.startswith(folder)]

    def toggle(self, iid: str) -> None:
        """Tick or untick a row. A partly ticked folder becomes fully ticked."""
        kind, key = self.key_of[iid]
        if kind == "f":
            self.set_files([key], key not in self.selected)
        else:
            self.set_files(self.files_under(key), self.chosen[key] < self.total[key])

    def set_files(self, rels: list[str], state: bool) -> None:
        """Tick or untick files and update the counts of their folders."""
        for rel in rels:
            if (rel in self.selected) == state:
                continue
            if state:
                self.selected.add(rel)
            else:
                self.selected.discard(rel)
            for anc in folder_ancestors(self.inv.files[rel].folder):
                self.chosen[anc] += 1 if state else -1
        self.refresh()

    def refresh(self) -> None:
        """Redraw the checkboxes of the rows shown and the summary."""
        for iid, (kind, key) in self.key_of.items():
            state = self._folder_state(key) if kind == "d" else int(key in self.selected)
            self.tree.item(iid, image=self.images[state])
        by_ext: dict[str, int] = {}
        for rel in self.selected:
            ext = self.inv.files[rel].ext or "(none)"
            by_ext[ext] = by_ext.get(ext, 0) + 1
        top = ", ".join(f"{e} {n}" for e, n in sorted(by_ext.items(), key=lambda kv: -kv[1])[:6])
        sizes = [self.inv.files[rel].size_bytes for rel in self.selected]
        known = [size for size in sizes if size is not None]
        size_note = ""
        if known:
            size_note = f", {human_size(sum(known))}" + (
                f" (+{len(sizes) - len(known)} files with no size shown)" if len(known) < len(sizes) else "")
        self.status.set(f"Selected: {len(self.selected)} of {len(self.inv.files)} files{size_note}"
                        + (f"   ({top}{', ...' if len(by_ext) > 6 else ''})" if top else ""))

    def apply_filter(self, state: bool) -> None:
        """Tick or untick every file that matches the type, name and branch filters."""
        exts = {self.ext_order[i] for i in self.ext_box.curselection()}
        pattern = (self.name_var.get().strip() or "*").lower()
        branch = ""
        if self.branch_var.get():
            focus = self.tree.focus()
            if not focus:
                messagebox.showinfo("Filters", "Highlight a folder in the tree first.", parent=self.win)
                return
            kind, key = self.key_of[focus]
            branch = key if kind == "d" else self.inv.files[key].folder
        matched = [rel for rel, item in self.inv.files.items()
                   if (not exts or item.ext in exts) and item.folder.startswith(branch)
                   and fnmatch.fnmatchcase(item.name.lower(), pattern)]
        self.set_files(matched, state)
        self.status.set(self.status.get() + f"   | filter matched {len(matched)}")

    # ---- groups ----
    def save_group(self) -> None:
        """Save the current selection as a named group."""
        if not self.selected:
            messagebox.showinfo("Save group", "Nothing is selected.", parent=self.win)
            return
        name = simpledialog.askstring("Save group", "Name of the group:", parent=self.win)
        if not name or not name.strip():
            return
        path = self.dest / SELECTIONS_DIR / (safe_name(name.strip()) + ".json")
        if os.path.exists(long_path(path)) and not messagebox.askyesno(
                "Save group", f"A group called '{name.strip()}' exists. Replace it?", parent=self.win):
            return
        try:
            path = save_group(self.dest, name.strip(), sorted(self.selected))
        except (OSError, UnsafePath) as exc:
            messagebox.showerror("Save group", f"Could not save the group: {exc}", parent=self.win)
            return
        messagebox.showinfo("Save group", f"{len(self.selected)} files saved to\n{path}", parent=self.win)

    def load_group(self) -> None:
        """Load a saved group, replacing or adding to the selection."""
        folder = self.dest / SELECTIONS_DIR
        path = filedialog.askopenfilename(parent=self.win, title="Load group",
                                          initialdir=str(folder) if folder.is_dir() else str(self.dest),
                                          filetypes=[("Groups", "*.json"), ("Text, one path per line", "*.txt")])
        if not path:
            return
        try:
            rels = load_group(Path(path))
        except (OSError, ValueError) as exc:
            messagebox.showerror("Load group", f"Could not read the group: {exc}", parent=self.win)
            return
        known = [rel for rel in rels if rel in self.inv.files]
        if self.selected:
            answer = messagebox.askyesnocancel(
                "Load group", "Replace the current selection?\nYes = replace, No = add to it.", parent=self.win)
            if answer is None:
                return
            if answer:
                self.set_files(list(self.selected), False)
        self.set_files(known, True)
        missing = len(rels) - len(known)
        messagebox.showinfo("Load group", f"{len(known)} files selected."
                            + (f"\n{missing} files of the group are not in this capture." if missing else ""),
                            parent=self.win)

    # ---- confirm and start ----
    def confirm(self) -> None:
        """Ask for the start URL, layout and folder, then close the window with the request."""
        if not self.selected:
            messagebox.showinfo("Download", "Tick at least one file or folder.", parent=self.win)
            return
        dlg = tk.Toplevel(self.win)
        dlg.title("Download")
        dlg.transient(self.win)
        dlg.grab_set()
        frame = ttk.Frame(dlg, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        already = len(self.selected & self.done)
        ttk.Label(frame, text=f"{len(self.selected)} files selected"
                  + (f" ({already} already downloaded before)" if already else "")).grid(
                      row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(frame, text="Start URL of the site now:").grid(row=1, column=0, sticky="w", pady=(10, 0))
        url_var = tk.StringVar(value=self.default_url)
        ttk.Entry(frame, textvariable=url_var, width=70).grid(row=1, column=1, columnspan=2, sticky="we",
                                                              pady=(10, 0))
        ttk.Label(frame, text="The address can differ from the one used for the capture: files are found "
                  "by their path below it.", foreground="gray").grid(row=2, column=1, columnspan=2, sticky="w")
        layout_var = tk.StringVar(value=self.layout)
        ttk.Label(frame, text="Layout:").grid(row=3, column=0, sticky="nw", pady=(10, 0))
        ttk.Radiobutton(frame, text="1) Rebuild the folder tree 1:1 (only the folders that lead to the "
                        "chosen files)", variable=layout_var, value="tree").grid(
                            row=3, column=1, columnspan=2, sticky="w", pady=(10, 0))
        ttk.Radiobutton(frame, text="2) Files only, all in one folder", variable=layout_var,
                        value="flat").grid(row=4, column=1, columnspan=2, sticky="w")
        ttk.Label(frame, text="Download folder:").grid(row=5, column=0, sticky="w", pady=(10, 0))
        root_var = tk.StringVar(value=str(self.root_dir))
        ttk.Entry(frame, textvariable=root_var, width=70).grid(row=5, column=1, sticky="we", pady=(10, 0))
        ttk.Button(frame, text="Browse...", command=lambda: root_var.set(
            filedialog.askdirectory(parent=dlg) or root_var.get())).grid(row=5, column=2, padx=(6, 0),
                                                                         pady=(10, 0))
        again_var = tk.BooleanVar(value=self.redownload)
        ttk.Checkbutton(frame, text="Download again files already downloaded in this layout",
                        variable=again_var).grid(row=6, column=1, columnspan=2, sticky="w", pady=(6, 0))
        ttk.Label(frame, text="Files are only saved to disk: never opened, run or extracted. JavaScript is "
                  "off while downloading.\nEach file gets a SHA-256 in the manifest. Treat everything you "
                  "download as malicious.", foreground="#a33").grid(row=7, column=0, columnspan=3, sticky="w",
                                                                   pady=(10, 0))

        def start() -> None:
            url = url_var.get().strip()
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                messagebox.showerror("Start URL", "Enter a URL starting with http:// or https://", parent=dlg)
                return
            if not parts.hostname.endswith(".onion") and not messagebox.askyesno(
                    "Start URL", f"'{parts.hostname}' is not a .onion address. Use it over Tor anyway?",
                    parent=dlg):
                return
            prefix = Scope(url).prefix
            if self.inv.prefix and prefix != self.inv.prefix and not messagebox.askyesno(
                    "Start URL", f"The start path differs from the capture ({self.inv.prefix} -> {prefix}).\n"
                    "Files will be looked for below the new path. Carry on?", parent=dlg):
                return
            if not root_var.get().strip():
                messagebox.showerror("Download folder", "Choose a download folder.", parent=dlg)
                return
            self.result = DownloadRequest(url=url, layout=layout_var.get(), root=Path(root_var.get().strip()),
                                          rels=sorted(self.selected), redownload=again_var.get())
            self.win.destroy()

        buttons = ttk.Frame(frame)
        buttons.grid(row=8, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(buttons, text="Cancel", command=dlg.destroy).pack(side="right")
        ttk.Button(buttons, text="Start download", command=start).pack(side="right", padx=6)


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
    fmt = SafeFormatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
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
    add("--recapture", action="store_true",
        help="visit every page again, also those already captured, and save the new versions next to the old "
             "ones; at the end, _changes_<time>.csv lists what was added or removed since the last capture")
    add("--skip-tor-check", action="store_true", help="do not query check.torproject.org at startup")
    add("--tor-wait-max", type=int, default=900,
        help="seconds to wait for Tor to come back before stopping (default 900)")
    add("-v", "--verbose", action="store_true", help="log HTTP details and every link found")
    add("--download", action="store_true",
        help="download mode: choose files from an earlier capture in --dest and download them")
    add("--selection", help="download mode: saved group of files (.json or .txt), skips the selection window")
    add("--layout", choices=LAYOUTS,
        help="download mode: tree = rebuild the folders 1:1, flat = all files in one folder (default tree)")
    add("--download-dir", help=f"download mode: download folder (default {DOWNLOAD_DIR} inside --dest)")
    add("--redownload", action="store_true", help="download mode: download again files already downloaded")
    add("--report", action="store_true",
        help="only rebuild _tree.csv and _report.xml from --dest, re-hashing every saved file; offline, no Tor")
    return parser


# Options that only make sense in one of the two modes; the menu shows each form with its own.
CAPTURE_ONLY = {"max_depth", "max_pages", "no_js", "extensionless_dirs", "no_retry_failed", "recapture"}
DOWNLOAD_ONLY = {"selection", "layout", "download_dir", "redownload"}
MENU_HELP = {   # wording for the download form, where the generic help would mislead
    "dest": "output folder of an earlier capture",
    "url": "start URL of the site now; can stay empty, it is asked in the selection window",
}


def menu(parser: argparse.ArgumentParser) -> list[str] | None:  # pylint: disable=too-many-statements
    """Window that asks first what to do (capture or download), then shows that mode's options.

    Returns the equivalent argument list, or None if the window was closed.
    Built from the parser itself, so a new option shows up here without extra code.
    """
    root = tk.Tk()
    root.title(f"ransomware-leak-site-snapshot {__version__}")
    root.columnconfigure(0, weight=1)
    result: list[list[str]] = []

    def clear() -> ttk.Frame:
        for widget in root.winfo_children():
            widget.destroy()
        frame = ttk.Frame(root, padding=16)
        frame.grid(sticky="nsew")
        frame.columnconfigure(1, weight=1)
        return frame

    def show_choice() -> None:
        frame = clear()
        ttk.Label(frame, text="What do you want to do?", font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
        choices = [
            ("Capture", "capture",
             "Screenshot and save every directory page of a leak site, and list its files.\n"
             "Never downloads the files."),
            ("Download files from a capture", "download",
             "Open an earlier capture, choose files by folder, type or name, and download only those.\n"
             "Files are only saved: never opened, run or extracted."),
            ("Report", "report",
             "Hash every saved file again and rebuild _report.xml and _tree.csv.\n"
             "No Tor needed: nothing is fetched from the site."),
        ]
        for row, (label, mode, text) in enumerate(choices, 1):
            ttk.Button(frame, text=label, width=30, command=lambda m=mode: show_form(m)).grid(
                row=row, column=0, sticky="nw", pady=6, padx=(0, 12))
            ttk.Label(frame, text=text, foreground="gray").grid(row=row, column=1, sticky="w", pady=6)

    def show_form(mode: str) -> None:  # pylint: disable=too-many-statements,too-many-locals
        frame = clear()
        title = {"capture": "Capture", "download": "Download files from a capture",
                 "report": "Report (offline: re-hash every saved file)"}[mode]
        ttk.Label(frame, text=title, font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        hidden = {"help", "download", "report"} | (DOWNLOAD_ONLY if mode == "capture" else CAPTURE_ONLY)
        actions = [a for a in parser._actions  # pylint: disable=protected-access
                   if (a.dest in ("dest", "download_dir") if mode == "report" else a.dest not in hidden)]
        actions.sort(key=lambda a: a.nargs == 0)   # text fields first, checkboxes after
        fields: dict[str, tuple] = {}
        row = 1
        for action in actions:
            flag = max(action.option_strings, key=len)
            help_text = action.help.replace(" (asked at startup if omitted)", "").replace("download mode: ", "")
            if mode == "download":
                help_text = MENU_HELP.get(action.dest, help_text)
            if action.nargs == 0:      # store_true
                var = tk.BooleanVar(value=False)
                ttk.Checkbutton(frame, text=f"{flag}   {help_text}", variable=var).grid(
                    row=row, column=0, columnspan=3, sticky="w", pady=1)
            else:
                var = tk.StringVar(value="" if action.default is None else str(action.default))
                ttk.Label(frame, text=flag).grid(row=row, column=0, sticky="w", padx=(0, 8))
                if action.choices:
                    ttk.Combobox(frame, textvariable=var, values=["", *action.choices], state="readonly",
                                 width=20).grid(row=row, column=1, sticky="w")
                else:
                    ttk.Entry(frame, textvariable=var, width=70).grid(row=row, column=1, sticky="we")
                if action.dest in ("dest", "download_dir"):
                    ttk.Button(frame, text="Browse...",
                               command=lambda v=var: v.set(filedialog.askdirectory() or v.get())).grid(
                                   row=row, column=2, padx=(6, 0))
                elif action.dest == "selection":
                    ttk.Button(frame, text="Browse...", command=lambda v=var: v.set(
                        filedialog.askopenfilename(filetypes=[("Groups", "*.json *.txt")]) or v.get())).grid(
                            row=row, column=2, padx=(6, 0))
                row += 1
                ttk.Label(frame, text=help_text, foreground="gray").grid(row=row, column=1, sticky="w",
                                                                        pady=(0, 4))
            fields[flag] = (action, var)
            row += 1

        def start() -> None:
            argv = {"download": ["--download"], "report": ["--report"]}.get(mode, [])
            for flag, (action, var) in fields.items():
                value = var.get()
                if action.nargs == 0:
                    if value:
                        argv.append(flag)
                elif value.strip() and value.strip() != str(action.default):
                    argv += [flag, value.strip()]
            url = fields["--url"][1].get().strip() if "--url" in fields else ""
            if url or mode == "capture":    # download mode may leave it for the selection window
                parts = urlsplit(url)
                if parts.scheme not in ("http", "https") or not parts.netloc:
                    messagebox.showerror("Start URL", "Enter a URL starting with http:// or https://")
                    return
                if not parts.hostname.endswith(".onion") and not messagebox.askyesno(
                        "Start URL", f"'{parts.hostname}' is not a .onion address. Use it over Tor anyway?"):
                    return
            dest = fields["--dest"][1].get().strip()
            if not dest:
                messagebox.showerror("Output folder", "Choose an output folder.")
                return
            if mode in ("download", "report") and not os.path.isdir(dest):
                messagebox.showerror("Output folder", "That folder does not exist. Choose the output folder "
                                     "of an earlier capture.")
                return
            try:
                parser.parse_args(argv)
            except SystemExit:
                messagebox.showerror("Options", "A field has an invalid value. Details are in the console.")
                return
            result.append(argv)
            root.destroy()

        buttons = ttk.Frame(frame)
        buttons.grid(row=row, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(buttons, text="Back", command=show_choice).pack(side="right")
        ttk.Button(buttons, text="Start", command=start).pack(side="right", padx=6)

    show_choice()
    root.mainloop()
    return result[0] if result else None


def main() -> int:
    """No arguments: show the menu. Otherwise a one-shot run from the command line."""
    global GUI_PROMPTS  # pylint: disable=global-statement
    parser = build_parser()
    from_menu = len(sys.argv) == 1 and tk is not None
    GUI_PROMPTS = from_menu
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
    if not from_menu:
        return run_mode(args, dest, from_menu)
    try:
        code = run_mode(args, dest, from_menu)
    except Exception:  # pylint: disable=broad-exception-caught  # tell the user before the window closes
        log.exception("Stopped by an unexpected error.")
        code = 1
    except SystemExit as exc:   # e.g. the Tor check failed
        if exc.code not in (None, 0) and not isinstance(exc.code, int):
            log.error("%s", exc.code)
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    return finish(code, from_menu, dest, "report" if args.report else "download" if args.download else "capture")


def run_mode(args: argparse.Namespace, dest: Path, from_menu: bool) -> int:
    """Run the capture or the download chosen in args. Returns the process exit code."""
    try:
        return _run_mode(args, dest, from_menu)
    except StateError as exc:
        log.error("%s", exc)
        return 1


def _run_mode(args: argparse.Namespace, dest: Path, from_menu: bool) -> int:
    """Body of run_mode()."""
    if args.report:
        return report_main(args, dest)
    if args.download:
        return download_main(args, dest)
    url = ask_url(args.url, confirm_clearnet=not from_menu)
    port = args.tor_port or find_tor_port(args.tor_host)
    if not port:
        log.error("No Tor proxy on %s:9150 or :9050. Start Tor Browser, click Connect, then run this again.",
                  args.tor_host)
        return 2
    cfg = make_config(args, url, dest, port)
    log.info("ransomware_leak_site_snapshot %s | output: %s | proxy: %s", __version__, dest, cfg.proxy)
    return Archiver(cfg).run()


def report_main(args: argparse.Namespace, dest: Path) -> int:
    """--report: rebuild _tree.csv and _report.xml from the output folder. Offline: no Tor, no browser."""
    log.info("ransomware_leak_site_snapshot %s | report only, offline | output: %s", __version__, dest)
    root = Path(args.download_dir) if args.download_dir else dest / DOWNLOAD_DIR
    log_leftovers(dest)
    write_tree(dest, root, report=True)
    if not RUN_SUMMARY["tree"]:
        log.error("No capture found in %s. Point --dest at the output folder of a capture.", dest)
        return 1
    RUN_SUMMARY.update(lines=[], complete=bool(RUN_SUMMARY["report"]))
    return 0 if RUN_SUMMARY["report"] else 1


def make_config(args: argparse.Namespace, url: str, dest: Path, port: int) -> Config:
    """Run settings from the parsed options."""
    return Config(
        url=url, dest=dest, proxy=f"socks5://{args.tor_host}:{port}", tor_host=args.tor_host, tor_port=port,
        timeout=args.timeout, attempts=max(1, args.attempts), delay=args.delay,
        max_depth=args.max_depth, max_pages=args.max_pages,
        headed=args.headed or args.pause_first, pause_first=args.pause_first,
        no_js=args.no_js, extensionless_dirs=args.extensionless_dirs,
        retry_failed=not args.no_retry_failed, check_tor=not args.skip_tor_check,
        tor_wait_max=args.tor_wait_max, recapture=args.recapture,
    )


def download_main(args: argparse.Namespace, dest: Path) -> int:
    """Download mode: read what the capture saw, let the user choose, download over Tor."""
    inventory = Inventory.load(dest)
    if not inventory.files:
        log.error("No listed files found in %s. Point --dest at the output folder of a capture.", dest)
        return 1
    log.info("Capture in %s: %d files in %d folders (%d page records).", dest, len(inventory.files),
             len(inventory.all_folders()), inventory.records)
    root = Path(args.download_dir) if args.download_dir else dest / DOWNLOAD_DIR
    write_tree(dest, root, inventory)
    layout = args.layout or "tree"
    if args.selection:
        try:
            rels = load_group(Path(args.selection))
        except (OSError, ValueError) as exc:
            log.error("Could not read the group %s: %s", args.selection, exc)
            return 1
        url = ask_url(args.url)
        prefix = Scope(url).prefix
        if inventory.prefix and prefix != inventory.prefix:
            log.warning("Start path differs from the capture (%s -> %s).", inventory.prefix, prefix)
            if not ask_yes_no("Different start path", f"The capture started from {inventory.prefix}, "
                              f"this download from {prefix}. Look for the files below the new path?"):
                return 1
        request = DownloadRequest(url=url, layout=layout, root=root, rels=rels, redownload=args.redownload)
    else:
        if tk is None:
            log.error("No Tk on this Python, so no selection window: use --selection with a list of files.")
            return 1
        pending = DownloadState.load(root).pending.get("files", [])
        if pending:
            log.info("%d files left over from the last download are preselected.", len(pending))
        request = SelectionWindow(inventory, dest, args.url or inventory.base_url, root, layout,
                                  args.redownload, pending).run()
        if request is None:
            log.info("Selection window closed; nothing downloaded.")
            write_tree(dest, root, inventory)
            return 0
    port = args.tor_port or find_tor_port(args.tor_host)
    if not port:
        log.error("No Tor proxy on %s:9150 or :9050. Start Tor Browser, click Connect, then run this again.",
                  args.tor_host)
        return 2
    cfg = make_config(args, request.url, dest, port)
    log.info("ransomware_leak_site_snapshot %s | download mode | proxy: %s", __version__, cfg.proxy)
    return Downloader(cfg, inventory, request).run()


def finish(code: int, from_menu: bool, dest: Path, mode: str) -> int:
    """When started from the menu (often a double-click): say in a pop-up how the run ended,
    then keep the console open so the log can be read."""
    if not from_menu:
        return code
    what = {"capture": "Capture", "download": "Download", "report": "Report"}[mode]
    if code == 0 and RUN_SUMMARY["complete"]:
        kind, head = "info", f"{what} finished."
    elif code == 0 and RUN_SUMMARY["stuck"]:
        kind, head = "warning", f"{what} finished, except for the failed pages: --no-retry-failed is set, so they " \
                                f"were not tried again. Run it again without that option to retry them."
    elif code == 0 and RUN_SUMMARY["lines"]:
        kind, head = "warning", f"{what} stopped with work left. Run it again on the same folder to carry on."
    elif code == 0:
        kind, head = "info", f"{what} ended: nothing was done."
    elif code == 130:
        kind, head = "warning", f"{what} stopped by you (Ctrl+C). Progress is saved: run it again to resume."
    elif code == 2:
        kind, head = "error", f"{what} stopped: Tor is not reachable. Progress is saved: start Tor and run it again."
    elif code == 4:
        kind, head = "error", f"{what} stopped: the disk is almost full. Progress is saved: free some space and run " \
                              f"it again."
    elif code == 5:
        kind, head = "error", f"{what} stopped: the site asks for the captcha again. Progress is saved: run it again " \
                              f"with --pause-first."
    else:
        kind, head = "error", f"{what} stopped before finishing. The console and the log say why."
    extra = [line for line in (RUN_SUMMARY["tree"], RUN_SUMMARY["report"], RUN_SUMMARY["changes"]) if line]
    message = "\n\n".join([head, "\n".join(RUN_SUMMARY["lines"] + extra),
                           f"Log: {dest / LOG_FILE}"]
                          ).replace("\n\n\n\n", "\n\n")
    show = {"info": messagebox.showinfo, "warning": messagebox.showwarning, "error": messagebox.showerror}[kind]
    try:
        _dialog(lambda root: (root.bell(), show(f"ransomware-leak-site-snapshot: {what.lower()}",
                                                message, parent=root)))
    except tk.TclError as exc:   # no display: the console message below is still there
        log.debug("Could not show the closing pop-up: %s", exc)
    input("\nDone. Press ENTER to close this window...")
    return code


if __name__ == "__main__":
    sys.exit(main())
