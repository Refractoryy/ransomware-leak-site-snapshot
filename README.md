<div align="center">

# ransomware-leak-site-snapshot

**Document what a ransomware group publishes about your customer: every page, timestamped and hashed, over Tor.**
**Download only the files you choose, later, from whatever address the site has moved to.**

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)](#install)
[![Tor](https://img.shields.io/badge/network-Tor-7D4698?logo=torproject&logoColor=white)](https://www.torproject.org/)
[![Playwright](https://img.shields.io/badge/engine-Playwright%20Chromium-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/python/)
[![Authorised use only](https://img.shields.io/badge/use-authorised%20incident%20response%20only-critical)](#disclaimer)

[Disclaimer](#disclaimer) •
[Features](#features) •
[How it works](#how-it-works) •
[Quick start](#quick-start) •
[Usage](#usage) •
[Selective download](#selective-download) •
[Output](#output) •
[Report](#_reportxml-portable-report-with-integrity-check) •
[Hardening](#hardening) •
[Options](#options) •
[Limits](#limits)

</div>

> [!CAUTION]
> **For authorised, defensive use only.** This tool is for incident responders documenting a leak that concerns an organisation they act for. Capturing a leak site and, above all, downloading its files can have criminal, data protection (GDPR) and other legal consequences. You need written authorisation and a lawful basis, and you are solely responsible for how you use it. Not legal advice. Read the full [disclaimer](#disclaimer) before you run anything.

---

## Disclaimer

This project is provided for informational and defensive purposes only, as is, without any warranty, express or implied. To the extent the law allows, the author accepts no liability for how it is used, or for any damage, loss, claim or legal consequence that follows from its use or misuse. Nothing in this repository is legal advice.

**Intended use.** The tool is for incident responders, DFIR teams and the legal and compliance staff working with them, who have to document what a ransomware group has published about an organisation they act for and, where authorised, assess it. It is not meant for obtaining, collecting, selling, publishing or exploiting data stolen from anyone. Any such use is outside its purpose and is not endorsed by the author.

**Your responsibility.** Whoever runs the tool is solely responsible for:

- having written authorisation and a lawful basis before capturing or downloading anything. Examples are an engagement with the affected organisation, or instructions from its counsel or from the competent authorities;
- checking the law that applies in their own country and in the countries of the people whose data is involved. Visiting a leak site, keeping copies of its pages and, above all, downloading the files it publishes can have consequences under:
  - criminal law (for example the handling of stolen data or of the proceeds of a crime);
  - data protection law. The files almost always contain personal data, and under the GDPR downloading and storing them is processing that needs a legal basis, security measures, data minimisation and a retention limit;
  - trade secret and copyright law;
  - contractual or regulatory duties;
- agreeing what to download, if anything, with the affected organisation and its counsel, and, where relevant, with law enforcement and the data protection authority;
- treating every downloaded file as both malicious and confidential: keep it encrypted, restrict access to it, never open it outside an isolated analysis environment, and delete it when the engagement ends.

**What the tool does not do.**

- It does not get past logins, captchas or other access controls, and does not exploit vulnerabilities. If a site asks for a captcha, a person has to solve it in the browser (`--pause-first`).
- It does not publish, upload or share anything.
- It never opens, runs or extracts the files it downloads.
- The capture mode never downloads files. Downloading only happens in the separate download mode, and only for files a person has explicitly chosen.

If you are unsure whether you may use the tool in a given case, ask a lawyer before running it.

---

## Why

When a customers's data turns up on a ransomware group's leak site, someone has to record what is published, where and when. Leak sites are slow, change address often, and can hold hundreds of folders. Clicking through them in Tor Browser and saving each page by hand takes days and leaves gaps.

This tool walks the whole directory tree unattended and saves every page as evidence. Afterwards, if you are authorised to, it lets you pick specific files to download, even after the site has moved to a new `.onion` address.

## Features

<table>
<tr>
<th width="50%">📸 Capture</th>
<th width="50%">📥 Selective download</th>
</tr>
<tr valign="top">
<td>

- Asks for the **start URL** at launch: leak site addresses change often, so nothing is hardcoded
- Follows subfolders **recursively**, only on the same host and under the start path
- Full-page **screenshot**, raw **HTML** and rendered **DOM** of every directory page
- **JSON record** per page: URL, UTC and local time, HTTP status, **SHA-256** of every saved file
- Rebuilds the site's **folder tree** locally
- **CSV indexes**: one of every page, one of every file listed
- **Size and date** of every listed file, as the listing shows them: totals per folder and per file type without downloading anything, also for captures made with earlier versions
- **XML report**, when you ask for it at the start of a run or offline with `--report`: every saved file hashed again and compared with its record
- **Never downloads** the leaked files: downloads are switched off in the browser
- **Resumes** after Ctrl+C, a crash or a dropped Tor circuit, even if the address changed
- **Recapture** with `--recapture`: every page is visited again, new versions are saved next to the old ones, and `_changes_<time>.csv` lists the folders and files added or removed since the last capture

</td>
<td>

- Works **offline** on a finished capture: no need to crawl again
- **Selection window**: tick folders and files, filter by **type** and **name**
- **Saved groups** that keep working when the address changes
- Two layouts: **rebuild the folder tree** or **all files in one folder**
- Files are **only saved**: never opened, run or extracted, **JavaScript off**
- **Manifest** with SHA-256 for every file, **resume** where it stopped
- Files that are **not what the site sent**, or **much smaller or larger than listed**, are flagged in the manifest
- On Linux and macOS files are saved **readable by you only** and **not executable**

</td>
</tr>
</table>

Both modes drive headless Chromium (via [Playwright](https://playwright.dev/python/)) through the SOCKS proxy of Tor Browser or of a `tor` service, check that traffic really leaves via Tor, never resolve names locally and **never overwrite** a file: if a name is taken, the new copy gets a timestamp suffix. Every file is first written as `.part` and renamed only once it is complete on disk, so a crash never leaves a truncated file that looks finished. See [Hardening](#hardening) for what else protects the analyst's machine.

## How it works

```mermaid
flowchart LR
    A["🧅 Leak site<br/>(start URL)"] -->|Tor SOCKS| B["📸 Capture"]
    B --> C[("📁 Output folder<br/>PNG · HTML · JSON · CSV")]
    C -->|read offline| D["☑️ Selection window<br/>folders · types · names · groups"]
    D -->|current .onion address| E["📥 Download mode"]
    E -->|Tor SOCKS| A
    E --> F[("🗂️ __downloads<br/>tree/ or flat/ + manifest")]
```

1. **Capture** walks every folder under the start URL and saves screenshot, HTML and a hashed JSON record of each. Files are only listed.
2. Later, **download mode** reads the capture offline and shows the whole tree in a window, where you choose what you need.
3. You give the site's **current** address. Each file is found by its path below it and downloaded over Tor into a separate folder, with a manifest.

## Quick start

> [!NOTE]
> You need **Python 3.9+** and **[Tor Browser](https://www.torproject.org/download/)** running and connected (or a `tor` service on port 9050).

```sh
pip install playwright
python -m playwright install chromium
python ransomware_leak_site_snapshot.py
```

A window asks what you want to do: **Capture**, **Download files from a capture** or **Report**. Fill in the form and press Start.

## Install

<details open>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
mkdir C:\Tools\ransomware-leak-site-snapshot; cd C:\Tools\ransomware-leak-site-snapshot
# put ransomware_leak_site_snapshot.py here
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install playwright
python -m playwright install chromium
```

If PowerShell refuses to run `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

</details>

<details>
<summary><b>Linux and macOS</b></summary>

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install playwright
python -m playwright install chromium
```

On Linux the menu needs Tk (`sudo apt install python3-tk` on Debian and Ubuntu). Without it, the script falls back to asking for the URL and folder in the console.

</details>

## Usage

Open Tor Browser, click Connect and leave it open. Then start the script from the menu or from the command line.

### Menu

Run it with no arguments, or double-click the file on Windows:

```sh
python ransomware_leak_site_snapshot.py
```

A window asks what you want to do:

| Button | What it shows |
|---|---|
| **Capture** | The capture options: start URL, output folder, Tor, timeouts and the rest of the [options](#options). |
| **Download files from a capture** | Only what download mode needs: the output folder of an earlier capture, the current start URL (it can stay empty and be given later), layout, download folder and the Tor settings. Then the [selection window](#selective-download) opens. |
| **Report** | Only the output folder (and the download folder, if it is not the default). Rebuilds `_tree.csv` and `_report.xml`, re-hashing every saved file. No Tor needed. |

Each form has a Browse button for folders, a Back button and a Start button. The window closes when you press Start, and the log shows in the console. Questions asked during the run (resuming a capture that started from a different path, the `--pause-first` wait) appear as dialog boxes, not in the console. When the run ends, a pop-up says how it went (finished, stopped with work left, stopped by you, Tor unreachable, disk almost full or an error) with the totals, the result of the integrity check and the path of the log; the console then stays open until you press Enter.

> [!TIP]
> A double-click uses the Python that Windows associates with `.py` files, not the one in `.venv`, so it only works if Playwright is installed there too (`py -m pip install playwright` and `py -m playwright install chromium`). Otherwise activate `.venv` and run the command above.

### Command line

Pass any option and the menu is skipped, so the script can run one-shot or from a batch file:

```sh
python ransomware_leak_site_snapshot.py --url http://xxxxx.onion/path/ --dest "D:\cases\acme\leak_capture"
```

If `--url` or `--dest` is missing, the script asks for it in the console.

Either way, it finds Tor on 9150 or 9050, checks through `check.torproject.org` that traffic really leaves via Tor, and starts crawling.

**Resume:** run the same command again. Progress is stored by path relative to the start URL, so a resume also works after the `.onion` address changes, as long as the folder tree is the same. A page that was fully saved just before a crash, but not yet marked as done, is recognised from its `__page.json` (after checking the hashes of its files) and not captured a second time. Files left half-written by the crash are listed in the log and in `_report.xml`, never deleted.

> [!TIP]
> If the site puts a queue page or a captcha in front of the listing, use `--pause-first`. The browser opens visibly on the start page, you get through it yourself, press Enter, and the crawl continues with that session's cookies. The script does not try to solve or skip these pages.

## Selective download

After a capture, the output folder holds the whole tree: every folder and every file the listings showed. Download mode reads that offline and lets you choose which files to fetch. The site's address can change in the meantime: you give the current start URL, and each file is looked up by its path below it.

```sh
python ransomware_leak_site_snapshot.py --download --dest "D:\cases\acme\leak_capture"
```

From the menu, press **Download files from a capture**, choose the output folder of the capture and press Start. The URL can stay empty: it is asked later.

### The selection window

```
┌ Filters ─────────────────────────────────────────────────┐
│ File types:  .pdf   412    Name: [*invoice*        ]     │
│              .xlsx  230    [ ] Only inside highlighted   │
│              .zip    18    [Select matching] [Deselect]  │
├──────────────────────────────────────────────────────────┤
│ ◪ /                       1240   41.3 GB                 │
│  ├ ☑ Finance/              320    4.2 GB                 │
│  │  ├ ☑ 2023/              120    1.1 GB                 │
│  │  └ ☑ invoice.pdf                 245K  .pdf           │
│  └ ☐ HR/                   900   37.1 GB                 │
├──────────────────────────────────────────────────────────┤
│ Selected: 320 of 1240 files, 4.2 GB (.pdf 200, .xlsx 120)│
│              [Save group...] [Load group...] [Download...]│
└──────────────────────────────────────────────────────────┘
```

- **Size** and **Date** show what the listing showed next to each file. A folder shows the total of the files below it, with `+?` when some of them showed no size. The footer adds up the size of what is ticked.
- **Tick** the box next to a folder or file. A folder ticks or unticks everything under it; a half-filled box means part of it is chosen.
- **Filters**: choose one or more file types from the list (with how many files each has) and/or a name pattern such as `*invoice*`, then *Select matching* or *Deselect matching*. Tick *Only inside the highlighted folder* to limit it to one branch.
- **Groups**: *Save group* stores the current selection in `_selections/<name>.json` in the output folder; *Load group* brings it back, replacing or adding to the selection. Groups hold paths, not addresses, so they keep working when the address changes.
- **Download...** asks for the current start URL, the layout and the download folder.

### Layouts

| Layout | Where files go | Good for |
|---|---|---|
| **1. Rebuild the folder tree** (`tree`) | `__downloads/tree/`, in the same folders as the capture, but only those on the way to a chosen file | Keeping the context of where each file was published |
| **2. Files only** (`flat`) | `__downloads/flat/`, all in one folder. Same name twice: the second gets a `~hash` suffix | Handing a set of files to an analyst. The original path stays in the manifest |

### Without the window

List the files in a group file (JSON from *Save group*, or a `.txt` with one path per line, as in the `file_rel` column of the manifest):

```sh
python ransomware_leak_site_snapshot.py --download --dest "D:\cases\acme\leak_capture" --selection "D:\cases\acme\leak_capture\_selections\finance.json" --layout flat --url http://yyyyy.onion/path/
```

### How downloaded files are handled

> [!WARNING]
> Treat every downloaded file as **malicious** and **confidential**. Analyse it only in an isolated environment.

- 🧅 Downloads go through the same Tor proxy, with the same checks, as the capture.
- 🚫 In the browser, JavaScript is off and nothing but the requested file is loaded, so a file shown in the tab (text, HTML, images) cannot run code or pull in anything else.
- 🔒 Files are only written to disk: never opened, run or extracted. On Windows each file gets the "downloaded from the internet" mark, so opening it shows a warning. On Linux and macOS each file is saved with mode `0600` (read and write for you, nothing for other users, no execute bit) and the download folders with `0700`. You can still open, copy or move the files as usual, for example into an analysis VM; to run a script or binary there, `chmod +x` it on purpose.
- 💾 A file is written as `.part` and renamed when complete. Nothing is ever overwritten: a second copy gets a timestamp suffix.
- 🧷 A file whose extension Windows Explorer acts on by itself (`.url`, `.lnk`, `.library-ms`, `.searchConnector-ms`, `.scf` and similar) or that runs when opened (`.exe`, `.bat`, `.ps1`, `.js`, `.hta`, `.msi`, `.iso` and similar) is saved with `.download` appended: `report.pdf.exe` becomes `report.pdf.exe.download`, so browsing the folder in Explorer contacts nothing and a double-click runs nothing. The name on the site stays in the manifest (`file_rel`). Rename the file inside your analysis environment if you need the original extension there.
- ⏱️ While a file arrives, Chromium writes it to `__downloads/_incoming/`, on the same disk as the download folder, and the tool watches it: a file over 20 GB is stopped (`too_large`), a transfer that receives nothing for 5 minutes is stopped and tried again, one still running after 6 hours is stopped (`failed`), and the run stops cleanly if free space drops below 1 GB. A file the browser shows instead of downloading is read into memory, so it is not saved above 50 MB.
- ⚠️ A file is not saved, and is marked `suspect`, when what the browser hands over is not the file:
  - the server answers with an HTML page where a file was expected (an error page served with status 200);
  - a file shown in the tab is shorter or longer than the `Content-Length` the server announced (not checked on compressed responses, where that header counts the compressed bytes);
  - the server says the file is not HTML (`application/pdf`, say) but the body is an HTML page.

  The last two catch Chromium's PDF viewer. In a browser with a window (`--headed`), or in a Chrome that has the viewer, a PDF opens in the tab instead of downloading, and the page the tool gets is the viewer's own HTML, about 600 bytes, while the headers still describe the PDF. Before 1.7 that page was saved as the PDF and marked `ok`. In the default headless mode, and with `--pause-first` from 1.8 on, PDFs are downloaded normally.
- 📏 When the listing showed a size, a file saved under half or over twice that size keeps its `ok` but gets the note `size differs from listing (listed X, got Y)` in the manifest and in the log. The site may simply list wrong sizes, so the file is kept; open the note before trusting the file.
- 🧾 `_download_manifest.csv` gets a row for every file: time, path on the site, URL used, local path, size, SHA-256, content type, HTTP status, result (`ok`, `suspect`, `denied`, `http_error`, `failed`) and a note.
- ⏯️ `_download_state.json` remembers what was downloaded and what is left. Stop with Ctrl+C and start again: files already downloaded are marked in the window and skipped, and those left over are preselected.

If the site asks for a captcha, add `--pause-first`: the browser opens visibly with JavaScript on, you get through, press Enter. The window then closes and the download carries on in a browser without a window and without JavaScript, with the cookies, storage and user agent of the window you solved the captcha in. The user agent matters: many captchas tie their cookie to it, and a headless Chromium would otherwise announce itself as `HeadlessChrome`.

Some sites send you to a new address once you are through: another host, or another first part of the path, with the same folders below it. After you press Enter, the tool reads the address the browser is on. If it differs from the start URL, it shows it and asks whether to look for the files below it instead. If the page is a folder of the capture (`.../new/HR/`), that folder is taken off the end, so the files are looked for below `.../new/`. A token in a query string (`?session=...`) is not carried over: the log says so, and if the site needs it the run stops after two files.

If the captcha expires during the download, the site starts answering with its captcha page. After two files in a row answered with an HTML page, the run stops (exit code 5) with a message saying so, instead of going through the rest of the list. Nothing wrong is saved: those two files are marked `suspect` and stay pending with the rest. Run the download again with `--pause-first`, solve the captcha, and it carries on where it stopped.

## Output

```
leak_capture/
├── _capture_state.json        progress, used for resume
├── _capture_index.csv         one row per page, with hashes (semicolon-separated)
├── _file_list.csv             one row per file listed on any page, with its folder, URL, size and date
│                              (semicolon-separated); if missing at start, or written by an earlier version,
│                              it is rebuilt from the __page.json files already saved
├── _tree.csv                  the whole site in one table: every folder and file, with status (see below)
├── _records_cache.json        copy of the __page.json fields the tool reads, so a resume does not re-read them all
├── _report.xml                portable report: sessions, folders, files, hashes re-checked, leftovers (see below)
├── _changes_20261212T090000Z.csv   after each --recapture: what was added or removed (see below)
├── _capture.log
├── _session_20261209T101500Z.json   start time, Tor exit IP, browser version, operator
├── __page.png                 the start page
├── __page.html
├── __page_dom.html
├── __page.json
├── Finance/
│   ├── __page.png
│   ├── __page.html
│   ├── __page_dom.html
│   ├── __page.json
│   ├── __page_20261212T090412Z.png    a later version, from --recapture (same for .html, _dom.html, .json)
│   └── 2023/
│       └── ...
├── _selections/               saved groups of files (download mode)
└── __downloads/               download mode only
    ├── _download_state.json   what was downloaded, what is left
    ├── _incoming/             files still arriving; emptied at the start of each download run
    ├── _download_manifest.csv one row per file: path, URL, size, SHA-256, result
    ├── _session_....json
    ├── tree/                  layout 1: the folder tree, holding only the chosen files
    │   └── Finance/2023/invoice.pdf
    └── flat/                  layout 2: every chosen file in one folder
        └── invoice.pdf
```

### `_tree.csv`: the whole site in one table

One row per folder and per file, in tree order: each folder comes first, then its files, then its subfolders, so filtering on `parent` or on the start of `path` in Excel gives the content of a folder. It is rebuilt from scratch at the start and at the end of every capture or download run (also after Ctrl+C, a Tor outage or an error), from the `__page.json` files, `_capture_state.json` and `__downloads/_download_state.json`. So it is always aligned with them: if it is missing, old or edited by hand it is simply written again, and captures started before it existed get one at their next run. Opening the download window and closing it rebuilds it offline, without Tor. The console shows `Updating _tree.csv ...` while it works and then how long it took. To make this fast on large captures, the useful fields of every `__page.json` are kept in `_records_cache.json` with the file's size and modification time: only new or changed records are read from disk, the others come from the cache. The cache is only a shortcut: the folder tree is still walked every time, and deleting it (or a damaged copy) only means everything is read again once. The `__page.json` files stay the evidence. If it is open in Excel when a run tries to rewrite it, the run carries on and logs a warning; close it and it is rewritten at the next start or end of a run.

> [!NOTE]
> Names, link texts and titles come from the site. In every CSV the tool writes, a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so Excel shows it as text instead of running it as a formula. A file called `=cmd|' /C calc'!A0.pdf` appears as `'=cmd|' /C calc'!A0.pdf`.

| Column | Content |
| --- | --- |
| `type` | `folder` or `file` |
| `path`, `parent`, `name`, `depth` | remote path, decoded for reading (`/Finance/2024 Q1/a.pdf`); `url` keeps the exact address |
| `status` | folders: `captured`, `failed` (retried next run), `queued`, `denied` / `http_error` / `not_html` / `out_of_scope` / `duplicate` / `download_blocked` (skipped, with `reason`), `alias` (same page as another path), `not_followed` (linked but never queued, e.g. past `--max-depth`), `implied` (known only as the parent of something listed); files: `listed`, or `unlisted` when the latest capture of its folder no longer lists it (`reason` says when it was last listed) |
| `local_folder`, `screenshot`, `screenshot_sha256`, `html_sha256`, `http_status`, `captured_utc`, `subfolder_count`, `file_count` | evidence of the captured page |
| `download`, `download_path`, `download_size`, `download_sha256`, `download_utc` | files: `downloaded (tree)` / `downloaded (flat)` / `pending`, from the download state |
| `listed_size`, `size_bytes`, `listed_date`, `listed_date_iso` | files: size and date as the listing showed them, and the same in bytes and as `YYYY-MM-DD HH:MM` (see [below](#size-and-date-of-listed-files)). Folders: `listed_size` and `size_bytes` are the total of the files below; totals are written in decimal units (1 GB = 10^9 bytes) |
| `files_below`, `files_below_with_size` | folders: files anywhere below the folder, and how many of them showed a size, so you can tell how complete the total is |

A capture run only sees downloads in the default `__downloads` folder; downloads made with `--download-dir` elsewhere show up when the tree is rebuilt by a download run.

Remote names are adjusted to what Windows allows: forbidden characters become `_`, reserved names like `CON` get a leading `_`, and very long names are shortened with a hash. When two remote folders would land in the same local folder (`Docs/` and `docs/`), the second gets a `~hash` suffix. The original URL is always in `__page.json`.

Remote names are also stripped of control characters and of the invisible direction marks (U+202E and similar) that can make a file named `invoice` + U+202E + `fdp.exe` look like `invoiceexe.pdf`: they become `_`. A folder name that ends in `.{GUID}` (for example `Invoices.{21EC2020-3AEA-1069-A2DD-08002B30309D}`, which Explorer would open as the Control Panel) gets a trailing `_`. This only applies to folders and files saved from version 1.5 on; earlier ones keep their names.

Files that were already in the output folder before the first run are not touched. Since they don't follow the `__page.*` naming, the script does not count them as captured.

### Size and date of listed files

Most listings show a size and a date next to each file: Apache and nginx index pages, lighttpd, and the tables and lists of most leak site file browsers. The tool reads them from the text around each file link (the rest of its table row or list item, or the text after it) and keeps them twice: as shown, and parsed.

- Sizes like `1.2M`, `245K`, `4,2 GB`, `1,234 KB`, `1.536,5 KB` and `1,234,567 bytes` are understood. A single separator followed by exactly three digits is read as a thousands separator, so `1,234 KB` is 1234 KB. K, M, G and T are read as powers of 1024, as Apache and nginx use them; a site that means powers of 1000 makes the bytes a few percent too high. A plain number counts as bytes only when a date is next to it (nginx with exact sizes).
- Dates like `2024-03-01 10:15`, `01-Mar-2024 10:15`, `2024-Mar-01 10:15:33` and `Mar 4, 2024 2:22 PM` also get an ISO form. `03/04/2024` is kept only as shown, since day and month cannot be told apart. The time zone is the server's and is not known.
- Nothing is invented: when a listing shows no size or no date, the field stays empty, and folder totals say how many files they cover.

The run summary, `_tree.csv` and `_report.xml` then say how much was published without downloading anything, for example `340.2 GB listed (12000 of 12340 files show a size)`, and `_report.xml` adds the totals per file type.

**Captures made before 1.6** have no size or date in their `__page.json` records. These are not changed: the tool reads the sizes and dates again from the saved `__page_dom.html` (or `__page.html`), but only after checking that its SHA-256 still matches the one in the record. A page whose hash does not match is not used, and the log says so. This happens once per page; the result is kept in `_records_cache.json`.

### Recapture: what changed since the last capture

Leak sites often publish in waves: a sample first, the rest when the countdown ends. A normal run skips pages it already has, so a folder that fills up later is not seen. Run with `--recapture` on the same output folder to visit every page again:

```
python ransomware_leak_site_snapshot.py --dest leak_capture --url http://xxxxx.onion/path/ --recapture
```

- Every page is captured again. The new screenshot, HTML and record go next to the old ones, with the time in the name (`__page_20261212T090412Z.json`). Old files are never touched.
- Folders that are new on the site are followed as usual.
- If the recapture stops (Ctrl+C, Tor, `--max-pages`), run again on the same folder to carry on; `--recapture` is not needed for that. Passing it again only starts a new recapture once the current one is finished.
- At the end, `_changes_<start time>.csv` compares, for every folder, its latest version from before the recapture with the one just captured. The name holds the UTC start time of the recapture.

| `change` | Meaning |
| --- | --- |
| `folder_added` | folder seen for the first time |
| `folder_not_seen` | folder captured before and not this time; `note` says why: the HTTP error or failure, `no longer linked from its parent folder`, or that its parent was not seen either |
| `file_added` | listed now, not before |
| `file_removed` | listed before, not in the new listing of the same folder |
| `file_changed` | listed both times, with a different size or date |
| `file_not_seen` | listed before, in a folder not seen this time: whether it is gone cannot be told |

Each row has the size and date listed now and before, and `seen_before_utc` / `seen_now_utc`: when each version of the folder was captured. So "what was published since Tuesday" is the `file_added` rows of the recaptures made after Tuesday, and `seen_before_utc` bounds when it went up. The log and the closing pop-up give the totals, for example `3 files added (345.0 GB listed), 1 removed`.

### `_report.xml`: portable report with integrity check

Re-hashing every saved file can take hours on a large capture, so it is done only when you ask:

- At the start of every capture and download run the tool asks `At the end of this run, re-hash every saved file and rebuild _report.xml? [y/N]` (a dialog box when started from the menu). Answer `y` and the report is rebuilt at the end of the run, also after Ctrl+C, a Tor outage or a full disk. The default is no: during partial runs you skip it, and the log says the report was left as it was. With no console to answer from (input redirected or closed) the answer is no.
- `--report` (menu: **Report**) does only that: it reads the output folder, re-hashes every saved file and rebuilds `_tree.csv` and `_report.xml`. It needs no Tor and contacts nothing, so you can run it after the last capture or download, or on another machine that has the folder.

The report is plain UTF-8 XML with no DTD or stylesheet, so it opens in a browser, in Excel (*Data > From XML*) or in any other tool, and can travel with the case file.

To build it, the tool hashes **every** saved file again and compares the result with the SHA-256 written when the file was saved. There is no cache for this on purpose, so on a large capture it takes a while. Every 10 seconds the console shows how far it is, for example `re-hashing: 1200 of 8000 files, 140.0 GB of 520.0 GB`, and at the end how long it took. The report is derived data, not evidence: delete it and it comes back at the next run.

| Element | Content |
| --- | --- |
| `capture` | output folder, start URL, scope, download folder |
| `sessions/session` | one per `_session_*.json`: mode (`capture`, `recapture` or `download`), start time, Tor check result and exit IP, browser, operator host and user |
| `summary` | number of folders by status, files listed (with how many show a size, and their total) and downloaded, and the totals of every integrity result |
| `by_extension/ext` | for every file type: files, how many show a size, total bytes and size, largest first |
| `folders/folder` | same fields as the folder rows of `_tree.csv`, plus `files_below` and `bytes_below`; inside, one `record` per `__page.json` of that folder, and inside that one `artifact` per saved file |
| `files/file` | every file the listings showed, with `status` (`listed` or `unlisted`, as in `_tree.csv`) and its listed size and date; inside, one `download` per copy downloaded |
| `incomplete/item` | files left by interrupted runs, with the reason (see below). They are only listed, never deleted |

Each `artifact` and `download` has `path`, `sha256_recorded`, `sha256_now`, `size` and `integrity`:

| `integrity` | Meaning |
| --- | --- |
| `verified` | the file hashes to the value recorded when it was saved |
| `modified` | the file is there but its hash is different |
| `missing` | the file is not there |
| `unrecorded` | no hash was recorded for it, so it cannot be checked |
| `link`, `invalid_path` | not checked: the file is a link, or its recorded path is not a plain path inside the folder |

`incomplete` lists `.part` and `.tmp` files of the tool, `__page.png`/`.html` files that no `__page.json` names (the save stopped before the record was written), page records that cannot be read, and files in the download folder that `_download_state.json` does not know (the run stopped before saving its state).

> [!IMPORTANT]
> A `verified` result means the file has not changed since the tool hashed it. It says nothing about whether the site showed the same thing to everyone, and the report itself is not signed: anyone who can write to the folder can also rewrite the records and the report. If that matters, copy the hashes you rely on somewhere outside the folder (a ticket, an email, the case notes) when the capture ends.

## Hardening

A leak site is hostile ground: its pages, file names and headers are written by the people who published the data. On top of [Tor and leaks](#tor-and-leaks) and of how [downloaded files are handled](#how-downloaded-files-are-handled), the tool does the following.

| Risk | What the tool does |
| --- | --- |
| A page's JavaScript calls services on your machine or network (`127.0.0.1`, `192.168.x.x`, the Tor control port) | Loopback traffic is sent through Tor, which refuses it. In capture mode every request the page makes to a loopback, private or link-local address, to `localhost` or to a scheme other than http(s), data and blob is blocked and logged. Service workers are blocked and no browser permission is granted |
| Names written to make Excel run a formula | Cells starting with `= + - @`, tab or CR get a leading `'` in every CSV |
| Names that hide their extension or contain control characters | Direction marks and control characters become `_` in local names; in the console and in `_capture.log` they are shown as escapes (`\x1b`, `\u202e`), so they cannot rewrite the terminal |
| Reserved Windows names | `CON`, `NUL`, `COM1`, `CONIN$`, `COM¹` and the like get a leading `_` |
| Files and folders that Explorer acts on just by showing them | Downloaded files with a shell-parsed or executable extension get `.download` appended; folder names ending in `.{GUID}` get a trailing `_` |
| A malformed link or header meant to break the crawl | Links and `<base href>` values that cannot be parsed are skipped; numbers in headers are read with ASCII digits only. Any other unexpected error on a page marks that page `failed` and the crawl goes on, so one page can never block every resume |
| Writing outside the output folder | Before any folder is created or written, its real path, with links and junctions resolved, must lie inside the output or download folder; otherwise the page or file is skipped as `unsafe_path`. Folder walks never follow links or junctions. A progress file whose folder names contain `..` or separators is refused |
| A damaged or edited progress file | `_capture_state.json` and `_download_state.json` are checked when read. If one is unusable the run stops with a message saying which file and what to do, and the file is left as it is |
| A server that never lets go | `Retry-After` is honoured up to 10 minutes. A directory page over 50 MB is not saved (`too_large`). A download is stopped over 20 GB, after 5 minutes without data or after 6 hours. If free disk space drops below 1 GB, also in the middle of a download, the run saves its progress and stops (exit code 4) |
| Truncated evidence after a crash | Every page file goes to `.part`, is flushed to disk, renamed without replacing anything, then read back and hashed; a mismatch means the page is captured again. The `__page.json` record is written last, so a record only exists if all its files are complete |

## Options

<details>
<summary><b>Capture options</b></summary>

| Option | Default | What it does |
|---|---|---|
| `--dest PATH` | asked at startup | Output folder |
| `--url URL` | asked at startup | Start URL |
| `--max-depth N` | 50 | Deepest folder level followed, as a guard against link loops |
| `--max-pages N` | 0 (no limit) | Stop after N pages in this run |
| `--no-js` | off | Turn JavaScript off on the site |
| `--extensionless-dirs` | off | Treat in-scope links with no trailing `/` and no file extension as folders |
| `--no-retry-failed` | off | Skip pages that failed in earlier runs instead of trying them again |
| `--recapture` | off | Visit every page again, also those already captured; see [Recapture](#recapture-what-changed-since-the-last-capture) |

Pages that failed in an earlier run are retried automatically unless you pass `--no-retry-failed`.

</details>

<details>
<summary><b>Download options</b></summary>

| Option | Default | What it does |
|---|---|---|
| `--download` | off | Download mode: choose files from the capture in `--dest` and download them |
| `--url URL` | asked in the window | The site's start URL **now**; may differ from the one used for the capture |
| `--selection FILE` | none | A saved group of files (`.json` or `.txt`); skips the selection window |
| `--layout tree\|flat` | `tree` | Rebuild the folders 1:1, or put every file in one folder |
| `--download-dir PATH` | `__downloads` inside `--dest` | Where downloaded files go |
| `--redownload` | off | Download again files already downloaded in that layout |
| `--report` | off | Only rebuild `_tree.csv` and `_report.xml` from `--dest`, re-hashing every saved file. Offline: no Tor, nothing fetched. With `--download-dir` if the downloads are not in the default folder |

</details>

<details>
<summary><b>Tor, browser and general options</b> (both modes)</summary>

| Option | Default | What it does |
|---|---|---|
| `--tor-host HOST` | `127.0.0.1` | Host of the Tor SOCKS proxy |
| `--tor-port PORT` | 9150, then 9050 | Port of the Tor SOCKS proxy |
| `--timeout SEC` | 120 | Page load timeout |
| `--attempts N` | 4 | Attempts per page or file before it is marked failed |
| `--delay SEC` | 2 | Pause between pages or files |
| `--headed` | off | Show the browser window |
| `--pause-first` | off | Open the start page and wait for Enter before starting |
| `--skip-tor-check` | off | Don't query `check.torproject.org` at startup. Useful if that site is down; `.onion` addresses still only resolve through Tor |
| `--tor-wait-max SEC` | 900 | How long to wait for Tor to come back after a disconnect before saving and exiting |
| `-v`, `--verbose` | off | Also log HTTP status and content type of each response, every link found and whether it was followed, `Retry-After` waits and state saves |

If Tor goes away mid-run, the script waits for it to come back (15 minutes by default, see `--tor-wait-max`), then saves and exits. It leaves 401, 403 and 451 responses alone: they are logged and never retried. On 429 and 503 it waits, honouring `Retry-After`, and tries again.

</details>

## Tor and leaks

When a proxy is set, Chromium starts with `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, so no hostname is resolved locally, and WebRTC is limited to the proxy.

> [!IMPORTANT]
> Plain Chromium is still not Tor Browser: its fingerprint is that of a normal headless Chrome. For documenting a site this does not matter. If you need anonymity against the site operator, this is the wrong tool.

## Limits

- Folders are found through `<a href>` links ending in `/`, the way Apache and nginx index pages and most leak site file browsers work. Sites that move between folders only with JavaScript buttons, or with query parameters (`?path=...`), are not covered. Query strings are dropped on purpose, otherwise sort links like `?C=N;O=D` would produce duplicate pages.
- Full-page screenshots of very long listings can hit Chromium's size limit. When that happens the script falls back to the visible area and notes it in the JSON.
- A page interrupted halfway through saving is captured again on resume, and the files of the interrupted attempt stay where they are, listed in `_report.xml`. A page whose save finished but whose progress was not yet stored is not captured again.
- Directory pages over 50 MB are not saved. Very large pages usually hit `--timeout` before that and are marked failed.
- The run stops when less than 1 GB is free on the disk of the output or download folder.
- If a download run stops after a file is saved but before its state is stored, the next run downloads that file again with a timestamp suffix. The first copy shows up in `_report.xml` under `incomplete`.
- Pages are fetched one at a time. Over Tor, expect a few seconds per page.
- Download mode only knows the files the capture listed. Sizes are known before downloading only as far as the listing showed them.
- After the captcha, `--pause-first` downloads in a headless browser with the cookies and user agent of the window. A captcha that also checks other details of the browser (Client Hints, the headless fingerprint) will ask again from the first file, and the run stops. Downloading in a visible browser is not an option: its PDF viewer would keep PDFs from being saved.
- The checks for files that are not what the site sent only cover files shown in the tab. A file the browser downloads is saved as it arrived; if the site serves an HTML error page with a non-HTML content type and the browser downloads it, only the size note can give it away, and only when the listing showed a size.
- A recapture visits the whole site again over Tor, so it takes as long as the first capture. Changes are found per folder by comparing listings: a file moved to another folder shows up as removed in one and added in the other.
- A folder that disappears stays `captured` in `_tree.csv` (its pages are still evidence). It is reported as `folder_not_seen` in every `_changes` file until it comes back.
- Sizes and dates are read from the text next to each file link. A listing that shows them in an unusual way (a tooltip, an image, a column far from the link in a page with several links per row) leaves them empty.
- A download that breaks halfway starts again from zero on the next attempt; very large files over an unstable circuit may need several runs.
- While Chromium downloads a file, it keeps it in `__downloads/_incoming/` until the transfer ends. Then the file is copied to its place and the incoming copy is deleted.
- The download limits (20 GB, 5 minutes without data, 6 hours, 50 MB for files shown inline) are fixed in the script. Change the constants at its top if a case needs more.

## License

[MIT](LICENSE). The license grants the rights to use, copy and modify the code; it does not authorise any particular use of it. The [disclaimer](#disclaimer) above still applies.
