# !!!! Disclaimer !!!!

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

# ransomware-leak-site-snapshot

Documents a ransomware leak site on Tor: takes a full-page screenshot and saves the HTML of every directory page under a start URL, and rebuilds the same folder tree locally. The capture never downloads the leaked files. A separate download mode lets you fetch chosen files later, if you are authorised to; see [Selective download](#selective-download).

It is meant for incident response work. When a client's data turns up on a ransomware group's leak site, someone has to record what is published, where, and when. Clicking through hundreds of folders in Tor Browser and saving each page by hand is slow. This script does it unattended.

## What it does

- Asks for the start URL when it starts. The address of a leak site changes often, so nothing is hardcoded.
- Drives headless Chromium (via [Playwright](https://playwright.dev/python/)) through the SOCKS proxy of Tor Browser or of a `tor` service.
- Follows links to subfolders, recursively, as long as they stay on the same host and under the start path.
- For each folder, saves a full-page PNG, the HTML as the server sent it, the HTML after rendering, and a JSON record with the URL, UTC and local timestamps, HTTP status and SHA-256 of every saved file.
- Lists the files it sees in that JSON (name and URL) but never opens them. Downloads are switched off in the browser.
- Never overwrites a file. If a name is taken, the new copy gets a timestamp suffix.
- Saves progress after every page. Stop it with Ctrl+C, a crash or a dropped Tor circuit, run it again, and it carries on where it stopped.
- Leaves 401, 403 and 451 responses alone: they are logged and never retried. On 429 and 503 it waits, honouring `Retry-After`, and tries again.

## Requirements

- Python 3.9 or newer
- [Tor Browser](https://www.torproject.org/download/), running and connected, or a `tor` service listening on 9050

## Install

Windows (PowerShell):

```powershell
mkdir C:\Tools\ransomware-leak-site-snapshot; cd C:\Tools\ransomware-leak-site-snapshot
# put ransomware_leak_site_snapshot.py here
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install playwright
python -m playwright install chromium
```

If PowerShell refuses to run `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

Linux and macOS:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install playwright
python -m playwright install chromium
```

## Usage

Open Tor Browser, click Connect and leave it open. Then start the script in one of two ways.

### Menu

Run it with no arguments, or double-click the file on Windows:

```sh
python ransomware_leak_site_snapshot.py
```

A double-click uses the Python that Windows associates with `.py` files, not the one in `.venv`, so it only works if Playwright is installed there too (`py -m pip install playwright` and `py -m playwright install chromium`). Otherwise activate `.venv` and run the command above.

A window asks what you want to do:

- **Capture**: shows the capture options (start URL, output folder, Tor, timeouts and the rest of the table below).
- **Download files from a capture**: shows only what download mode needs: the output folder of an earlier capture, the current start URL (it can stay empty and be given later), layout, download folder and the Tor settings. Then the selection window opens, see [Selective download](#selective-download).

Each form has a Browse button for folders, a Back button and a Start button. The window closes when you press Start, and the log shows in the console. When the run ends, the console stays open until you press Enter.

On Linux the menu needs Tk (`sudo apt install python3-tk` on Debian and Ubuntu). Without it, the script falls back to asking for the URL and folder in the console.

### Command line

Pass any option and the menu is skipped, so the script can run one-shot or from a batch file:

```sh
python ransomware_leak_site_snapshot.py --url http://xxxxx.onion/path/ --dest "D:\cases\acme\leak_capture"
```

If `--url` or `--dest` is missing, the script asks for it in the console.

Either way, it finds Tor on 9150 or 9050, checks through `check.torproject.org` that traffic really leaves via Tor, and starts crawling.

To resume, run the same command again. Progress is stored by path relative to the start URL, so a resume also works after the `.onion` address changes, as long as the folder tree is the same.

If the site puts a queue page or a captcha in front of the listing, use `--pause-first`. The browser opens visibly on the start page, you get through it yourself, press Enter, and the crawl continues with that session's cookies. The script does not try to solve or skip these pages.

### Options

| Option | Default | What it does |
|---|---|---|
| `--dest PATH` | asked at startup | Output folder |
| `--url URL` | asked at startup | Start URL |
| `--tor-host HOST` | `127.0.0.1` | Host of the Tor SOCKS proxy |
| `--tor-port PORT` | 9150, then 9050 | Port of the Tor SOCKS proxy |
| `--timeout SEC` | 120 | Page load timeout |
| `--attempts N` | 4 | Attempts per page before it is marked failed |
| `--delay SEC` | 2 | Pause between pages |
| `--max-depth N` | 50 | Deepest folder level followed, as a guard against link loops |
| `--max-pages N` | 0 (no limit) | Stop after N pages in this run |
| `--headed` | off | Show the browser window |
| `--pause-first` | off | Open the start page and wait for Enter before crawling |
| `--no-js` | off | Turn JavaScript off on the site |
| `--extensionless-dirs` | off | Treat in-scope links with no trailing `/` and no file extension as folders |
| `--no-retry-failed` | off | Skip pages that failed in earlier runs instead of trying them again |
| `--skip-tor-check` | off | Don't query `check.torproject.org` at startup. Useful if that site is down; `.onion` addresses still only resolve through Tor |
| `--tor-wait-max SEC` | 900 | How long to wait for Tor to come back after a disconnect before saving and exiting |
| `-v`, `--verbose` | off | Also log HTTP status and content type of each response, every link found and whether it was followed, `Retry-After` waits and state saves |
| `--download` | off | Download mode, see [Selective download](#selective-download) |
| `--selection FILE` | none | Download mode: a saved group of files; skips the selection window |
| `--layout tree\|flat` | `tree` | Download mode: rebuild the folders 1:1, or put every file in one folder |
| `--download-dir PATH` | `__downloads` inside `--dest` | Download mode: where downloaded files go |
| `--redownload` | off | Download mode: download again files already downloaded in that layout |

Pages that failed in an earlier run are retried automatically unless you pass `--no-retry-failed`. If Tor goes away mid-run, the script waits for it to come back (15 minutes by default, see `--tor-wait-max`), then saves and exits.

## Output

```
leak_capture/
├── _capture_state.json        progress, used for resume
├── _capture_index.csv         one row per page, with hashes (semicolon-separated)
├── _file_list.csv             one row per file listed on any page, with its folder and URL (semicolon-separated);
│                              if missing at start, it is rebuilt from the __page.json files already saved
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
│   └── 2023/
│       └── ...
├── _selections/               saved groups of files (download mode)
└── __downloads/               download mode only
    ├── _download_state.json   what was downloaded, what is left
    ├── _download_manifest.csv one row per file: path, URL, size, SHA-256, result
    ├── _session_....json
    ├── tree/                  layout 1: the folder tree, holding only the chosen files
    │   └── Finance/2023/invoice.pdf
    └── flat/                  layout 2: every chosen file in one folder
        └── invoice.pdf
```

Remote names are adjusted to what Windows allows: forbidden characters become `_`, reserved names like `CON` get a leading `_`, and very long names are shortened with a hash. When two remote folders would land in the same local folder (`Docs/` and `docs/`), the second gets a `~hash` suffix. The original URL is always in `__page.json`.

Files that were already in the output folder before the first run are not touched. Since they don't follow the `__page.*` naming, the script does not count them as captured.

## Selective download

After a capture, the output folder holds the whole tree: every folder and every file the listings showed. Download mode reads that offline and lets you choose which files to fetch. The site's address can change in the meantime: you give the current start URL, and each file is looked up by its path below it.

```sh
python ransomware_leak_site_snapshot.py --download --dest "D:\cases\acme\leak_capture"
```

From the menu, press **Download files from a capture**, choose the output folder of the capture and press Start. The URL can stay empty: it is asked later.

A window shows the folder tree:

- **Tick** the box next to a folder or file. A folder ticks or unticks everything under it; a half-filled box means part of it is chosen.
- **Filters**: choose one or more file types from the list (with how many files each has) and/or a name pattern such as `*invoice*`, then *Select matching* or *Deselect matching*. Tick *Only inside the highlighted folder* to limit it to one branch.
- **Groups**: *Save group* stores the current selection in `_selections/<name>.json` in the output folder; *Load group* brings it back, replacing or adding to the selection. Groups hold paths, not addresses, so they keep working when the address changes.
- **Download...** asks for the current start URL, the layout and the download folder:
  1. **Rebuild the folder tree**: `__downloads/tree/` gets the same folders as the capture, but only those on the way to a chosen file, and they hold only the chosen files.
  2. **Files only**: every file goes in `__downloads/flat/`. Two files with the same name: the second gets a `~hash` suffix. The original path is always in the manifest.

Without a window, list the files in a group file (JSON from *Save group*, or a `.txt` with one path per line, as in the `file_rel` column of the manifest):

```sh
python ransomware_leak_site_snapshot.py --download --dest "D:\cases\acme\leak_capture" --selection "D:\cases\acme\leak_capture\_selections\finance.json" --layout flat --url http://yyyyy.onion/path/
```

How the files are handled:

- Downloads go through the same Tor proxy, with the same checks, as the capture.
- In the browser, JavaScript is off and nothing but the requested file is loaded, so a file shown in the tab (text, HTML, images) cannot run code or pull in anything else.
- Files are only written to disk: never opened, run or extracted. On Windows each file gets the "downloaded from the internet" mark, so opening it shows a warning.
- A file is written as `.part` and renamed when complete. Nothing is ever overwritten: a second copy gets a timestamp suffix.
- If the server returns an HTML page where a file was expected (an error page served with status 200), nothing is saved and the file is marked `suspect`.
- `_download_manifest.csv` gets a row for every file: time, path on the site, URL used, local path, size, SHA-256, content type, HTTP status and result (`ok`, `suspect`, `denied`, `http_error`, `failed`).
- `_download_state.json` remembers what was downloaded and what is left. Stop with Ctrl+C and start again: files already downloaded are marked in the window and skipped, and those left over are preselected.

If the site asks for a captcha, add `--pause-first`: the browser opens visibly with JavaScript on, you get through, press Enter, and the download carries on without JavaScript using that session's cookies.

## Tor and leaks

When a proxy is set, Chromium starts with `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, so no hostname is resolved locally, and WebRTC is limited to the proxy. Plain Chromium is still not Tor Browser: its fingerprint is that of a normal headless Chrome. For documenting a site this does not matter. If you need anonymity against the site operator, this is the wrong tool.

## Limits

- Folders are found through `<a href>` links ending in `/`, the way Apache and nginx index pages and most leak site file browsers work. Sites that move between folders only with JavaScript buttons, or with query parameters (`?path=...`), are not covered. Query strings are dropped on purpose, otherwise sort links like `?C=N;O=D` would produce duplicate pages.
- Full-page screenshots of very long listings can hit Chromium's size limit. When that happens the script falls back to the visible area and notes it in the JSON.
- A page interrupted halfway through saving is captured again on resume. The second copy gets a timestamp suffix next to the first.
- Pages are fetched one at a time. Over Tor, expect a few seconds per page.
- Download mode only knows the files the capture listed. File sizes are not known before downloading.
- A download that breaks halfway starts again from zero on the next attempt; very large files over an unstable circuit may need several runs.
- While Chromium downloads a file, it keeps it in its temporary folder until the transfer ends. Then the file is copied to the download folder.

## License

[MIT](LICENSE). The license grants the rights to use, copy and modify the code; it does not authorise any particular use of it. The disclaimer at the top of this README still applies.
