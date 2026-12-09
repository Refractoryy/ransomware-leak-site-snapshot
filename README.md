# !!!! Disclaimer !!!!

This project is provided for informational purposes only, as is, without any warranty. The author accepts no liability for how it is used or for any damage that follows from its use.

Use it only on systems and data you are authorised to access, for example under a signed incident response engagement, and check the laws that apply to you before you run it. Visiting a leak site and keeping copies of its pages may have legal implications in your jurisdiction.

# ransomware-leak-site-snapshot

Documents a ransomware leak site on Tor: takes a full-page screenshot and saves the HTML of every directory page under a start URL, and rebuilds the same folder tree locally. The leaked files themselves are never downloaded.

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

A window opens with a field or checkbox for every option listed below, a Browse button for the output folder and a Start button. The window closes when you press Start, and the crawl log shows in the console. When the run ends, the console stays open until you press Enter.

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
└── Finance/
    ├── __page.png
    ├── __page.html
    ├── __page_dom.html
    ├── __page.json
    └── 2023/
        └── ...
```

Remote names are adjusted to what Windows allows: forbidden characters become `_`, reserved names like `CON` get a leading `_`, and very long names are shortened with a hash. When two remote folders would land in the same local folder (`Docs/` and `docs/`), the second gets a `~hash` suffix. The original URL is always in `__page.json`.

Files that were already in the output folder before the first run are not touched. Since they don't follow the `__page.*` naming, the script does not count them as captured.

## Tor and leaks

When a proxy is set, Chromium starts with `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, so no hostname is resolved locally, and WebRTC is limited to the proxy. Plain Chromium is still not Tor Browser: its fingerprint is that of a normal headless Chrome. For documenting a site this does not matter. If you need anonymity against the site operator, this is the wrong tool.

## Limits

- Folders are found through `<a href>` links ending in `/`, the way Apache and nginx index pages and most leak site file browsers work. Sites that move between folders only with JavaScript buttons, or with query parameters (`?path=...`), are not covered. Query strings are dropped on purpose, otherwise sort links like `?C=N;O=D` would produce duplicate pages.
- Full-page screenshots of very long listings can hit Chromium's size limit. When that happens the script falls back to the visible area and notes it in the JSON.
- A page interrupted halfway through saving is captured again on resume. The second copy gets a timestamp suffix next to the first.
- Pages are fetched one at a time. Over Tor, expect a few seconds per page.
