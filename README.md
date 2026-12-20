# Space-Analyzer

A Windows storage analyzer with a local browser dashboard and an unattended CLI. This is an unsigned development build. Validate it on disposable data before using file operations. Windows APIs and PowerShell adapters need testing on the target machine.

## Start

Extract the package for your Windows architecture (x86 for 32-bit, x64 for 64-bit). Double-click Space-Analyzer.exe. Leave its console open while working. If the browser does not start, open the private address printed there. Close the console to stop the local server. No external dashboard service is required. Keep the session URL private and use a normal user account.

Choose Browse or enter one absolute path per line. Start with a small folder. Choose a size scan, optional owner/ACL/alternate stream inspection, or a hash scan. A literal content search reads file bytes, case sensitively, without decoding documents. Avoid overlapping roots or alternate spellings of the same share.

- Click folder names or chart segments to drill down. Charts normalize the largest displayed items only. The 3D option is a perspective view of the same treemap.
- Select columns and click headings to sort. Disk is allocated bytes of primary file streams. Saved % compares allocation with logical size and reflects sparseness and cluster rounding as well as compression. -1 means unknown allocation. ADS names and sizes are reported separately. Windows permissions are raw SDDL, not an effective-access calculation.
- A linked file contributes bytes to the first path in lexical order. Aliases count as paths but add no bytes to ancestor totals. Folder metadata, inaccessible items and reparse points are excluded. Review warnings before relying on totals. File changes during scanning can affect results.
- Path search accepts * and ? wildcards. Regex uses JavaScript syntax. Owner and ACL searches use captured metadata. SHA-256 and MD5 hash local candidates of equal length. Prefer SHA-256. Content and hash scans are separate.
- Snapshot saves full JSON. Rescan the same paths, then Compare with that JSON for before/after file sizes and signed byte changes. Use unfiltered scans for comparisons.
- CSV and expandable HTML export the current result set. Excel exports the entire scan without Office. Print / PDF uses the current rendered page and chart. Reports may contain sensitive paths, permissions and message subjects. Treat CSV files from untrusted sources cautiously when importing into spreadsheet tools.

## Sources

| Input example | Requirements |
|---|---|
| `C:\`, `E:\Photos`, `\\server\share` | Accessible Windows filesystem or mapped drive. Mount VHD/VHDX in Windows first. Go and extended Windows paths support long scans, though shell operations may still have limits. |
| `rclone:work:folder` | Install rclone on PATH and configure a trusted remote named work. Use the OneDrive backend for SharePoint, S3 with versions enabled for object history, Azure Blob, Drive, WebDAV or SFTP over SSH. Rclone handles authentication. |
| `outlook:Mailbox display name` | Experimental. Classic Outlook with the store open in the current profile. Reads item subjects, sizes and identifiers. |
| `mtp:Phone display name` | Experimental. Unlocked MTP device in This PC with file transfer enabled. |

Remote adapters are inventory-only. They require reported file sizes and do not support hashing, content search, native ACLs or mutations. S3 versions appear as rclone versioned names. Configure only trusted remotes. Windows PowerShell is required for the picker, recycle, MTP, Outlook and integration helpers.

## File operations

Selections persist across pages and views until rescan or successful operation. Copy and ZIP flatten selected filenames and transfer the primary data stream only. Use an empty destination. Move is same-volume. Regex rename uses Go regexp and replacements like `$1`. Changes can partially complete. Inspect destinations after errors. Recycle uses Windows shell behavior, which may permanently remove files if recycling is unavailable.

For hardlinks on NTFS, run SHA-256, open a duplicate group and select the keeper first. Choose the link type and review changes. The app rehashes, checks permissions, rejects existing multi-link files and named streams, and retains originals as `.space-backup-*` files. Inspect links and independently back up data before manually removing recovery files to reclaim space. Edits through linked names affect the same content. Symbolic links require Windows privileges and break if their target moves. Use only on trusted, idle directories. Concurrent changes between checks and operations are unsafe.

## Automation

Run in PowerShell. Put options before paths. Output files are overwritten. JSON is the default. Exit 0 indicates completion, 1 indicates errors or skipped entries, and 2 indicates the logical byte threshold was reached without errors.

```powershell
.\Space-Analyzer.exe -out D:\Reports\scan.xlsx -alert 10737418240 C:\Users
.\Space-Analyzer.exe -out D:\Reports\data.csv -filter '(?i)\.log$' C:\Logs \\server\logs
.\Space-Analyzer.exe -hash sha256 -out D:\Reports\index.json C:\Data
.\Space-Analyzer.exe -security -out D:\Reports\permissions.xml C:\Data
.\Space-Analyzer.exe -content invoice -out D:\Reports\matches.txt C:\Data
```

Optional Windows helpers, run individually after reviewing windows.ps1. Schedule registers a daily 9 AM task for a local folder under the current user. Inspect Task Scheduler results for thresholds. Email opens a classic Outlook draft for manual review and sending. Explorer adds an Analyze storage verb to the current user's drive and directory menus. Use RemoveExplorer to unregister it.

```powershell
.\windows.ps1 Schedule -Path C:\Data -Report D:\Reports\daily.xlsx -AlertBytes 10737418240
.\windows.ps1 Email -Report D:\Reports\daily.xlsx -Recipient admin@example.org
.\windows.ps1 Explorer
```

## Development

Use Go 1.25.5 or newer. Run `go test ./...`, `go vet ./...` and `go build -o Space-Analyzer.exe .`. Linux builds support local development. With Chromium and Python Playwright installed, run `python tests/browser.py ./Space-Analyzer.exe` on Linux. Run `./package.sh` under Linux with zip to create both Windows archives. The Windows CI workflow targets both architectures.

This version keeps metadata in memory and sends the full scan to the browser. Very large inventories may exceed memory, especially on x86. Browser numbers lose integer precision beyond 2^53 bytes. It does not discover network hosts, resolve AD group membership, parse unmounted images, provide a full native Explorer menu or deliver unattended email. Cloud APIs are accessed via rclone. No production-scale performance or compatibility certification is implied.

See LICENSE for GPL terms.
