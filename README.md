# wsusscn2.cab tracker

A running history of Microsoft's WSUS offline scan file
([wsusscn2.cab](https://go.microsoft.com/fwlink/?LinkID=74689)). Microsoft publishes no
release history for this file, so this repo builds one.

## How it works

A GitHub Actions job (`.github/workflows/track-scancab.yml`) runs every 5 minutes:

1. **Quick check** (`ScanCabTracker.ps1`): a HEAD request, with no download, reads the server's
   `Last-Modified`, size, ETag and which CDN edge answered.
2. **Full analysis** (`analyze_scancab.py`): runs only when a new modification date appears.
   It downloads the ~700 MB cab and records hashes, the signature, Microsoft's internal build
   date, and a list of every update in it, then diffs that list against the previous release.

## Files

| File | Contents |
|---|---|
| `modifications.csv` | One row per new file modification date/time: when Microsoft's file changed, when it was first seen, and the previous values. |
| `releases.csv` | One row per analyzed release: SHA-256 and SHA-1, Authenticode signer, certificate thumbprint, signing time and Windows verification result, internal build date (`BuildDateUtc`), hours from build/signing to publication, package ID/version, update counts, and how many updates were added, removed, revised or newly superseded. |
| `updates.csv` | Every classified update in the current cab: KB, title, classification, products, revision, MSRC severity, OS build number (`ReleaseVersion`), superseded flag. Overwritten each release, so git history keeps every past snapshot. |
| [`CHANGELOG.md`](CHANGELOG.md) | **Start here.** Every release, newest first, with change counts and a link to its report. |
| `changes/<date>.md` | Change report for one release: its metadata (dates, hashes, signature, package ID, counts) side by side with the previous cab's, then every update added, revised, newly superseded or removed, by KB, title, classification, severity and product. |
| `changes/<date>.csv` | The same per-update differences as CSV, with update IDs and the previous revision number. |
| `failures.csv` | Checks that failed, or that got an older copy from a CDN edge (`StaleEdge`). |
| [`last-check.json`](https://github.com/strosien/wsusscn2-cab-tracker/blob/status/last-check.json) | The most recent check: `Success` (true/false), `Result`, `Error`, and `LastSuccessUtc` (when a check last succeeded). On a failed check the file details are the last known values. Kept on the `status` branch and overwritten every 5 minutes, so routine checks never add commits to `main`. |

## Notes

- Times ending in `Z` are UTC; `*Local` columns are US Eastern.
- The first row of `modifications.csv`, and the first row of `releases.csv`, describe the file
  as it was when tracking began on 2026-12-18. They are not detected releases, and the first
  release has no `changes` file.
- A change is recorded only when `Last-Modified` is newer than anything already logged, so a
  CDN edge briefly serving an older copy can't create a false change.
- GitHub can start scheduled runs a few minutes late, or skip some under heavy load.
- History of every check made before the switch to 5-minute checks is in `checks.csv` in the
  git history (removed 2026-12-18).
