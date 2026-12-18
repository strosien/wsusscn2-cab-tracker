# wsusscn2.cab tracker

Hourly record of Microsoft's WSUS offline scan file
([wsusscn2.cab](https://go.microsoft.com/fwlink/?LinkID=74689)). Microsoft publishes no
release history for this file, so this repo builds one.

A GitHub Actions job (`.github/workflows/track-scancab.yml`) runs `ScanCabTracker.ps1` every
hour. The script sends a HEAD request (it does not download the file) and records the server's
`Last-Modified`, `Content-Length` and `ETag`.

| File | Contents |
|---|---|
| `modifications.csv` | One row per new file modification date/time: when Microsoft's file changed, when it was first seen, and the previous values. |
| `checks.csv` | One row per hourly check, including failures. |

Notes
- Times ending in `Z` are UTC; `*Local` columns are US Eastern.
- The first row of `modifications.csv` is the date the file had when tracking began, not a detected release.
- A change is recorded only when `Last-Modified` is newer than anything already logged, so a CDN edge
  briefly serving an older copy shows as `StaleEdge` in `checks.csv` rather than a false change.
- GitHub can start scheduled runs a few minutes late, or occasionally skip one under heavy load.
