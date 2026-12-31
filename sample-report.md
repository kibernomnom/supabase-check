# Sample Security Report: OWASP Juice Shop

> **Training target.** OWASP Juice Shop is a deliberately vulnerable application, run locally.
> This report shows the reporting format. It does not describe a real client.

**Target:** `http://localhost:3000`
**Method:** read-only checks without authentication (`webcheck.py`) and manual review
**Date:** 31 December 2026

## Summary

| # | Finding | Severity |
|---|---|---|
| 1 | Confidential files exposed in `/ftp` | High |
| 2 | Server metrics publicly accessible | Medium |
| 3 | Admin configuration readable without login | Medium |

## 1. Confidential files exposed in `/ftp` (High)

**Evidence:** `/ftp` returns a directory listing without login. `acquisitions.md` can be opened from it.

**Steps:** open `http://localhost:3000/ftp`, then select `acquisitions.md`.

**Impact:** anyone can read internal documents.

**Fix:** disable directory listing, move private files out of the web root, and require authorization for downloads.

## 2. Server metrics publicly accessible (Medium)

**Evidence:** `GET /metrics` returns 200 without login.

**Impact:** internal runtime and usage data helps an attacker profile the application.

**Fix:** expose metrics only to the monitoring network, or require authentication.

```nginx
location = /metrics {
    allow 10.0.0.0/8;   # replace with your monitoring network
    deny all;
    proxy_pass http://127.0.0.1:3000;
}
```

## 3. Admin configuration readable without login (Medium)

**Evidence:** `GET /rest/admin/application-configuration` returns 200 without login.

**Impact:** application settings under an admin path are visible to everyone.

**Fix:** require the admin role on this route. If the frontend needs some values, serve only those from a separate public endpoint.

## Not covered

Authenticated access, injection testing and business logic were not tested.
