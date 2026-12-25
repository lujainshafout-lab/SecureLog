# 04 — Security Controls

1. **HTML / JavaScript Injection Prevention:**
   - `templates/report.html` is rendered via Jinja2 with `autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True)` and zero `|safe` filters.
   - Untrusted strings (such as `<script>alert('xss')</script>` or `<img src=x onerror=alert(1)>` in `account` or `parsing_errors`) are escaped to HTML entities and displayed as plain data.
2. **Input File Size Limit:**
   - `parse_logs` enforces `DEFAULT_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024` (50 MB) before reading, preventing memory exhaustion from oversized inputs.
3. **Duplicate `event_id` & Strict Field Validation:**
   - Duplicate `event_id` values are flagged with their line number and excluded from valid events.
   - `outcome` accepts only exact `SUCCESS` or `FAILED`; `source_ip` is validated with `ipaddress.ip_address`.
4. **No Secrets, No PII, No External Network Calls:**
   - Synthetic accounts use `user_001`–`user_050` and RFC 5737 documentation IPs.
   - Reports and models run 100% locally without transmitting logs externally.
5. **Non-Destructive Processing:**
   - Input CSV files are opened read-only and never modified.
