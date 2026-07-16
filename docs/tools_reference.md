# OFFX-MCP — Tools Reference

Complete parameter reference for all 29 MCP tools.

---

## Admin Tools

### `health_check`
Return overall server health, binary availability, VPN status, and OPSEC snapshot.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `run_id` | str | `""` | Optional run ID for audit grouping |

**Returns:** egress IP, route, expected/forbidden IPs, binary status dict, host OPSEC snapshot.

---

### `vpn_status`
Check current egress IP against the expected VPN exit node.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `run_id` | str | `""` | Optional run ID |

---

### `execute_command`
Execute an arbitrary shell command inside the Docker container.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `command` | str | required | Shell command to run |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `300` | Timeout in seconds |
| `target` | str | `""` | Target label for audit trail |
| `run_id` | str | `""` | Optional run ID |

---

### `job_status`
Get the current status of an async job.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `job_id` | str | required | Job ID from async tool call |
| `include_result` | bool | `false` | Include full stdout/stderr in response |
| `run_id` | str | `""` | Optional |

**Job statuses:** `queued` · `running` · `succeeded` · `failed` · `cancelled`

---

### `job_cancel`
Cancel a running or queued async job. Sends SIGTERM to the underlying process.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `job_id` | str | required | Job ID to cancel |
| `run_id` | str | `""` | Optional |

---

## Active Scanning Tools

> All active tools require OPSEC preflight to pass. All default to `mode="async"`.

### `nmap_scan`
Basic nmap scan with service version detection.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target` | str | required | IP, CIDR, or hostname |
| `scan_type` | str | `"-sV"` | nmap scan flag |
| `ports` | str | `""` | Port range (e.g. `"80,443,8080"`) |
| `additional_args` | str | `""` | Extra nmap arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `600` | Timeout in seconds |
| `run_id` | str | `""` | Optional |

---

### `nmap_advanced_scan`
Advanced nmap with NSE scripts, OS detection, timing control, and stealth options.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target` | str | required | IP, CIDR, or hostname |
| `scan_type` | str | `"-sS"` | Scan type flag |
| `ports` | str | `""` | Port range |
| `timing` | str | `"T4"` | Timing template (T0–T5) |
| `nse_scripts` | str | `""` | Comma-separated NSE script names |
| `os_detection` | bool | `false` | Enable `-O` flag |
| `version_detection` | bool | `false` | Enable `-sV` flag |
| `aggressive` | bool | `false` | Enable `-A` flag |
| `stealth` | bool | `false` | Add `--defeat-rst-ratelimit --max-retries 2` |
| `additional_args` | str | `""` | Extra arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `900` | Timeout in seconds |
| `run_id` | str | `""` | Optional |

---

### `httpx_probe`
Probe HTTP/HTTPS services. Outputs JSON lines with status, title, tech stack, redirects, etc.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `targets` | str | `""` | Comma-separated targets or IPs |
| `targets_file` | str | `""` | Path to a file with one target per line |
| `ports` | str | `""` | Ports to probe (e.g. `"80,443,8080,8443"`) |
| `additional_args` | str | `""` | Extra httpx arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `300` | Timeout in seconds |
| `run_id` | str | `""` | Optional |

**Artifact:** `runs/<run_id>/evidence/http/httpx_probe.jsonl`

---

### `netexec_scan`
NetExec (formerly CrackMapExec) for SMB, LDAP, RDP, SSH, WMI enumeration.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `protocol` | str | required | `smb`, `ldap`, `rdp`, `ssh`, `winrm`, `wmi` |
| `target` | str | required | IP or CIDR |
| `username` | str | `""` | Username |
| `password` | str | `""` | Password |
| `additional_args` | str | `""` | Extra arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `600` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `feroxbuster_scan`
Recursive directory and file brute-forcing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `url` | str | required | Target URL |
| `wordlist` | str | `""` | Path to wordlist file |
| `additional_args` | str | `""` | Extra feroxbuster arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `900` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `ffuf_scan`
Fast web fuzzer. Place `FUZZ` keyword in the URL for injection.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `url` | str | required | URL with `FUZZ` keyword |
| `wordlist` | str | required | Path to wordlist |
| `matcher` | str | `""` | Match HTTP codes (e.g. `"200,301"`) |
| `filter_expr` | str | `""` | Filter codes (e.g. `"404,403"`) |
| `additional_args` | str | `""` | Extra ffuf arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `900` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `katana_crawl`
Web application crawler — discovers endpoints, forms, and JavaScript links.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `url` | str | required | Starting URL |
| `depth` | int | `3` | Crawl depth |
| `additional_args` | str | `""` | Extra katana arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `900` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `hydra_attack`
Credential brute-force. Supports ssh, ftp, rdp, smb, http-post-form, mysql, etc.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target` | str | required | IP or hostname |
| `service` | str | required | Service name (e.g. `"ssh"`, `"ftp"`) |
| `username` | str | `""` | Single username |
| `username_file` | str | `""` | Path to username list |
| `password` | str | `""` | Single password |
| `password_file` | str | `""` | Path to password list |
| `additional_args` | str | `""` | Extra hydra arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `1800` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `sqlmap_scan`
SQL injection detection and data extraction.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `url` | str | required | Target URL |
| `data` | str | `""` | POST data string |
| `additional_args` | str | `""` | Extra sqlmap arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `1800` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `smbmap_scan`
SMB share enumeration — lists shares, permissions, and accessible paths.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target` | str | required | IP address |
| `username` | str | `""` | Username |
| `password` | str | `""` | Password |
| `domain` | str | `""` | Domain name |
| `additional_args` | str | `""` | Extra smbmap arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `900` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `nuclei_scan`
Template-based vulnerability scanner.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target` | str | required | Target URL or IP |
| `severity` | str | `""` | Filter by severity: `critical,high,medium,low,info` |
| `tags` | str | `""` | Filter by tags (e.g. `"cve,rce"`) |
| `template` | str | `""` | Specific template path or directory |
| `additional_args` | str | `""` | Extra nuclei arguments |
| `mode` | str | `"async"` | `"sync"` or `"async"` |
| `timeout` | int | `1200` | Timeout |
| `run_id` | str | `""` | Optional |

---

### `web_evidence_screenshotter`
Takes screenshots of live web services using httpx + EyeWitness. Runs **always async**.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `targets` | str | `""` | Comma-separated targets |
| `targets_file` | str | `""` | Path to targets file |
| `ports` | str | `""` | HTTP ports to probe |
| `schemes` | str | `"http,https"` | Schemes to screenshot |
| `timeout` | int | `1800` | Total timeout |
| `run_id` | str | required | Run ID for artifact storage |

**Artifacts:** `httpx_live.jsonl`, `urls.txt`, `evidence/web/report.html`

---

## Passive Intel Tools

### `cve_lookup`
Full CVE lookup from NVD + CIRCL + MITRE + EPSS + CISA KEV + exploits.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `cve_id` | str | required | CVE ID (e.g. `"CVE-2021-44228"`) |
| `run_id` | str | `""` | Optional |

---

### `cve_search`
Keyword search across NVD.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `query` | str | required | Search keywords |
| `limit` | int | `10` | Max results |
| `run_id` | str | `""` | Optional |

---

### `cve_enrich`
Alias for `cve_lookup` with enriched multi-source data structure.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `cve_id` | str | required | CVE ID |
| `run_id` | str | `""` | Optional |

---

### `exploit_search`
Search for public exploits via SearchSploit, GitHub, and Nuclei Templates.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `cve_id` | str | `""` | CVE ID to search for |
| `query` | str | `""` | Free-text query (used if cve_id is empty) |
| `run_id` | str | `""` | Optional |

---

### `package_vuln_lookup`
Query OSV for package-level vulnerabilities (PyPI, npm, Maven, Go, Cargo, etc.).

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `ecosystem` | str | required | `PyPI`, `npm`, `Go`, `Maven`, `crates.io`, etc. |
| `package_name` | str | required | Package name |
| `version` | str | required | Package version |
| `run_id` | str | `""` | Optional |

---

## Multi-Agent Coordination Tools

### `shared_state_overview`
Summary of the shared SQLite state: intel counts, task counts, agents, unread messages.

---

### `publish_shared_intel`
Store a finding in the shared intel table.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target_ip` | str | required | Target IP |
| `finding_type` | str | required | Type label (e.g. `"open_port"`, `"vuln"`) |
| `details_json` | str | required | JSON string with finding details |
| `source_agent` | str | required | Agent name publishing the finding |
| `port` | int | `0` | Port (0 = not applicable) |
| `service` | str | `""` | Service name |
| `severity` | str | `"INFO"` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `status` | str | `"NEW"` | `NEW`, `REVIEWED`, `CONFIRMED`, `FALSE_POSITIVE` |
| `tags` | str | `""` | Comma-separated tags |
| `fingerprint` | str | `""` | Deduplication fingerprint |
| `run_id` | str | `""` | Optional |

---

### `query_shared_intel`
Query the shared intel store with filters.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target_ip` | str | `""` | Filter by IP |
| `service` | str | `""` | Filter by service |
| `finding_type` | str | `""` | Filter by type |
| `severity` | str | `""` | Filter by severity |
| `status` | str | `""` | Filter by status |
| `limit` | int | `50` | Max rows (max 500) |
| `run_id` | str | `""` | Optional |

---

### `claim_shared_task`
Claim an exclusive task lock for a (target, action) pair. Prevents duplicate work.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `target_ip` | str | required | Target IP |
| `action` | str | required | Action name (e.g. `"nmap_scan"`) |
| `assigned_agent` | str | required | Claiming agent name |
| `lease_seconds` | int | `1800` | Lease duration |
| `metadata_json` | str | `"{}"` | Extra metadata JSON |
| `allow_steal_stale` | bool | `true` | Steal expired leases |
| `run_id` | str | `""` | Optional |

---

### `heartbeat_shared_task`
Renew a task lease to prevent it from being stolen.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `task_id` | int | required | Task ID from `claim_shared_task` |
| `assigned_agent` | str | required | Agent name |
| `lease_seconds` | int | `1800` | New lease duration |
| `run_id` | str | `""` | Optional |

---

### `complete_shared_task`
Mark a task as COMPLETED, FAILED, or CANCELLED.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `task_id` | int | required | Task ID |
| `assigned_agent` | str | required | Agent name |
| `status` | str | `"COMPLETED"` | `COMPLETED`, `FAILED`, `CANCELLED` |
| `result_json` | str | `"{}"` | Result data JSON |
| `run_id` | str | `""` | Optional |

---

### `list_shared_tasks`
List tasks with optional filters.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `status` | str | `""` | `RUNNING`, `COMPLETED`, `FAILED`, `STALE` |
| `assigned_agent` | str | `""` | Filter by agent |
| `target_ip` | str | `""` | Filter by IP |
| `limit` | int | `100` | Max rows |
| `run_id` | str | `""` | Optional |

---

### `upsert_agent_presence`
Register or update an agent's presence record.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `agent_name` | str | required | Agent identifier |
| `role` | str | `""` | Role description |
| `status` | str | `"IDLE"` | `IDLE`, `WORKING`, `FINISHED` |
| `current_task_id` | int | `0` | Active task ID (0 = none) |
| `metadata_json` | str | `"{}"` | Extra metadata |
| `run_id` | str | `""` | Optional |

---

### `list_agent_presence`
List all known agents and their last-seen time.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `stale_after_seconds` | int | `3600` | Mark as stale after N seconds |
| `run_id` | str | `""` | Optional |

---

### `post_agent_message`
Send a message from one agent to another via the shared queue.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `sender_agent` | str | required | Sender name |
| `recipient_agent` | str | required | Recipient name |
| `body` | str | required | Message body |
| `subject` | str | `""` | Subject line |
| `message_type` | str | `"INFO"` | `INFO`, `ALERT`, `RESULT`, `ERROR` |
| `related_task_id` | int | `0` | Associated task ID |
| `related_target_ip` | str | `""` | Associated target |
| `metadata_json` | str | `"{}"` | Extra metadata |
| `run_id` | str | `""` | Optional |

---

### `fetch_agent_messages`
Fetch messages for an agent, optionally marking them as READ.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `recipient_agent` | str | required | Agent name |
| `status` | str | `""` | Filter: `NEW`, `READ`, `ACKED` |
| `message_type` | str | `""` | Filter by type |
| `mark_read` | bool | `false` | Mark all fetched messages as READ |
| `limit` | int | `50` | Max messages |
| `run_id` | str | `""` | Optional |

---

### `ack_agent_message`
Acknowledge a message.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `message_id` | int | required | Message ID |
| `recipient_agent` | str | required | Agent name (for ownership check) |
| `status` | str | `"ACKED"` | `READ`, `ACKED`, `DONE` |
| `run_id` | str | `""` | Optional |

---

### `wiki_git_syncer`
Sync run artifacts to a knowledge base (Obsidian, Git repo, etc.).

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `run_id` | str | required | Run ID to sync |
| `mode` | str | `"prepare"` | `prepare`, `commit`, `push` |
| `destination` | str | `"obsidian"` | Destination label |
| `run_id` | str | required | Optional |
