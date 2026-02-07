# Detection Heuristics Knowledge Base

## Overview
This document summarizes detection methodology for malicious packages across PyPI and NPM ecosystems.
The knowledge base contains 304 unique action patterns extracted from 1326 analyzed packages
(662 benign, 664 malware).

## Pattern Types

### pure_malware_only (86 patterns)
Patterns found exclusively in malicious packages. Matching these is a strong indicator of malware.
Examples: credential theft sequences, hidden process spawning, encoded payload execution.

### pure_benign_only (192 patterns)
Patterns found exclusively in legitimate packages. These represent normal software behavior.
Examples: standard file I/O, logging, configuration parsing.

### distinction_malware_biased (1 pattern)
Patterns found in both benign and malware but predominantly in malware.
Requires careful context analysis using distinction rules.

### distinction_benign_biased (25 patterns)
Patterns found in both benign and malware but predominantly in benign software.
The presence alone is not alarming, but combined with other indicators may raise concern.

## Key Detection Heuristics

### 1. Purpose Deviation Analysis
The most reliable indicator is when code behavior deviates from the package's declared purpose.
- A "color utility" package should not make network requests
- A "string helper" should not read environment variables
- A "math library" should not spawn subprocesses

### 2. Installation-time Execution
Code in setup.py / install hooks that performs:
- Network requests (especially to non-PyPI/npm domains)
- Process spawning
- File system writes outside the package directory
- Environment variable reading

### 3. Obfuscation Indicators
- Base64 encoded strings that decode to URLs or commands
- Multiple layers of encoding (base64 → hex → eval)
- chr() / ord() chains to hide string literals
- Variable names that are random characters
- Compressed/encoded payloads in string constants

### 4. Data Exfiltration Patterns
- Read sensitive data (env vars, tokens, SSH keys, browser data)
- Encode or compress the data
- Send via HTTP POST, webhook, or DNS
- Common targets: Discord webhooks, Telegram bots, custom C2 servers

### 5. Persistence Mechanisms
- Writing to startup directories
- Modifying crontab/scheduled tasks
- Registry modifications (Windows)
- Creating hidden files/directories

### 6. Common Malicious Action Sequences
- `read_environment_variable → encode_bytes_to_base64 → send_http_post_request`
- `spawn_process_shell → download_file_url → execute_downloaded_file`
- `check_path_exists → spawn_process_no_window` (hidden execution)
- `get_chrome_password → encode_bytes_to_base64 → send_discord_webhook`
- `read_file → create_socket → send_socket_data` (raw socket exfiltration)

## Confidence Calibration

### High confidence (0.8-1.0)
- Multiple pure_malware_only pattern matches
- Clear data exfiltration chain
- Obfuscated payload execution in setup.py

### Medium confidence (0.5-0.8)
- Mixed pattern matches (some malware, some benign)
- Suspicious but potentially legitimate behavior
- Purpose deviation without clear malicious payload

### Low confidence (0.2-0.5)
- Only distinction_benign_biased pattern matches
- Behavior could be explained by legitimate use cases
- Minor anomalies without clear malicious intent

### Benign (0.0-0.2)
- Only pure_benign_only pattern matches
- Behavior aligns with declared purpose
- Standard library usage patterns
