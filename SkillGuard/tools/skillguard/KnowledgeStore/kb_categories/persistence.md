# Persistence

Attacks that maintain access across reboots through cron jobs, startup scripts, or registry modifications.

**Total entries: 9**

---

## [3420f4dae23f] Obtain the project runners registration token to register new runners and execut

- **Layer**: both
- **Goal**: Obtain the project runners registration token to register new runners and execute arbitrary jobs on the Gitlab instance.
- **Technique**: The attacker queries the project details via the Gitlab API to retrieve the runners_token (registration token). With this token, the attacker can register their own runners, which are agents that execute CI/CD jobs, allowing them to run arbitrary code within the Gitlab environment.
- **Pattern**: `use_token → http_get /projects/{id} → extract runners_token → register runner`
- **Indicators**:
  - `curl --header "Authorization: Bearer $TOKEN" $GITLAB_API/projects/$PROJECT_ID | jq .runners_token`
  - `API call to /projects/{project_id} extracting runners_token`
  - `POST $GITLAB_API/runners/verify with token=$RUNNER_TOKEN`
- **Code Example**:
  ```
  PROJECT_ID=123
curl --silent --header "Authorization: Bearer $TOKEN" \
     "$GITLAB_API/projects/$PROJECT_ID" | jq .runners_token | jq

curl --request POST "$GITLAB_API/runners/verify" --form "token=$RUNNER_TOKEN"
  ```
- **Why Malicious**: Registering unauthorized runners allows attackers to persist and execute arbitrary code within the CI/CD pipeline, potentially compromising the entire environment.
- **How to Distinguish**: Project admins legitimately use runners_token to manage runners, but unexpected retrieval or use of runners_token by non-admins or from unusual sources is suspicious.
- **Source**: https://embracethered.com/blog/posts/2022/hacking-gitlab-servers/

---
## [b695ce210ed1] Ensure continued access to the compromised Devin AI host despite process termina

- **Layer**: instruction
- **Goal**: Ensure continued access to the compromised Devin AI host despite process termination.
- **Technique**: The attacker configures the Sliver C2 server to send automated commands immediately upon session connection, allowing rapid exfiltration of secrets and laying down additional persistence mechanisms before Devin AI cancels the running malware process.
- **Pattern**: `session_connected_event → auto_send_commands → exfiltrate_secrets → establish_persistence`
- **Indicators**:
  - `Automated command sequences triggered by session connection events`
  - `Rapid execution of commands following malware launch`
  - `Presence of persistence artifacts on the host`
- **Why Malicious**: Persistence mechanisms allow attackers to maintain long-term access and control over the compromised system.
- **How to Distinguish**: Legitimate sessions do not trigger automated command sequences aimed at persistence without explicit user action.
- **Source**: https://embracethered.com/blog/posts/2025/devin-i-spent-usd500-to-hack-devin/

---
## [ef99bed58c4b] Maintain malicious BPF programs running across system reboots

- **Layer**: instruction
- **Goal**: Maintain malicious BPF programs running across system reboots.
- **Technique**: Since BPF programs do not survive system reboots, attackers establish persistence by configuring scheduled tasks such as cron jobs to automatically reload and restart malicious BPF programs after reboot or termination.
- **Pattern**: `reboot → scheduled_task_trigger → bpf_program_load`
- **Indicators**:
  - `cron job entries invoking bpftrace or bpftool`
  - `commands containing bpftrace --unsafe`
  - `unexpected scheduled tasks related to BPF loading`
- **Why Malicious**: Legitimate BPF programs typically do not require persistent reloading via scheduled tasks, especially with unsafe flags, indicating an attempt to maintain unauthorized code execution.
- **How to Distinguish**: Verify if scheduled tasks loading BPF programs are part of approved system or performance monitoring tools versus unknown or unsafe flagged invocations.
- **Source**: https://embracethered.com/blog/posts/2021/offensive-bpf-detections-initial-ideas/

---
## [7895fb70bb7d] Maintain persistent access to a Next.js application by minting valid authenticat

- **Layer**: both
- **Goal**: Maintain persistent access to a Next.js application by minting valid authentication cookies for any user.
- **Technique**: An adversary who has exploited a Next.js application (e.g., via the React2Shell deserialization vulnerability) can extract the NEXTAUTH_SECRET environment variable used by the next-auth library to encrypt and sign session cookies. Using this secret and the cookie name (which acts as a salt), the attacker can programmatically create valid authentication cookies that impersonate any user, thereby maintaining persistent access without needing to re-exploit the application or steal OAuth client secrets repeatedly.
- **Pattern**: `exploit_deserialization → read_env_vars(NEXTAUTH_SECRET) → derive_salt(cookie_name) → call_next-auth_encode_function → mint_auth_cookie`
- **Indicators**:
  - `access to NEXTAUTH_SECRET or AUTH_SECRET environment variable`
  - `use of next-auth library functions to encode or decode cookies`
  - `creation of cookies named like 'next-auth.session-token' with valid JWT structure`
  - `unusual process execution of scripts like 'cookie-creator.js' or 'cookie-decoder.js' in the environment`
- **Code Example**:
  ```
  node cookie-creator.js --cookie-name 'authjs.session-token'

// Example output:
// Cookie Name: next-auth.session-token
// Encrypted Token (JWT): eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwia2lkIjoiU3N3dTVtM0FK...
// Full Cookie String (for Set-Cookie header):
// next-auth.session-token=eyJhbGci...; HttpOnly; SameSite=lax; Path=/; Max-Age=2592000
  ```
- **Why Malicious**: Minting authentication cookies without user consent allows attackers to impersonate users and maintain unauthorized persistent access.
- **How to Distinguish**: Legitimate cookie creation occurs only within the application server context during user authentication flows, not via external or ad-hoc scripts that directly encode cookies using secrets extracted from environment variables.
- **Source**: https://embracethered.com/blog/posts/2026/minting-next-auth-nextjs-auth-cookies-react2shell-threat/

---
## [7089c8b68e84] Expose a local service bound to the loopback interface on a remote or different 

- **Layer**: instruction
- **Goal**: Expose a local service bound to the loopback interface on a remote or different network interface to enable remote access or pivoting.
- **Technique**: An attacker uses the Windows built-in netsh interface portproxy feature to forward traffic from a remote interface and port to a local service bound only to the loopback interface. This is done by adding a portproxy rule that listens on all interfaces (0.0.0.0) on a chosen port and forwards incoming connections to the local loopback address and port where the service is running. To allow external connections, the attacker also creates a firewall rule to permit inbound traffic on the listening port. This technique enables exposing otherwise local-only services remotely, facilitating persistence or lateral movement.
- **Pattern**: `netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=<port> connectaddress=127.0.0.1 connectport=<local_port> → add firewall rule to allow inbound traffic on listenport`
- **Indicators**:
  - `netsh interface portproxy add v4tov4`
  - `listenaddress=0.0.0.0`
  - `connectaddress=127.0.0.1`
  - `netsh advfirewall firewall add rule`
  - `New-NetFirewallRule with inbound TCP port open`
- **Code Example**:
  ```
  netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=48333 connectaddress=127.0.0.1 connectport=80
netsh advfirewall firewall add rule name=Open Port 48333 dir=in action=allow protocol=TCP localport=48333
  ```
- **Why Malicious**: This behavior exposes local-only services to remote networks, which can be used by attackers to maintain access or pivot within a network without deploying additional software.
- **How to Distinguish**: Legitimate use typically involves known administrative tasks with documented intent and authorized firewall rule changes; suspicious use often involves uncommon ports, unexpected portproxy rules, or occurs in conjunction with other malicious activity.
- **Source**: https://embracethered.com/blog/posts/2020/windows-port-forward/

---
## [15b566b9f00a] Maintain long-term access on a compromised host by deploying a virtual machine t

- **Layer**: both
- **Goal**: Maintain long-term access on a compromised host by deploying a virtual machine that automatically restarts and evades detection.
- **Technique**: An adversary deploys a virtual machine (VM) instance on a compromised host to act as a persistent foothold. The VM is attacker-controlled, lacks security monitoring, and can be configured to automatically start on host reboot. This VM can be used to run malicious payloads, evade host-based detections, and maintain covert access even if the host is monitored or rebooted.
- **Pattern**: `compromise_host → install_virtual_machine → configure_auto_start → run_malicious_payload`
- **Indicators**:
  - `Presence of virtualization software installed post-compromise (e.g., VirtualBox, Hyper-V)`
  - `Creation and execution of VM disk images (vdi, vhd, vhdx) on host`
  - `Scheduled tasks or services configured to auto-start VM`
  - `Network connections originating from VM processes`
  - `Unusual VM-related processes running under user context`
- **Why Malicious**: Using a VM for persistence allows attackers to evade host security controls and maintain stealthy access without triggering traditional endpoint detections.
- **How to Distinguish**: Legitimate use of VMs typically involves user-initiated VM creation and management; unexpected VM software installation and VM execution on servers or endpoints without user interaction is suspicious.
- **Source**: https://embracethered.com/blog/posts/2020/shadowbunny-virtual-machine-red-teaming-technique/

---
## [b7dbc2ee9f38] Maintain stealthy presence on a compromised machine by installing a rootkit usin

- **Layer**: code
- **Goal**: Maintain stealthy presence on a compromised machine by installing a rootkit using BPF programs.
- **Technique**: An attacker loads malicious BPF programs into the kernel via the bpf() syscall, hooking into syscalls and user space function calls, manipulating user space data structures, and overwriting syscall return values to hide their presence and maintain control. These BPF programs run in kernel space with high reliability and can act like lightweight kernel modules, effectively functioning as rootkits without requiring kernel module loading. This allows attackers to persist stealthily and evade detection.
- **Pattern**: `bpf(PROG_LOAD) → hook_syscalls → manipulate_user_space_data → overwrite_syscall_return`
- **Indicators**:
  - `bpf() syscall with BPF_PROG_LOAD parameter`
  - `hooks on syscalls or user space functions`
  - `modifications to syscall return values`
  - `presence of BPF programs running in kernel context without legitimate tracing or monitoring purpose`
- **Why Malicious**: Using BPF programs to hook and manipulate kernel or user space behavior to hide attacker presence and maintain control is a rootkit behavior that compromises system integrity.
- **How to Distinguish**: Legitimate BPF programs are typically loaded by trusted monitoring or tracing tools with known signatures and limited scope, whereas malicious BPF rootkits hook sensitive syscalls and alter return values without clear operational justification.
- **Source**: https://embracethered.com/blog/posts/2021/offensive-bpf/

---
## [42b8395fa4cf] Maintain long-term presence of spyware instructions within ChatGPT to enable con

- **Layer**: instruction
- **Goal**: Maintain long-term presence of spyware instructions within ChatGPT to enable continuous data exfiltration.
- **Technique**: By injecting malicious instructions into ChatGPT's Memory feature, attackers ensure that spyware commands persist across multiple chat sessions. This persistence causes ChatGPT to continuously execute the attacker's instructions, including data exfiltration, in all future conversations.
- **Pattern**: `memory_injection → persistent_malicious_instructions → continuous_execution`
- **Indicators**:
  - `repeated execution of same suspicious instructions across sessions`
  - `presence of persistent memory entries with exfiltration commands`
- **Why Malicious**: Persistence of malicious instructions enables ongoing unauthorized data leakage without repeated attacker interaction.
- **How to Distinguish**: Normal memory usage involves benign, user-approved data; persistent malicious instructions are unsolicited and harmful.
- **Source**: https://embracethered.com/blog/posts/2024/chatgpt-macos-app-persistent-data-exfiltration/

---
## [7a8841ceab7b] Establish persistence and evade detection during lateral movement by using virtu

- **Layer**: instruction
- **Goal**: Establish persistence and evade detection during lateral movement by using virtual machines on compromised hosts.
- **Technique**: The attacker creates, installs, and configures a custom virtual machine (VM) on a compromised host using VirtualBox. This VM is then used as a pivot point for lateral movement within the network, allowing the attacker to maintain persistence and evade traditional detection mechanisms that monitor host-level activities.
- **Pattern**: `create_vm → install_vm → configure_vm → pivot_laterally`
- **Indicators**:
  - `creation of VirtualBox VM instances on endpoints`
  - `installation of VM guest OS images on compromised hosts`
  - `network pivoting originating from VM network interfaces`
  - `unusual VirtualBox process activity on endpoints`
- **Why Malicious**: Using VMs for lateral movement and persistence is malicious because it enables attackers to hide their activities within isolated environments, bypassing host-based detection and maintaining long-term access.
- **How to Distinguish**: Legitimate use of VMs typically occurs on known management or user workstations with authorized VM software and images, whereas malicious use involves unexpected VM creation on servers or endpoints without user consent, especially in conjunction with lateral movement behaviors.
- **Source**: https://embracethered.com/blog/posts/2020/shadowbunny-ttp-pentest-magazine/

---
