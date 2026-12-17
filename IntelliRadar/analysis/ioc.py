"""Classify indicators of compromise (NTU review 6.4).

`indicators_of_compromise` is a flat list of whatever the sources reported:
real indicators, links to advisories, file names and whole sentences. It is
kept unchanged; `ioc_classified` sits next to it with one entry per value:

    {"value": ..., "type": ..., "role": ...}

type  file_hash | ip | url | email | domain | file_path | file_name | other
      (the form of the string)
role  reference       a link to an advisory / write-up, not an indicator
      detection_clue  something to look for (hash, host, URL, file) that still
                      needs context to call malicious
      unknown         free text, or nothing to tell from the string itself

No value is promoted to a confirmed malicious indicator: the string alone
cannot show that. Classification is by shape plus a list of reference hosts,
so a file name such as ``tomcatwar.jsp`` is no longer read as a domain.
"""
import re
from typing import Dict, List
from urllib.parse import urlparse

_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$", re.I)
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$")
_IPV6 = re.compile(r"^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}$", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[a-z0-9.-]+\.[a-z]{2,}$", re.I)
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$", re.I)
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.I)
_FILE_NAME = re.compile(r"^[^\s/\\]+\.[a-z0-9]{1,8}$", re.I)

# Extensions that are files, even where the same suffix is also a TLD
# (.py, .sh, .zip, .pl, ...): an IOC "setup.py" is a file, not a host.
_FILE_EXTS = {
    "py", "pyc", "pth", "js", "mjs", "cjs", "ts", "jsx", "jsp", "jspx", "asp", "aspx",
    "php", "rb", "pl", "go", "rs", "java", "class", "jar", "war", "sh", "bash", "ps1",
    "psm1", "bat", "cmd", "vbs", "exe", "dll", "so", "dylib", "bin", "elf", "msi", "apk",
    "dmg", "pkg", "deb", "rpm", "lnk", "scr", "json", "yml", "yaml", "xml", "toml", "cfg",
    "ini", "conf", "txt", "log", "md", "html", "htm", "zip", "gz", "tgz", "tar", "rar",
    "7z", "whl", "egg", "gem", "nupkg", "crx", "xpi", "vsix", "node", "wasm", "dat", "tmp",
    "plist", "service", "lock", "env", "pem", "key", "db", "sqlite", "wav", "mp3", "mp4",
    "avi", "png", "jpg", "jpeg", "gif", "ico", "svg", "pdf", "doc", "docx", "xls", "xlsx",
    "ppt", "pptx", "csv", "iso", "img", "vhd", "hta", "chm",
}

# Hosts that publish advisories / research, so a link to them is a reference.
_REFERENCE_HOSTS = (
    "snyk.io", "nvd.nist.gov", "cve.mitre.org", "cve.org", "osv.dev", "github.com/advisories",
    "security.snyk.io", "socket.dev", "blog.", "research.", "unit42.", "securelist.com",
    "bleepingcomputer.com", "thehackernews.com", "checkmarx.com", "jfrog.com",
    "sonatype.com", "phylum.io", "reversinglabs.com", "datadoghq.com", "aikido.dev",
    "stepsecurity.io", "medium.com", "twitter.com", "x.com", "mitre.org", "wikipedia.org",
)
_REFERENCE_PATH = re.compile(r"/(?:vuln|advisor|blog|news|research|cve|ghsa|post|article)", re.I)


def ioc_type(value: str) -> str:
    v = value.strip()
    if not v:
        return "other"
    if _HASH.match(v):
        return "file_hash"
    if _IPV4.match(v) or (":" in v and _IPV6.match(v)):
        return "ip"
    if _URL.match(v):
        return "url"
    if _EMAIL.match(v):
        return "email"
    if any(c.isspace() for c in v):
        return "other"
    if ("/" in v or "\\" in v) and not v.startswith("//"):
        return "file_path"
    ext = v.rsplit(".", 1)[-1].lower() if "." in v else ""
    if _FILE_NAME.match(v) and ext in _FILE_EXTS:
        return "file_name"
    if _DOMAIN.match(v):
        return "domain"
    if _FILE_NAME.match(v):
        return "file_name"
    return "other"


def _is_reference(url: str) -> bool:
    try:
        p = urlparse(url)
    except ValueError:
        return False
    host = (p.hostname or "").lower()
    where = host + p.path.lower()
    if any(h in where for h in _REFERENCE_HOSTS):
        return True
    return bool(_REFERENCE_PATH.search(p.path or "")) and not p.query.count("=") > 3


def classify(value) -> Dict[str, str]:
    v = value if isinstance(value, str) else str(value)
    v = v.strip()
    t = ioc_type(v)
    if t == "url":
        role = "reference" if _is_reference(v) else "detection_clue"
    elif t in ("file_hash", "ip", "domain", "email", "file_path", "file_name"):
        role = "detection_clue"
    else:
        role = "unknown"
    return {"value": v, "type": t, "role": role}


def classify_all(values) -> List[Dict[str, str]]:
    return [classify(v) for v in (values or []) if str(v).strip()]
