"""Offline defensive checks. Inputs are interpreted as text, never executed.
Heuristic results are indicators for human review, not a proof of security.
No network requests, external commands, external packages, or filesystem writes.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

MAX_BYTES = 80_000
MAX_FINDINGS = 80
SEVERITY = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SOURCES = {
    "secrets": "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    "python": "https://docs.python.org/3/library/subprocess.html#security-considerations",
    "pickle": "https://docs.python.org/3/library/pickle.html",
    "headers": "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    "ssh": "https://man.openbsd.org/sshd_config",
    "logs": "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
    "container": "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
}

@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    fix: str
    line: int | None = None
    source: str = ""

@dataclass
class AuditResult:
    tool: str
    digest: str
    size: int
    line_count: int
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    omitted: int = 0

    def add(self, code: str, severity: str, title: str, detail: str, fix: str,
            line: int | None = None, source: str = ""):
        if len(self.findings) >= MAX_FINDINGS:
            self.omitted += 1
            return
        self.findings.append(Finding(code, severity, title, detail, fix, line, source))

    @property
    def counts(self):
        count = Counter(f.severity for f in self.findings)
        return {key: count[key] for key in SEVERITY}

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: (-SEVERITY[f.severity], f.line or 0, f.code))

    def markdown(self):
        # Reports contain rule names, counts and line positions, never raw source values.
        lines = [
            "# CyberMind — Offline Security Audit", "",
            f"- Tool: {self.tool}",
            f"- UTC: {self.timestamp}",
            f"- Input bytes: {self.size}",
            f"- Text lines: {self.line_count}",
            f"- SHA-256 of analyzed text: `{self.digest}`",
            "- Processing: offline, text only; no external scan or execution.",
            "", "## Findings summary", "",
        ]
        lines.extend(f"- {key}: {value}" for key,value in self.counts.items())
        if self.omitted:
            lines.append(f"- Additional findings omitted at report limit: {self.omitted}")
        if not self.findings:
            lines.append("- No covered pattern was detected. This does NOT establish that the input is safe.")
        lines.extend(["", "## Findings", ""])
        for f in self.sorted_findings():
            position = f" — line {f.line}" if f.line else ""
            lines += [f"### [{f.severity}] {f.code}: {f.title}{position}", "",
                      f.detail, "", f"**Recommended action:** {f.fix}"]
            if f.source:
                lines.append(f"Reference: {f.source}")
            lines.append("")
        if self.notes:
            lines += ["## Scope / notes", ""] + [f"- {note}" for note in self.notes]
        lines += ["", "> Heuristic triage only. Confirm findings manually in authorized systems.",
                  "> No raw input or detected secret values are included in this report.", ""]
        return "\n".join(lines)

    def brief(self, locale="en"):
        label = {
            "ku": ("🛡 ئەنجامی پشکنینی ناوخۆیی","پشکنین","بایتی دەق","ئەنجامەکان","هیچ نیشانەیەکی ناو سنووری یاساکان نەدۆزرایەوە؛ ئەمە بەڵگەی پارێزراوی نییە.","ڕاپۆرتی تەواو بە دوگمەی خوارەوە وەربگرە."),
            "ar": ("🛡 نتيجة الفحص المحلي","الأداة","حجم النص","النتائج","لم تُكتشف أنماط ضمن القواعد؛ هذا لا يثبت سلامة المحتوى.","نزّل التقرير الكامل بالزر أدناه."),
            "en": ("🛡 Offline audit results","Tool","Text bytes","Findings","No covered patterns detected; this does not prove safety.","Download the full report below."),
        }.get(locale,("Audit","Tool","Bytes","Findings","No covered patterns.","Download report."))
        title, tool_label, size_label, finding_label, empty, report = label
        rows = [title, "━━━━━━━━━━━━━━", f"{tool_label}: {self.tool}", f"{size_label}: {self.size:,}",
                f"{finding_label}: " + " • ".join(f"{k} {v}" for k,v in self.counts.items()), ""]
        for item in self.sorted_findings()[:8]:
            where = f" (line {item.line})" if item.line else ""
            rows.append(f"• [{item.severity}] {item.title}{where}")
        if not self.findings:
            rows.append(empty)
        rows.extend(["", report])
        return "\n".join(rows)

# Values are deliberately omitted. This scans the owner's submitted data only.
SECRET_DETECTORS = (
    ("SEC-01", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"), "Private key marker"),
    ("SEC-02", re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{25,}\b"), "Telegram bot token pattern"),
    ("SEC-03", re.compile(r"\b(?:sk-ant-|sk-proj-|sk-)[A-Za-z0-9_-]{16,}"), "API key pattern"),
    ("SEC-04", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "AWS access key ID pattern"),
    ("SEC-05", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"), "Bearer credential pattern"),
    ("SEC-06", re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|secret)\s*[:=]\s*['\x22]([^'\x22\n]{8,150})['\x22]"), "Potential hardcoded credential"),
    ("SEC-07", re.compile(r"\b(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}"), "GitHub access token pattern"),
)
PLACEHOLDER = re.compile(r"(?i)^(?:your[_ -]|replace[_ -]|example|placeholder|dummy|test[_ -]|redacted|changeme|<|\$\{|\[)")

def secret_scan(text, result):
    for number,line in enumerate(text.splitlines(),1):
        for code,pattern,title in SECRET_DETECTORS:
            match=pattern.search(line)
            if not match:
                continue
            if code=="SEC-06" and PLACEHOLDER.search(match.group(1)):
                continue
            result.add(code,"HIGH",title,
                       "A credential-like pattern was detected. Its value has been omitted.",
                       "If genuine, revoke or rotate it, remove it from source and review authorized access logs. Use secret storage.",
                       number,SOURCES["secrets"])
    result.notes.append("Pattern detection produces false positives and cannot detect all credential formats.")

def qualified(node):
    if isinstance(node,ast.Name):
        return node.id
    if isinstance(node,ast.Attribute):
        prefix=qualified(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""

def resolve_alias(name, aliases):
    root,sep,tail=name.partition(".")
    return aliases.get(root,root)+(sep+tail if sep else "")

def truthy_literal(n):
    return isinstance(n,ast.Constant) and n.value is True

def false_literal(n):
    return isinstance(n,ast.Constant) and n.value is False

def python_scan(text,result):
    secret_scan(text,result)
    try:
        tree=ast.parse(text,mode="exec")
    except (SyntaxError,ValueError,RecursionError) as exc:
        result.add("PY-00","INFO","Python source could not be parsed",
                   "The input is incomplete or is not valid Python. No AST checks ran.",
                   "Provide a complete Python text file; do not execute it to troubleshoot.",
                   getattr(exc,"lineno",None))
        return
    aliases={}
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]]=item.name if item.asname else item.name.split(".")[0]
        elif isinstance(node,ast.ImportFrom) and node.module:
            for item in node.names:
                aliases[item.asname or item.name]=f"{node.module}.{item.name}"
    for node in ast.walk(tree):
        if not isinstance(node,ast.Call):
            continue
        name=resolve_alias(qualified(node.func),aliases)
        args={kw.arg:kw.value for kw in node.keywords if kw.arg}
        line=getattr(node,"lineno",None)
        if name in {"eval","exec","builtins.eval","builtins.exec"}:
            result.add("PY-01","HIGH","Dynamic code evaluation",
                       "Dynamic evaluation may execute untrusted content.",
                       "Replace with explicit parsing or a limited allowlisted operation; verify data flow.",line,SOURCES["python"])
        if name in {"pickle.load","pickle.loads","dill.load","dill.loads","marshal.loads"}:
            result.add("PY-02","HIGH","Potentially unsafe deserialization",
                       "Deserializing untrusted objects can create dangerous side effects.",
                       "Use a schema-validated format such as JSON for untrusted data.",line,SOURCES["pickle"])
        if name.startswith("subprocess.") and truthy_literal(args.get("shell")):
            result.add("PY-03","HIGH","Shell invocation enabled",
                       "Shell metacharacters may change command behavior if input is untrusted.",
                       "Use an explicit argument list and shell=False; avoid passing untrusted arguments.",line,SOURCES["python"])
        if name=="os.system":
            result.add("PY-04","HIGH","Shell command via os.system",
                       "A shell processes the string argument.",
                       "Prefer an explicit argument list and avoid untrusted command construction.",line,SOURCES["python"])
        if name in {"yaml.load","yaml.unsafe_load"}:
            loader=qualified(args.get("Loader"))
            if name=="yaml.unsafe_load" or not loader.endswith("SafeLoader"):
                result.add("PY-05","HIGH","Potentially unsafe YAML loader",
                           "The selected loader needs review when processing untrusted data.",
                           "Use yaml.safe_load with a constrained schema and input limits.",line)
        if name.startswith(("requests.","httpx.","aiohttp.")) and false_literal(args.get("verify")):
            result.add("PY-06","HIGH","TLS certificate verification disabled",
                       "The request may accept an untrusted certificate.",
                       "Use normal certificate verification, and fix trust-store issues.",line)
        if name.startswith("ssl.") and name.endswith("_create_unverified_context"):
            result.add("PY-07","HIGH","Unverified SSL context",
                       "The SSL context may bypass server identity checks.",
                       "Use the default verified SSL context with appropriate CA roots.",line)
        if name in {"hashlib.md5","hashlib.sha1"}:
            result.add("PY-08","MEDIUM","Legacy hash function",
                       "MD5/SHA-1 are unsuitable for security-sensitive integrity or password storage.",
                       "Use SHA-256 for integrity and a password-hashing KDF for password storage. Non-security checksums may be legitimate.",line)
        if name in {"random.random","random.randint","random.choice","random.randrange"}:
            result.add("PY-09","LOW","Non-cryptographic randomness",
                       "The random module is not appropriate for generating secrets.",
                       "If the value is security-sensitive, use the secrets module.",line)
        if name.endswith(".execute") and node.args and isinstance(node.args[0],(ast.JoinedStr,ast.BinOp)):
            result.add("PY-10","MEDIUM","Constructed database statement",
                       "The SQL string may incorporate uncontrolled input.",
                       "Use parameterized statements; verify separately any allowlisted identifiers.",line)
    result.notes.append("AST checks do not resolve dynamic imports, aliases in all scopes, runtime behavior or cross-file data flows.")

def parse_headers(text):
    headers={}
    for line_no,line in enumerate(text.splitlines(),1):
        name,separator,value=line.partition(":")
        key=name.strip().lower()
        if separator and re.fullmatch(r"[a-z0-9!#$%&'*+.^_\x60|~-]+",key):
            headers.setdefault(key,[]).append((value.strip(),line_no))
    return headers

def headers_scan(text,result):
    headers=parse_headers(text)
    if not headers:
        result.add("HTTP-00","INFO","No HTTP headers parsed","Expected pasted response headers.","Paste a redacted HTTP response header block.")
        return
    policies=[
        ("strict-transport-security","HTTP-01","MEDIUM","HSTS not found","Enable an appropriate HSTS policy on HTTPS sites after checking HTTPS readiness."),
        ("content-security-policy","HTTP-02","MEDIUM","CSP not found","Set a restrictive CSP appropriate to the page, testing in report-only mode if necessary."),
        ("x-content-type-options","HTTP-03","LOW","MIME sniffing protection not found","Set X-Content-Type-Options: nosniff where appropriate."),
        ("referrer-policy","HTTP-04","LOW","Explicit referrer policy not found","Choose an explicit referrer policy based on the privacy needs of the site."),
        ("permissions-policy","HTTP-05","LOW","Permissions policy not found","Restrict unneeded browser capabilities for the application."),
    ]
    for key,code,severity,title,fix in policies:
        if key not in headers:
            result.add(code,severity,title,"This header is missing from the supplied text. Applicability depends on the response type.",fix,source=SOURCES["headers"])
    csp="; ".join(v for v,_ in headers.get("content-security-policy",[])).lower()
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        result.add("HTTP-06","MEDIUM","Frame embedding restriction not found",
                   "The sample lacks a framing policy.","Set a CSP frame-ancestors policy appropriate to the intended application.",source=SOURCES["headers"])
    if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        result.add("HTTP-07","MEDIUM","Permissive CSP directive",
                   "A CSP directive permits behavior that may weaken protection.",
                   "Review necessity; use nonces or hashes where suitable and test a stricter policy.",source=SOURCES["headers"])
    for cookie,number in headers.get("set-cookie",[]):
        lower=cookie.lower()
        if not re.search(r"(?:;|^)\s*secure(?:;|$)",lower):
            result.add("HTTP-08","MEDIUM","Cookie missing Secure attribute","A cookie in the sample lacks an explicit Secure attribute.","For sensitive or session cookies on HTTPS, add Secure.",number,SOURCES["headers"])
        if not re.search(r"(?:;|^)\s*httponly(?:;|$)",lower):
            result.add("HTTP-09","LOW","Cookie missing HttpOnly attribute","A cookie in the sample lacks HttpOnly.","Add HttpOnly to session cookies when client-side JavaScript does not require access.",number,SOURCES["headers"])
        if "samesite=" not in lower:
            result.add("HTTP-10","LOW","Cookie missing SameSite attribute","A cookie in the sample lacks SameSite.","Choose a SameSite policy compatible with the application.",number,SOURCES["headers"])
    if any(value=="*" for value,_ in headers.get("access-control-allow-origin",[])):
        result.add("HTTP-11","LOW","Wildcard CORS origin","The supplied response permits any origin.","Confirm that the resource is intentionally public. Use a narrow origin allowlist for private data.",source=SOURCES["headers"])
    result.notes.append("Only pasted headers were analyzed. No URL was fetched; header requirements depend on application behavior.")

def ssh_scan(text,result):
    checks={
        "permitrootlogin":("SSH-01","HIGH","Root login enabled",{"yes"},"Disable direct root login when feasible; use named accounts and audited elevation."),
        "passwordauthentication":("SSH-02","MEDIUM","Password authentication enabled",{"yes"},"Evaluate migration to key-based authentication or MFA before restricting passwords."),
        "permitemptypasswords":("SSH-03","HIGH","Empty passwords allowed",{"yes"},"Set PermitEmptyPasswords no."),
        "gatewayports":("SSH-04","MEDIUM","GatewayPorts allows broad binding",{"yes","clientspecified"},"Restrict forwarded listeners when not required."),
        "x11forwarding":("SSH-05","LOW","X11 forwarding enabled",{"yes"},"Disable X11 forwarding where not needed."),
        "allowagentforwarding":("SSH-06","LOW","Agent forwarding enabled",{"yes"},"Disable agent forwarding for accounts that do not require it."),
        "strictmodes":("SSH-07","MEDIUM","Strict permission checks disabled",{"no"},"Enable StrictModes and correct file ownership or permissions."),
    }
    for number,line in enumerate(text.splitlines(),1):
        stripped=line.split("#",1)[0].strip()
        if not stripped:
            continue
        parts=re.split(r"\s+|\s*=\s*",stripped,maxsplit=1)
        if len(parts)!=2:
            continue
        option,value=parts[0].lower(),parts[1].strip().lower()
        if option in checks:
            code,severity,title,values,fix=checks[option]
            if value in values:
                result.add(code,severity,title,"An explicit setting warrants review for your environment.",fix,number,SOURCES["ssh"])
    result.notes+=["Include files, Match blocks, defaults and actual effective daemon configuration are not evaluated.",
                   "Do not change remote authentication until a recovery path and alternate session are tested."]

LOG_PATTERNS = {
    "auth_failure": re.compile(r"(?i)failed password|authentication failure|invalid user|login failed"),
    "denied": re.compile(r"(?i)permission denied|access denied|forbidden"),
    "http_4xx": re.compile(r'(?:"\s+|status[=: ]+)(?:401|403|429)\b'),
    "http_5xx": re.compile(r'(?:"\s+|status[=: ]+)5\d\d\b'),
    "errors": re.compile(r"(?i)\b(?:critical|fatal|exception|panic|error)\b"),
}
def logs_scan(text,result):
    count=Counter()
    first={}
    for number,line in enumerate(text.splitlines(),1):
        for name,regex in LOG_PATTERNS.items():
            if regex.search(line):
                count[name]+=1
                first.setdefault(name,number)
    mapping={
        "auth_failure":("LOG-01","Authentication failures","Correlate with known login activity, source telemetry and account protection."),
        "denied":("LOG-02","Access-denied events","Review authorization and correlate repeated events; a denial alone is not an incident."),
        "http_4xx":("LOG-03","HTTP authentication / rate-limit responses","Verify expected authentication behavior and review abnormal rates."),
        "http_5xx":("LOG-04","HTTP server errors","Investigate application health and error patterns without exposing request contents."),
        "errors":("LOG-05","Error-level indicators","Review error rates, changes and supporting service telemetry."),
    }
    for name,total in count.items():
        code,title,fix=mapping[name]
        severity="MEDIUM" if total>=5 and name=="auth_failure" else "INFO"
        result.add(code,severity,title,f"{total:,} matching text lines. Categories may overlap.",fix,first[name],SOURCES["logs"])
    secret_scan(text,result)
    result.notes.append("No raw log lines, IP addresses, identities or credential values are included. Text matching alone cannot prove compromise.")

def docker_scan(text,result):
    lines=[(i,line.strip()) for i,line in enumerate(text.splitlines(),1) if line.strip() and not line.lstrip().startswith("#")]
    user_directives=[]
    for number,line in lines:
        match=re.match(r"(?i)^([a-z]+)\s+(.*)$",line)
        if not match:
            continue
        directive,value=match.group(1).upper(),match.group(2)
        if directive=="FROM":
            # Track only the image token, not values from private registries.
            image=re.sub(r"^--platform=\S+\s+","",value).split(" ",1)[0]
            if ":" not in image.rsplit("/",1)[-1] and "@" not in image or image.endswith(":latest"):
                result.add("DOCKER-01","LOW","Unpinned image tag","Base image may change between builds.","Use a reviewed version or digest and update deliberately.",number,SOURCES["container"])
            user_directives=[]
        if directive=="USER":
            user_directives.append((number,value))
        if directive=="RUN" and re.search(r"(?i)\b(curl|wget)\b.*\|\s*(?:sh|bash)\b",value):
            result.add("DOCKER-02","MEDIUM","Downloaded script piped to shell","Build executes a fetched script without visible review.","Use a reviewed package or verified pinned artifact.",number,SOURCES["container"])
        if directive in {"ADD","COPY"} and re.match(r"\.?\s*\.\s*$",value):
            result.add("DOCKER-03","INFO","Broad build context copy","A broad copy may include unintended files.","Use .dockerignore and explicitly copy necessary files.",number,SOURCES["container"])
    if not user_directives:
        result.add("DOCKER-04","MEDIUM","Final stage has no explicit USER","Runtime identity depends on the base image and deployment.","Prefer a non-root runtime user where feasible.",source=SOURCES["container"])
    elif user_directives[-1][1].split(":")[0] in {"root","0"}:
        result.add("DOCKER-05","MEDIUM","Final stage explicitly runs as root","The runtime user is explicitly privileged in the final stage.","Use a dedicated non-root runtime user.",user_directives[-1][0],SOURCES["container"])
    secret_scan(text,result)
    result.notes.append("Dockerfile-only review; base image contents, runtime security context and dependency versions are not inspected.")

def json_scan(text,result):
    duplicates=[]
    def pairs(items):
        d={}
        for key,value in items:
            if key in d:
                duplicates.append(True)
            d[key]=value
        return d
    try:
        json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-standard JSON")))
    except (ValueError,RecursionError):
        result.add("JSON-01","INFO","JSON syntax is invalid or too deeply nested","The document could not be parsed as standard JSON.",
                   "Validate the configuration in the environment that consumes it; use a schema and bounded input.")
        return
    if duplicates:
        result.add("JSON-02","MEDIUM","Duplicate JSON keys",f"{len(duplicates)} duplicate keys were found; parser behavior may differ.",
                   "Remove duplicate keys and enforce an explicit schema.")
    else:
        result.notes.append("JSON parsed successfully. Schema and security semantics were not validated.")
    secret_scan(text,result)

def fingerprint_scan(text,result):
    result.notes.append("SHA-256 identifies the exact submitted UTF-8 text; compare only with a trusted known-good hash.")
    result.notes.append("A hash by itself does not establish whether a file is safe or malicious.")

TOOLS: dict[str,Callable] = {
    "python": python_scan, "headers": headers_scan, "ssh": ssh_scan, "logs": logs_scan,
    "docker": docker_scan, "json": json_scan, "secrets": secret_scan, "fingerprint": fingerprint_scan,
}

def run_audit(tool: str, text: str) -> AuditResult:
    if tool not in TOOLS:
        raise ValueError("Unknown tool")
    if not isinstance(text,str):
        raise ValueError("Text required")
    data=text.encode("utf-8")
    if not data or len(data)>MAX_BYTES or "\x00" in text:
        raise ValueError("Input must be nonempty UTF-8 text <=80KB")
    result=AuditResult(tool,hashlib.sha256(data).hexdigest(),len(data),len(text.splitlines()))
    TOOLS[tool](text,result)
    return result
