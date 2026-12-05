"""Curated offline defensive playbooks, available without the AI provider."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Playbook:
    titles: tuple[str, str, str]
    objective: str
    steps: tuple[str, ...]
    verify: tuple[str, ...]
    source: str

    def render(self, lang: str):
        language_index = {"ku": 0, "ar": 1, "en": 2}.get(lang, 2)
        return "\n".join([
            self.titles[language_index], "━━━━━━━━━━━━━━", self.objective, "",
            "Action checklist:", *[f"{i}. {s}" for i, s in enumerate(self.steps, 1)],
            "", "Verification:", *[f"• {s}" for s in self.verify],
            "", "Reference: " + self.source,
            "Scope: systems you own or are authorized to administer.",
        ])

PLAYBOOKS = {
    "account": Playbook(
        ("🔑 ئەکاونتی تووشبوو", "🔑 اختراق حساب مشتبه", "🔑 Suspected account takeover"),
        "Contain suspected account misuse while preserving legitimate access.",
        (
            "Use a trusted device. Record the time and symptoms; avoid clicking links in suspicious messages.",
            "Review active sessions and security notifications through the official account settings.",
            "Revoke unauthorized sessions and rotate the affected password or access secret.",
            "Enable phishing-resistant MFA where supported; secure recovery methods.",
            "Review account changes, forwarding rules and authorized integrations. Notify impacted people through a trusted channel.",
        ),
        ("Unknown sessions are removed.", "Recovery options and MFA are under the owner's control.", "Review access logs for recurring activity."),
        "https://www.cisa.gov/secure-our-world",
    ),
    "secret": Playbook(
        ("🔐 کلیل و تۆکنی ئاشکرا", "🔐 تسرب مفتاح أو توكن", "🔐 Exposed credential"),
        "Treat disclosed production credentials as potentially compromised.",
        (
            "Identify the affected credential and its authorized scope without copying it into more chats.",
            "Revoke or rotate it in the official provider console.",
            "Update the application using an environment variable or managed secret store.",
            "Remove hardcoded copies and review repository history, deployment logs, and backups for exposure.",
            "Audit actions taken with the old credential and reduce privileges for the replacement.",
        ),
        ("New credential works in the application.", "Old credential has been invalidated.", "No raw values appear in source or diagnostics."),
        "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    ),
    "ssh": Playbook(
        ("🖥 پاراستنی SSH", "🖥 تقوية SSH", "🖥 SSH hardening"),
        "Reduce remote administration risk without locking out legitimate administrators.",
        (
            "Keep a trusted recovery console and a verified configuration backup.",
            "Use supported SSH software and apply security patches.",
            "Prefer controlled public-key authentication and restrict account access.",
            "Disable unnecessary root, password, forwarding and legacy options where compatible with operational needs.",
            "Validate changes against the official sshd documentation and test with a second authorized session before closing the first.",
            "Review authentication logs and follow a documented rollback plan.",
        ),
        ("An authorized non-root administrator can connect.", "Unneeded authentication methods are disabled.", "Recovery access is available."),
        "https://man.openbsd.org/sshd_config",
    ),
    "web": Playbook(
        ("🌐 پاراستنی Web", "🌐 تقوية تطبيق الويب", "🌐 Web application hardening"),
        "Build layered protection for your own web application.",
        (
            "Inventory entry points and classify public, authenticated, and privileged functions.",
            "Enforce authorization on the server for every protected resource.",
            "Validate input, parameterize database operations and encode output for its context.",
            "Require HTTPS, secure session cookies, and context-appropriate security headers.",
            "Rate-limit sensitive actions, keep dependencies current, and log security events without secrets.",
            "Write negative tests for unauthorized access and incorrect input.",
        ),
        ("Denied users cannot access protected resources.", "Session cookies have suitable flags.", "Headers and tests match the deployed application."),
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    ),
    "email": Playbook(
        ("🎣 فێربوونی دژە فیشینگ", "🎣 التوعية بالتصيد", "🎣 Phishing awareness"),
        "Teach recognition using fictional, clearly marked training examples; collect no credentials.",
        (
            "Label every example as TRAINING — not a real company or system.",
            "Use fictional sender names and placeholder links that do not lead to a login service.",
            "Teach verification of sender, domain, unexpected urgency and request legitimacy.",
            "Practice using a reporting button or internal help channel; do not solicit passwords or sensitive data.",
            "Debrief participants on warning signs and protective actions without shaming them.",
        ),
        ("Training has no login fields, submission endpoint or credential collection.", "Participants know how to report a suspicious message."),
        "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing",
    ),
    "incident": Playbook(
        ("🚨 بەڕێوەبردنی Incident", "🚨 الاستجابة للحوادث", "🚨 Incident triage"),
        "Document and contain suspected security incidents on authorized systems.",
        (
            "Start a timeline with timestamps and time zone; record who observed which symptom.",
            "Protect relevant logs and artifacts in restricted, read-only working copies.",
            "Identify affected assets and business impact. Keep facts separate from hypotheses.",
            "Coordinate containment with authorized responders. Preserve evidence when possible.",
            "Remove the root cause, recover safely, and monitor for recurrence.",
            "Write an incident review with corrective actions, owners and dates.",
        ),
        ("Evidence handling is documented.", "Containment and recovery were verified.", "Corrective actions have owners."),
        "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
    ),
    "backup": Playbook(
        ("💾 Backup و گەڕاندنەوە", "💾 النسخ الاحتياطي والاستعادة", "💾 Backups & recovery"),
        "Make recovery an explicit, tested capability rather than an assumption.",
        (
            "Identify essential data, configuration, and recovery dependencies.",
            "Set recovery-time and recovery-point objectives appropriate to the service.",
            "Maintain protected backups separate from the production credentials and systems.",
            "Test restoration in an isolated environment and document integrity checks.",
            "Review backup access, retention, encryption, and alerting.",
        ),
        ("A test restore succeeds.", "Recovery time and data-loss window are measured.", "Backup privileges are restricted."),
        "https://www.cisa.gov/stopransomware",
    ),
    "container": Playbook(
        ("📦 پاراستنی Container", "📦 تقوية الحاويات", "📦 Container security"),
        "Reduce container privileges and deployment supply-chain risk.",
        (
            "Select a trusted minimal base image and maintain a patch policy.",
            "Run as a non-root identity unless a specific reviewed requirement prevents it.",
            "Avoid privileged execution, unnecessary capabilities and sensitive host mounts.",
            "Use runtime secret injection; never bake secrets into images.",
            "Review built image contents and dependencies, and enforce least-privilege network access.",
        ),
        ("Runtime identity is non-root.", "No unnecessary capabilities or sensitive mounts.", "Secrets are not present in image history."),
        "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
    ),
    "logs": Playbook(
        ("📋 Log و تایبەتمەندی", "📋 السجلات والخصوصية", "📋 Log privacy & monitoring"),
        "Collect actionable security events without turning logs into a secret store.",
        (
            "Choose the events necessary for incident detection and operational diagnosis.",
            "Record time, outcome, event class, and a minimal correlation identifier.",
            "Exclude passwords, tokens, private content and other unnecessary sensitive data.",
            "Restrict log access, set retention, and protect integrity.",
            "Test alerts with synthetic events; tune noisy rules and investigate unexpected gaps.",
        ),
        ("Synthetic events appear as expected.", "Logs do not contain raw secrets.", "Retention and access policies are documented."),
        "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
    ),
    "review": Playbook(
        ("🔎 پشکنینی Secure Code", "🔎 مراجعة الكود الآمن", "🔎 Secure code review"),
        "Make code review systematic and focused on prevention and remediation.",
        (
            "Identify trust boundaries, privileged operations and external dependencies.",
            "Review authentication, resource authorization, data validation and error handling.",
            "Look for embedded credentials, unsafe deserialization and risky shell invocation.",
            "Trace sensitive data from input through storage, logging and output.",
            "Prioritize findings by business impact and likelihood; suggest a concrete safe fix.",
            "Add regression tests to demonstrate that the fix preserves valid behavior and denies invalid access.",
        ),
        ("Findings include scope, evidence and mitigation.", "Regression tests pass.", "Remaining risk is explicitly documented."),
        "https://cheatsheetseries.owasp.org/",
    ),
}
