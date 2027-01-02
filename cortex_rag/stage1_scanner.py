"""Stage 1 static scanner (`24` rules: targeted Python `ast` + Tree-sitter JS/TS AST, plus regex rules).

Covers SQLi, command injection, RCE/eval, weak hashing, XSS (JS/TS AST), unsafe YAML (Python `ast`),
hardcoded secrets, and regex heuristics for privacy/platform checks.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import logging
import re
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence, Set, Tuple

from cortex_rag.state import SeverityLevel, Stage1Finding

logger = logging.getLogger(__name__)

RuleTestFn = Callable[[str, str, int, List[str]], bool]


class RuleDefinition:
    """Specification for a deterministic polyglot SAST rule."""

    def __init__(
        self,
        rule_id: str,
        category: str,
        title: str,
        severity: SeverityLevel,
        cwe: str,
        owasp: str,
        compliance_control: str,
        test_fn: RuleTestFn,
        exploit: str,
        bad_code: str,
        good_code: str,
        supported_languages: Optional[List[str]] = None,
    ):
        self.rule_id = rule_id
        self.category = category
        self.title = title
        self.severity = severity
        self.cwe = cwe
        self.owasp = owasp
        self.compliance_control = compliance_control
        self.test_fn = test_fn
        self.exploit = exploit
        self.bad_code = bad_code
        self.good_code = good_code
        self.supported_languages = supported_languages or ["polyglot"]


# ---------------------------------------------------------------------------
# 1. SQL INJECTION (CWE-89) - POLYGLOT IMPLEMENTATION
# ---------------------------------------------------------------------------

def _test_sqli_polyglot(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects SQL Injection patterns across JS/TS, Python, and regex-covered languages."""
    # Skip UI helper calls (toasts, telemetry, DOM class toggles) that mention SQL keywords in display strings.
    if re.search(r"showToast|updateTelemetry|classList", line, re.IGNORECASE):
        return False

    # Common SQL DDL/DML keywords
    has_sql_verb = bool(
        re.search(
            r"\b(SELECT\s+[\w\*]+|\bINSERT\s+INTO\b|\bUPDATE\s+[a-zA-Z0-9_]+\s+SET\b|\bDELETE\s+FROM\b|\bDROP\s+TABLE\b|\bALTER\s+TABLE\b|\bCREATE\s+TABLE\b)",
            line,
            re.IGNORECASE,
        )
    )

    # JavaScript / TypeScript / Dart concatenation
    if has_sql_verb and re.search(r"(\+\s*[\w\$\.]+|\$\{[^\}]+\}|\%s|\.format\(|f\"|f')", line, re.IGNORECASE):
        return True

    # Python direct query f-string or string formatting
    if re.search(r"(cursor|db|connection|conn)\.execute\s*\(\s*(f[\"']|[\"'].*\%s|\.format\()", line, re.IGNORECASE):
        return True
    if re.search(r"(db|pool|client|conn|cursor)\.query\s*\(\s*[`'\"][^)]*(\+|\$\{)", line, re.IGNORECASE):
        return True

    # Java & Kotlin: statement.executeQuery("..." + var), connection.prepareStatement("..." + var)
    if re.search(r"(statement|stmt)\.execute(Query|Update)?\s*\(\s*[\"'].*?\+\s*\w+", line, re.IGNORECASE):
        return True
    if re.search(r"prepareStatement\s*\(\s*[\"'].*?\+\s*\w+", line, re.IGNORECASE):
        return True
    if re.search(r"(statement|stmt|connection)\.execute(Query|Update)?\s*\(\s*\"[^\"]*\$[a-zA-Z0-9_]+", line):
        return True

    # C# / .NET: new SqlCommand("..." + var), ExecuteReader("..." + var)
    if re.search(r"new\s+SqlCommand\s*\(\s*(\$?\".*?(\+|\{)|@?\".*?\+\s*\w+)", line, re.IGNORECASE):
        return True
    if re.search(r"\.Execute(Reader|NonQuery|Scalar)\s*\(\s*\$?\".*?(\+|\{)", line, re.IGNORECASE):
        return True

    # Go: fmt.Sprintf SQL queries
    if has_sql_verb and re.search(r"fmt\.Sprintf\s*\(\s*[\"'].*?%[svdq]", line):
        return True
    if re.search(r"(db|tx)\.Query(Row)?\s*\(\s*fmt\.Sprintf", line):
        return True

    # Rust: sqlx::query with format!
    if re.search(r"sqlx::query\s*!\s*\(\s*&?format!\s*\(", line):
        return True
    if has_sql_verb and re.search(r"format!\s*\(\s*[\"'].*?\{\}", line):
        return True

    # Ruby: ActiveRecord .where with string interpolation or find_by_sql
    if re.search(r"\.where\s*\(\s*[\"'].*?#\{", line):
        return True
    if re.search(r"find_by_sql\s*\(\s*[\"'].*?#\{", line):
        return True

    # PHP: mysql_query / mysqli_query / PDO query with string concatenation
    if re.search(r"(mysql_query|mysqli_query)\s*\([^,)]*,\s*[\"'].*?\.\s*\$[a-zA-Z0-9_]+", line, re.IGNORECASE):
        return True
    if re.search(r"->query\s*\(\s*[\"'][^\"']*SELECT.*?(\.\s*\$|\$[a-zA-Z0-9_]+)", line, re.IGNORECASE):
        return True

    # Swift: String(format:) SQL injection
    if has_sql_verb and re.search(r"String\s*\(\s*format:\s*[\"'].*?%[@ds]", line):
        return True

    # Scala: String interpolation in Slick/JDBC (sqlu"...", sql"...", s"SELECT ... $var")
    if re.search(r"(sqlu|sql)\"[^\"]*\$[a-zA-Z0-9_]+", line):
        return True
    if has_sql_verb and re.search(r"s\"[^\"]*\$[a-zA-Z0-9_]+", line):
        return True

    return False


# ---------------------------------------------------------------------------
# 2. COMMAND INJECTION & RCE (CWE-78, CWE-95) - POLYGLOT IMPLEMENTATION
# ---------------------------------------------------------------------------

def _test_rce_polyglot(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects Remote Code Execution / Dynamic Eval across Python, JS/TS, Ruby, PHP, Java, etc."""
    # JavaScript / TypeScript eval & Function constructor
    if re.search(r"(?<!\.)\b(eval|new\s+Function|vm\.runInThisContext)\s*\(", line):
        return True

    # Python dynamic execution
    if re.search(r"(?<!\.)\b(eval|exec|compile)\s*\(\s*[\w\$\.]+", line) and not re.search(r"test_|mock|fixture", line, re.IGNORECASE):
        return True

    # Ruby eval
    if re.search(r"(?<!\.)\b(eval|instance_eval|class_eval)\s*\(\s*[\"']?#\{|(?<!\.)\b(eval)\s*\(\s*[a-zA-Z0-9_]+", line):
        return True

    # PHP eval
    if re.search(r"(?<!\.)\beval\s*\(\s*\$[a-zA-Z0-9_]+", line):
        return True

    return False


def _test_cmd_inject_polyglot(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects Command Injection sinks across Python, JS/TS, Java, Kotlin, C#, C/C++, Go, Rust, Ruby, PHP, Swift."""
    # Node.js: child_process.exec with concatenation
    if re.search(r"(child_process\.exec|(?<!\.)\bexec\s*\(|execSync)\s*\([^)]*(\+|\$\{)", line):
        return True

    # Python: os.system, subprocess with shell=True
    if re.search(r"(os\.system|os\.popen)\s*\([^)]*(\+|\%|f[\"']|\.format)", line):
        return True
    if re.search(r"subprocess\.(Popen|call|run|check_output)\s*\([^)]*shell\s*=\s*True[^)]*(\+|f[\"']|\%|\.format)", line):
        return True

    # Java & Kotlin: Runtime.getRuntime().exec() with dynamic concat
    if re.search(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*[\"'].*?\+", line):
        return True
    if re.search(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*\"[^\"]*\$", line):
        return True
    if re.search(r"ProcessBuilder\s*\(\s*\"[^\"]*\"\s*\+\s*\w+", line):
        return True

    # C# / .NET: Process.Start with raw string concat
    if re.search(r"Process\.Start\s*\(\s*[\"'].*?\+\s*\w+", line):
        return True
    if re.search(r"ProcessStartInfo\s*\(\s*[\"'].*?\+\s*\w+", line):
        return True

    # C / C++: system() or popen() with concatenated input
    if re.search(r"\b(system|popen)\s*\(\s*[\w\.\->]+\s*\)", line) and not re.search(r"system\s*\(\s*[\"'][a-zA-Z0-9_\-\s]+[\"']\s*\)", line):
        # dynamic variable passed to system()
        return True

    # Go: exec.Command with sh -c and fmt.Sprintf
    if re.search(r"exec\.Command\s*\(\s*[\"'](sh|bash|cmd|powershell)[\"'],\s*[\"'](-c|/c)[\"'],\s*(fmt\.Sprintf|\w+\s*\+)", line):
        return True

    # Rust: Command::new("sh").arg("-c").arg(format!(...))
    if re.search(r"Command::new\s*\(\s*[\"'](sh|bash|cmd)[\"']\).*?arg\s*\(\s*format!", line):
        return True

    # Ruby: system(), `` backticks, exec() with string interpolation
    if re.search(r"(system|exec)\s*\(\s*\"[^\"]*#\{[^\}]+\}\"", line):
        return True
    if re.search(r"`[^`]*#\{[^\}]+\}`", line):
        return True

    # PHP: exec, shell_exec, system, passthru with variables
    if re.search(r"\b(shell_exec|exec|system|passthru|popen)\s*\(\s*(\$[a-zA-Z0-9_]+|[\"'].*?\.\s*\$)", line):
        return True

    # Swift: Process() / NSTask with shell command or raw process execution
    if re.search(r"(Process\(\)|NSTask\(\)|NSTask\.launchedProcess).*?(arguments|launchPath|executableURL)", line) or re.search(r"Process\(\).*?arguments\s*=\s*\[[\"']-c[\"'],\s*[\w\.\+]+", line):
        return True
    if re.search(r"\bNSTask\.launchedProcess\s*\(", line):
        return True

    # Scala: sys.process or Process(...) execution
    if re.search(r"\b(import\s+scala\.sys\.process|sys\.process)\b", line):
        return True
    if re.search(r"\bProcess\s*\(\s*(Seq\s*\([^)]*\)|[\"'].*?\+\s*\w+|\w+)\s*\)\.(run|!)", line):
        return True
    if re.search(r"(\"|'|\)|\w+)\s*\.\s*(!|!!)", line):
        return True

    return False


# ---------------------------------------------------------------------------
# 3. BUFFER OVERFLOW & DANGEROUS C/C++ FUNCTIONS (CWE-120, CWE-242, CWE-134)
# ---------------------------------------------------------------------------

def _test_c_buffer_overflow(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects unsafe C/C++ functions: gets, strcpy, strcat, sprintf without bounds, format string."""
    # gets() is unconditionally banned (removed in C11)
    if re.search(r"\bgets\s*\(", line):
        return True
    # strcpy / strcat without bounds checking
    if re.search(r"\b(strcpy|strcat)\s*\(", line) and not re.search(r"strncpy|strncat", line):
        return True
    # sprintf without size limit
    if re.search(r"\bsprintf\s*\(", line) and not re.search(r"snprintf", line):
        return True
    # Format string attack: printf(user_input) instead of printf("%s", user_input)
    if re.search(r"\bprintf\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)", line):
        return True
    return False


# ---------------------------------------------------------------------------
# 4. RUST UNSAFE & CRITICAL ERROR SUPPRESSION (CWE-20, CWE-248)
# ---------------------------------------------------------------------------

def _test_rust_unsafe_unwrap(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects uninspected unsafe {} blocks or .unwrap() in production request handlers."""
    # Rust unsafe blocks
    if re.search(r"\bunsafe\s*\{", line):
        return True
    # Direct .unwrap() in request or auth handlers, or on user input variables
    if re.search(r"(req|request|param|payload|input|header|query|body|token|user_id|data)\b.*?\.unwrap\(\)", line, re.IGNORECASE):
        return True
    if re.search(r"\.unwrap\(\)", line) and any(
        kw in raw_code.lower() for kw in ("request", "payload", "handler", "auth", "token", "actix_web", "warp", "axum")
    ):
        return True
    return False


# ---------------------------------------------------------------------------
# 5. BROKEN CRYPTOGRAPHY (CWE-328) - POLYGLOT IMPLEMENTATION
# ---------------------------------------------------------------------------

def _test_crypto_weak_polyglot(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects MD5 and SHA-1 in Python, JS, Java, Kotlin, C#, Go, Rust, Ruby, PHP, Swift, C/C++."""
    if re.search(r"usedforsecurity\s*=\s*false", line, re.IGNORECASE):
        return False

    # Node.js
    if re.search(r"createHash\(['\"](md5|sha1)['\"]\)", line, re.IGNORECASE):
        return True

    # Python
    if re.search(r"hashlib\.(md5|sha1)\(", line, re.IGNORECASE) and not re.search(r"usedforsecurity\s*=\s*False", line, re.IGNORECASE):
        return True

    # Java & Kotlin: MessageDigest.getInstance("MD5" / "SHA-1")
    if re.search(r"MessageDigest\.getInstance\s*\(\s*[\"'](MD5|SHA-1|SHA1)[\"']\)", line, re.IGNORECASE):
        return True

    # C# / .NET: MD5.Create(), SHA1.Create()
    if re.search(r"(MD5|SHA1)\.(Create|ComputeHash)\s*\(", line):
        return True
    if re.search(r"new\s+(MD5|SHA1)CryptoServiceProvider\s*\(", line):
        return True

    # Go: md5.New(), sha1.New(), md5.Sum()
    if re.search(r"\b(md5|sha1)\.(New|Sum)\s*\(", line):
        return True

    # Ruby: Digest::MD5, Digest::SHA1
    if re.search(r"Digest::(MD5|SHA1)", line):
        return True

    # PHP: md5($pass), sha1($pass)
    if re.search(r"\b(md5|sha1)\s*\(\s*\$[a-zA-Z0-9_]+", line, re.IGNORECASE):
        return True

    # Swift: CC_MD5, Insecure.MD5
    if re.search(r"\b(CC_MD5|Insecure\.MD5|Insecure\.SHA1)\b", line):
        return True

    # C/C++: MD5_Init, SHA1_Init
    if re.search(r"\b(MD5_Init|SHA1_Init|MD5_Update)\b", line):
        return True

    # Generic md5/sha1 function invocation
    if re.search(r"\b(md5|sha1)\s*\(", line, re.IGNORECASE) and not re.search(r"test|spec|assert", line, re.IGNORECASE):
        return True

    return False


# ---------------------------------------------------------------------------
# 6. HARDCODED SECRETS (CWE-798) - POLYGLOT IMPLEMENTATION
# ---------------------------------------------------------------------------

def _test_secret_aws(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    return bool(re.search(r"(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}", line))


def _test_secret_openai(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    return bool(re.search(r"(sk-[a-zA-Z0-9_\-]{20,})", line))


def _test_secret_github(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    return bool(re.search(r"(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{40,})", line))


def _test_secret_db(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    # Standard DB URI
    if re.search(
        r"(postgres|mysql|mongodb|redis|mariadb|sqlserver):\/\/[a-zA-Z0-9_\-\.]+:[^@\s'\"]+@[a-zA-Z0-9_\-\.]+",
        line,
        re.IGNORECASE,
    ):
        return True
    # Java / .NET / Spring connection strings with explicit passwords
    if re.search(r"spring\.datasource\.password\s*=\s*[^\s]{4,}", line, re.IGNORECASE):
        return True
    if re.search(r"(Password|Pwd)\s*=\s*[^;'\"]{5,};", line, re.IGNORECASE) and "Data Source" in line:
        return True
    return False


def _test_secret_jwt(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    if re.search(r"BEGIN (RSA|OPENSSH|EC|DSA)? ?PRIVATE KEY", line):
        return True
    return bool(re.search(r"(JWT_SECRET|jwtSecret|TOKEN_SECRET)\s*=\s*['\"][^'\"]{8,}['\"]", line, re.IGNORECASE))


# ---------------------------------------------------------------------------
# 7. XSS & CLIENT INJECTION (CWE-79) - POLYGLOT IMPLEMENTATION
# ---------------------------------------------------------------------------

def _test_xss_polyglot(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects XSS sinks in JS/TS, PHP, Python templates, Ruby on Rails."""
    # JS / React / DOM
    if re.search(r"(dangerouslySetInnerHTML|\.innerHTML\s*=)", line):
        return True

    # PHP unescaped echo / print
    if re.search(r"\b(echo|print|printf)\s+.*(\$_GET|\$_POST|\$_REQUEST)", line, re.IGNORECASE) and not re.search(r"(htmlspecialchars|htmlentities|strip_tags)\s*\(", line, re.IGNORECASE):
        return True

    # Python Jinja | safe filter or Markup()
    if re.search(r"\{\{[^\}]+?\|\s*safe\s*\}\}", line) or re.search(r"Markup\s*\(\s*f?[\"'].*?\+", line):
        return True

    # Ruby on Rails .html_safe or raw()
    if re.search(r"(\.html_safe\b|raw\s*\(\s*params\[)", line):
        return True

    return False


# ---------------------------------------------------------------------------
# 8. PRIVACY, COPPA, GOOGLE FONTS, REPLAY, CAN-SPAM, SUPABASE
# ---------------------------------------------------------------------------

def _test_coppa_agegate(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    is_auth_or_reg = (
        re.search(r"(app|router)\.(post|put)\s*\(\s*['\"][^'\"]*(register|signup|create-account|users)['\"]", line, re.IGNORECASE)
        or re.search(r"function\s+(register|signUp|createUser|handleRegistration|registration|signupScreen|signupPage|registerScreen|registerPage)\w*\b", line, re.IGNORECASE)
        or re.search(r"class\s+(Register|SignUp|Registration|CreateAccount)\w*\s+extends", line, re.IGNORECASE)
        or re.search(r"(auth\.signUp|createUserWithEmailAndPassword)\s*\(", line, re.IGNORECASE)
        or re.search(r"<form[^>]+(id|class|name|action)=[\"'][^\"']*(register|signup|create-account)", line, re.IGNORECASE)
        or re.search(r"const\s+(register|signup|createUser|registerPage|signupScreen|registration)\w*\s*=\s*(async\s*)?\(", line, re.IGNORECASE)
        or re.search(r"func\s+(Register|SignUp|CreateUser)\b", line)
        or re.search(r"def\s+(register|sign_up|create_user)\b", line)
    )
    if not is_auth_or_reg:
        return False

    code_arr = lines if lines else (raw_code.split("\n") if raw_code else [])
    start = max(0, idx - 5)
    end = min(len(code_arr), idx + 80)
    code_only = "\n".join(
        l for l in code_arr[start:end]
        if not l.strip().startswith("//") and not l.strip().startswith("*") and not l.strip().startswith("#")
    )
    has_age_gate = re.search(
        r"(dob|birth_?date|birthday|bday|date_?of_?birth|birth_?year|age_?gate|parental_?consent|parent_?consent|coppa|under_?13|under_?16|under_?18|min_?age|verify_?age|age_?verif|is_?adult|is_?over_?13|is_?over_?18|over_?13|over_?18|user_?age|age_?check)",
        code_only,
        re.IGNORECASE,
    )
    return not bool(has_age_gate)


def _test_google_fonts(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    is_google_font = (
        re.search(r"GoogleFonts\.[a-zA-Z0-9_]+\s*\(", line, re.IGNORECASE)
        or re.search(r"import\s+['\"]package:google_fonts\/google_fonts\.dart['\"]", line, re.IGNORECASE)
        or re.search(r"google_fonts\s*:\s*.+", line, re.IGNORECASE)
        or re.search(r"<link[^>]+href=[\"']https?:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com)", line, re.IGNORECASE)
        or re.search(r"@import\s+(url\()?[`'\"]https?:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com)", line, re.IGNORECASE)
        or re.search(r"src:\s*url\([`'\"]?https?:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com)", line, re.IGNORECASE)
    )
    if not is_google_font:
        return False

    is_flutter_line = bool(re.search(r"GoogleFonts|google_fonts", line, re.IGNORECASE))
    if is_flutter_line:
        code_arr = lines if lines else (raw_code.split("\n") if raw_code else [])
        has_active_config = any(
            re.search(r"allowRuntimeFetching\s*=\s*false", l, re.IGNORECASE)
            for l in code_arr
            if not l.strip().startswith("//") and not l.strip().startswith("#")
        )
        has_bundled_fonts = any(
            re.search(r"-\s+.*(fonts\/|google_fonts\/|\.(ttf|otf|woff2))", l, re.IGNORECASE)
            for l in code_arr
            if not l.strip().startswith("//") and not l.strip().startswith("#")
        )
        if has_active_config or has_bundled_fonts:
            return False
        return True

    return True


def _test_session_replay(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    is_replay_sdk = re.search(
        r"(LogRocket\.init\s*\(|FS\.identify\s*\(|FS\.restart\s*\(|FS\.init\s*\(|FullStory\.init\s*\(|window\[[\"']_fs_namespace[\"']\]|window\._fs_namespace|fullstory\.com\/s\/fs\.js|smartlookClient\.init\s*\(|smartlook\s*\(\s*['\"]init['\"]|Smartlook\.(instance\.)?(start|init|setup)\s*\(|clarity\s*\(\s*['\"]init['\"]|clarity\.ms|hotjar\.com|hj\s*\(\s*['\"]init['\"]|_hjSettings|heap\.load\s*\()",
        line,
        re.IGNORECASE,
    )
    if not is_replay_sdk:
        return False

    code_arr = lines if lines else (raw_code.split("\n") if raw_code else [])
    start = max(0, idx - 25)
    end = min(len(code_arr), idx + 15)
    surrounding = "\n".join(code_arr[start:end])

    has_consent = re.search(
        r"(if\s*\([^)]*(consent|cookieConsent|optIn|hasUserConsent|consent_status|analyticsConsent|trackingConsent|isConsented)|consentGranted|userConsentState|onConsent|consent\.granted|clarity\(['\"]consent['\"]|hj\(['\"]consent['\"]|FS\(['\"]consent['\"]|Smartlook\.(instance\.)?setConsent)",
        surrounding,
        re.IGNORECASE,
    )
    return not bool(has_consent)


def _test_email_compliance(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    is_mail_send = (
        re.search(r"(transporter|mailer|mail|client|sgMail|sendgrid|resend\.emails|mailgun\.messages|ses|nodemailer)\.(sendMail|sendEmail|send|create)\s*\(", line, re.IGNORECASE)
        or re.search(r"const\s+(mailOptions|emailData|messageData|emailPayload|newsletterOptions)\s*=\s*\{", line, re.IGNORECASE)
        or re.search(r"(sendWeeklyDigest|sendNewsletter|sendMarketingEmail|sendEmailNotification|dispatchEmail)\s*\(", line, re.IGNORECASE)
        or re.search(r"<(table|div|section|body)[^>]*(id|class)=[\"'][^\"']*(email|newsletter|mail-content|marketing)[\"']", line, re.IGNORECASE)
        or re.search(r"Mail::(to|send)\s*\(", line)
    )
    if not is_mail_send:
        return False

    code_arr = lines if lines else (raw_code.split("\n") if raw_code else [])
    start = max(0, idx - 5)
    end = min(len(code_arr), idx + 50)
    code_only = "\n".join(
        l for l in code_arr[start:end]
        if not l.strip().startswith("//") and not l.strip().startswith("*") and not l.strip().startswith("#")
    )
    has_unsub = bool(re.search(r"(unsubscribe|List-Unsubscribe|\{\{\s*unsubscribe|\<%asm_group_unsubscribe_url%\>|optout|opt-out|manage-preferences)", code_only, re.IGNORECASE))
    has_address = bool(re.search(r"(address|street|suite|p\.?o\.?\s*box|postal\s*code|zip\s*code|\b\d{5}\b|\{\{\s*(company|sender|physical)?_?address\s*\}\})", code_only, re.IGNORECASE))
    return not (has_unsub and has_address)


def _test_supabase_service_key(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    if re.search(r"(SUPABASE_SERVICE_KEY|SUPABASE_SERVICE_ROLE_KEY|supabase_service_role)\s*=\s*['\"][^'\"]+['\"]", line, re.IGNORECASE):
        return True
    if "eyJhbGciOi" in line and '"role":"service_role"' in line:
        return True
    return False


def _test_flutter_shared_prefs_pii(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    return bool(re.search(r"prefs\.setString(List)?\s*\(\s*['\"](token|auth|jwt|password|secret|access_token|refresh_token|ssn|apiKey)['\"]", line, re.IGNORECASE))


def _test_supabase_rls_disabled(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    return bool(re.search(r"ALTER\s+TABLE\s+.*\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY", line, re.IGNORECASE))


def _test_csharp_missing_authorize(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects missing [Authorize] attribute on C#/.NET ASP.NET Core controllers/action methods."""
    is_sensitive_action = (
        re.search(r"^\s*\[Http(Post|Put|Delete|Patch)\]", line, re.IGNORECASE)
        or re.search(r"public\s+(async\s+)?(Task<)?(IActionResult|ActionResult|IResult)[>\s]+(Delete|Update|Admin|Transfer|Reset|Create|Modify|Remove|SetRole)\w*\s*\(", line)
    )
    if not is_sensitive_action:
        return False

    code_arr = lines if lines else (raw_code.split("\n") if raw_code else [])
    start = max(0, idx - 15)
    surrounding = "\n".join(code_arr[start:idx + 1])
    if re.search(r"\[(Authorize|AllowAnonymous)\]", surrounding):
        return False

    class_scope = "\n".join(code_arr[:idx])
    if re.search(r"\[Authorize\][\s\r\n]*public\s+class", class_scope):
        return False

    return True


def _test_go_unchecked_error(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects Go unchecked error conditions using blank identifier '_ =' on critical operations."""
    if re.search(r"^\s*_\s*,\s*_\s*=\s*[\w\.\$]+\.(Write|Read|Exec|Query)", line):
        return True
    if re.search(r"^\s*_\s*=\s*(db|tx|stmt|conn|client|session)\.(Exec|Query|QueryRow|Commit|Rollback|Close)\s*\(", line):
        return True
    if re.search(r"^\s*_\s*=\s*(os|io|file|resp\.Body|w)\.(Remove|RemoveAll|Close|Write|WriteString)\s*\(", line):
        return True
    if re.search(r"^\s*_\s*=\s*(bcrypt|crypto|jwt|hash|token)\.\w+\s*\(", line):
        return True
    if re.search(r"^\s*_\s*=\s*(http|server)\.ListenAndServe\s*\(", line):
        return True
    if re.search(r"^\s*_\s*=\s*json\.Unmarshal\s*\(", line):
        return True
    return False


def _test_swift_keychain_storage(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects sensitive credentials stored in cleartext UserDefaults instead of Apple Keychain."""
    return bool(
        re.search(
            r"UserDefaults\.standard\.(set|setValue)\s*\([^)]*(password|token|secret|apiKey|auth|jwt|privateKey|credential)[^)]*",
            line,
            re.IGNORECASE,
        )
    )


def _test_hardcoded_passwords_and_secrets(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Detects hardcoded passwords in C/C++ and secrets in .properties / .env files."""
    trimmed = line.strip()
    if trimmed.startswith("//") or trimmed.startswith("#") or trimmed.startswith("/*") or trimmed.startswith("*"):
        return False

    # C/C++: char *pass = "...", const char* password = "...", #define DB_PASS "..."
    if re.search(
        r"(char\s*\*|char\s+\w+\[\d*\]|std::string|const\s+char\s*\*)\s*(password|passwd|pwd|secret|api_?key|auth_?token)\s*=\s*[\"'][^\"']{4,}[\"']",
        line,
        re.IGNORECASE,
    ):
        return True
    if re.search(
        r"#define\s+(DB_PASS|PASSWORD|PASSWD|SECRET_KEY|API_KEY|AUTH_TOKEN)\s+[\"'][^\"']{4,}[\"']",
        line,
        re.IGNORECASE,
    ):
        return True

    # Java / Spring / Config .properties / .env / .ini: password=..., secret=...
    prop_m = re.match(
        r"^\s*([a-zA-Z0-9_\.]*(password|secret|api_?key|auth_?token|jwt_?secret))\s*=\s*['\"]?([^\s'\"#\$]{5,})['\"]?",
        line,
        re.IGNORECASE,
    )
    if prop_m:
        val = prop_m.group(3).lower()
        if not val.startswith("${") and val not in ("change_me", "changeme", "todo", "example", "none", "false", "true", "null"):
            return True

    return False


def _test_py_yaml_load(line: str, raw_code: str, idx: int, lines: List[str]) -> bool:
    """Regex fallback for unsafe PyYAML deserialization (PY-YAML-LOAD)."""
    if re.search(r"\byaml\.unsafe_load(?:_all)?\s*\(", line):
        return True
    if re.search(r"\byaml\.load(?:_all)?\s*\(", line):
        if re.search(r"\b(SafeLoader|CSafeLoader)\b", line):
            return False
        return True
    return False


# Master Registry of Polyglot Rules
RULES: List[RuleDefinition] = [
    RuleDefinition(
        rule_id="SEC-SQLI-01",
        category="Database Attacks",
        title="SQL Injection Flaw (Raw Concatenation into Query)",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
        owasp="OWASP Top 10 A03:2021 - Injection",
        compliance_control="DATA-03",
        test_fn=_test_sqli_polyglot,
        exploit="Attackers can inject malicious SQL payloads (e.g. `' OR 1=1 --`) to bypass authorization or dump database tables.",
        bad_code='const sql = "SELECT * FROM users WHERE user = \'" + input + "\'";',
        good_code="const sql = 'SELECT * FROM users WHERE user = $1';\nconst result = await db.query(sql, [input]);",
        supported_languages=["python", "javascript", "typescript", "dart", "java", "kotlin", "csharp", "go", "rust", "ruby", "php", "swift", "scala"],
    ),
    RuleDefinition(
        rule_id="SEC-SECRET-AWS",
        category="Secret Leak",
        title="Hardcoded AWS Access Key ID Detected",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-798: Use of Hard-coded Credentials",
        owasp="OWASP Top 10 A07:2021 - Identification & Authentication Failures",
        compliance_control="IAM-01",
        test_fn=_test_secret_aws,
        exploit="Automated crawlers scan public repositories. Leaked AWS keys grant unauthorized cloud infrastructure access.",
        bad_code='const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";',
        good_code="const AWS_KEY = process.env.AWS_ACCESS_KEY_ID;",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-SECRET-OPENAI",
        category="Secret Leak",
        title="Exposed OpenAI / LLM API Key",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-798: Hardcoded Credentials",
        owasp="OWASP Top 10 A07:2021 - Identification & Authentication Failures",
        compliance_control="DATA-02",
        test_fn=_test_secret_openai,
        exploit="Attackers drain API credit quotas, fine-tune unauthorized models, or access prompt telemetry.",
        bad_code='const client = new OpenAI({ apiKey: "sk-proj-xyz1234567890abcdef123" });',
        good_code="const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-SECRET-GITHUB",
        category="Secret Leak",
        title="Exposed GitHub Personal Access Token",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-798: Hardcoded Credentials",
        owasp="OWASP Top 10 A07:2021 - Identification & Authentication Failures",
        compliance_control="OPS-01",
        test_fn=_test_secret_github,
        exploit="Allows attackers to push backdoors to source code, tamper with releases, or hijack CI/CD workflows.",
        bad_code='const GH_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuv";',
        good_code="const GH_TOKEN = process.env.GITHUB_TOKEN;",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-SECRET-DB",
        category="Secret Leak",
        title="Hardcoded Database URI with Embedded Password",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-798: Hardcoded Credentials",
        owasp="OWASP Top 10 A07:2021 - Identification & Authentication Failures",
        compliance_control="DATA-02",
        test_fn=_test_secret_db,
        exploit="Exposure of database connection credentials allows external attackers to dump production tables directly.",
        bad_code='const DB_URI = "postgres://admin:P@ssw0rd123@prod-db.internal:5432/main";',
        good_code="const DB_URI = process.env.DATABASE_URL;",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-SECRET-JWT",
        category="Secret Leak",
        title="Hardcoded JWT Secret or Private Encryption Key",
        severity=SeverityLevel.HIGH,
        cwe="CWE-321: Use of Hard-coded Cryptographic Key",
        owasp="OWASP Top 10 A02:2021 - Cryptographic Failures",
        compliance_control="DATA-01",
        test_fn=_test_secret_jwt,
        exploit="Allows attackers to forge administrative tokens with arbitrary claims and impersonate users.",
        bad_code='jwt.sign(payload, "my_static_secret_key_12345");',
        good_code="jwt.sign(payload, process.env.JWT_SIGNING_KEY);",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-RCE-EVAL",
        category="Remote Code Execution",
        title="Dangerous Dynamic Evaluation (eval / Function constructor)",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code",
        owasp="OWASP Top 10 A03:2021 - Injection",
        compliance_control="OPS-01",
        test_fn=_test_rce_polyglot,
        exploit="Enables Remote Code Execution (RCE). Arbitrary attacker code executes within system permissions.",
        bad_code='const output = eval("calculate(" + req.query.expr + ")");',
        good_code="// Avoid eval! Use safe parser libraries like mathjs or JSON.parse",
        supported_languages=["javascript", "typescript", "python", "ruby", "php"],
    ),
    RuleDefinition(
        rule_id="SEC-CMD-INJECT",
        category="Remote Code Execution",
        title="Command Injection Sink (child_process.exec / os.system / Process.Start)",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        owasp="OWASP Top 10 A03:2021 - Injection",
        compliance_control="OPS-01",
        test_fn=_test_cmd_inject_polyglot,
        exploit="Attackers append command separators (; or |) to execute arbitrary host commands.",
        bad_code='exec("ping -c 1 " + req.query.target);',
        good_code="execFile('ping', ['-c', '1', req.query.target]);",
        supported_languages=["python", "javascript", "typescript", "java", "kotlin", "csharp", "c", "cpp", "go", "rust", "ruby", "php", "swift", "scala"],
    ),
    RuleDefinition(
        rule_id="SEC-XSS-DOM",
        category="Injection & XSS",
        title="Cross-Site Scripting (XSS) via innerHTML / Raw Echo",
        severity=SeverityLevel.HIGH,
        cwe="CWE-79: Improper Neutralization of Input During Web Page Generation",
        owasp="OWASP Top 10 A03:2021 - Injection",
        compliance_control="OPS-01",
        test_fn=_test_xss_polyglot,
        exploit="Attackers can inject malicious script tags that hijack sessions or steal cookies.",
        bad_code='container.innerHTML = "<div>" + userInput + "</div>";',
        good_code="container.textContent = userInput; // or use DOMPurify.sanitize(userInput)",
        supported_languages=["javascript", "typescript", "html", "php", "python", "ruby"],
    ),
    RuleDefinition(
        rule_id="SEC-CRYPTO-WEAK",
        category="Cryptographic Weakness",
        title="Insecure Hashing Algorithm (MD5 / SHA1) for Passwords or Signatures",
        severity=SeverityLevel.HIGH,
        cwe="CWE-328: Use of Weak Hash",
        owasp="OWASP Top 10 A02:2021 - Cryptographic Failures",
        compliance_control="DATA-01",
        test_fn=_test_crypto_weak_polyglot,
        exploit="MD5 and SHA-1 have known collision attacks and are rapidly reversible via rainbow tables.",
        bad_code="const hash = crypto.createHash('md5').update(password).digest('hex');",
        good_code="const hash = await bcrypt.hash(password, 12);",
        supported_languages=["python", "javascript", "typescript", "java", "kotlin", "csharp", "go", "ruby", "php", "swift", "c", "cpp"],
    ),
    RuleDefinition(
        rule_id="SEC-C-BUFFER-OVERFLOW",
        category="Memory Safety & Buffer Overflow",
        title="Unsafe C/C++ Function Vulnerable to Buffer Overflow (gets / strcpy / sprintf)",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-120: Buffer Copy without Checking Size of Input",
        owasp="OWASP Top 10 A03:2021 - Injection",
        compliance_control="OPS-01",
        test_fn=_test_c_buffer_overflow,
        exploit="Unbounded memory copy functions allow buffer overflow, stack smashing, and arbitrary shellcode execution.",
        bad_code="char buf[64]; gets(buf); // or strcpy(dest, src);",
        good_code="fgets(buf, sizeof(buf), stdin); // or strncpy(dest, src, sizeof(dest)-1);",
        supported_languages=["c", "cpp"],
    ),
    RuleDefinition(
        rule_id="SEC-RUST-UNSAFE-UNWRAP",
        category="Memory & Concurrency Safety",
        title="Unchecked Rust unsafe block or .unwrap() on untrusted boundary",
        severity=SeverityLevel.HIGH,
        cwe="CWE-248: Uncaught Exception / Panic",
        owasp="OWASP Top 10 A04:2021 - Insecure Design",
        compliance_control="OPS-01",
        test_fn=_test_rust_unsafe_unwrap,
        exploit="Unsafe blocks bypass Rust borrow checker invariants; unwrap() causes panic DoS on untrusted input.",
        bad_code="let data = unsafe { *ptr }; // or let user_id = req.param.unwrap();",
        good_code="let user_id = req.param.ok_or(AppError::BadRequest)?;",
        supported_languages=["rust"],
    ),
    RuleDefinition(
        rule_id="SEC-PRIV-COPPA-AGEGATE",
        category="Privacy & Child Safety",
        title="Missing COPPA / Minor Age Gate in Registration or Authentication Flow",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-359: Exposure of Private Personal Information",
        owasp="OWASP Top 10 A04:2021 - Insecure Design",
        compliance_control="PRIV-06",
        test_fn=_test_coppa_agegate,
        exploit="Collecting personal info without neutral age gate violates US COPPA ($51k FTC fine) and GDPR Art 8 (€20M).",
        bad_code="app.post('/api/auth/register', async (req, res) => { const user = await db.users.create(req.body); });",
        good_code="app.post('/api/auth/register', async (req, res) => { if (calculateAge(req.body.birthdate) < 13) return res.status(403); });",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-PRIV-GOOGLE-FONTS",
        category="Privacy & Data Sovereignty",
        title="Unconsented Dynamic Google Fonts Runtime Fetch (GDPR / Munich Court Violation)",
        severity=SeverityLevel.HIGH,
        cwe="CWE-359: Privacy Violation / External Data Transmission",
        owasp="OWASP Top 10 A01:2021 - Broken Access Control",
        compliance_control="PRIV-07",
        test_fn=_test_google_fonts,
        exploit="Dynamic font fetching transmits IP addresses to third-party US servers without consent (LG München Az. 3 O 17493/20).",
        bad_code="Text('Welcome', style: GoogleFonts.roboto());",
        good_code="GoogleFonts.config.allowRuntimeFetching = false;\n// Bundle font assets in pubspec.yaml",
        supported_languages=["dart", "html", "css"],
    ),
    RuleDefinition(
        rule_id="SEC-PRIV-SESSION-REPLAY",
        category="Privacy & Wiretapping Risk",
        title="Session Replay SDK Initialized Without Prior Consent or Input Masking",
        severity=SeverityLevel.HIGH,
        cwe="CWE-359: Exposure of Private Information via Wiretapping",
        owasp="OWASP Top 10 A04:2021 - Insecure Design",
        compliance_control="PRIV-08",
        test_fn=_test_session_replay,
        exploit="Session capture violates state wiretap laws (PA, FL, CA CIPA: $1,000–$5,000 per visitor).",
        bad_code="LogRocket.init('app-id/my-org');",
        good_code="if (userConsentState.analyticsOptIn) { LogRocket.init('app-id/my-org', { dom: { inputSanitizer: true } }); }",
        supported_languages=["javascript", "typescript", "dart", "html"],
    ),
    RuleDefinition(
        rule_id="SEC-COMM-EMAIL-COMPLIANCE",
        category="Commercial Messaging Compliance",
        title="Missing Unsubscribe Token or Physical Address in Mail Dispatch / Template",
        severity=SeverityLevel.HIGH,
        cwe="CWE-1059: Incomplete Regulatory Message Requirements",
        owasp="OWASP Top 10 A04:2021 - Insecure Design",
        compliance_control="COMM-01",
        test_fn=_test_email_compliance,
        exploit="Violates US CAN-SPAM ($50k fine) and Canada CASL ($10M CAD penalty) for commercial emails.",
        bad_code="await resend.emails.send({ to: user.email, subject: 'Promo', html: '<h1>Sale</h1>' });",
        good_code="await resend.emails.send({ ...headers: {'List-Unsubscribe': url}, html: '<footer>Unsubscribe<br>Postal Address</footer>' });",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-SUPABASE-SERVICE-KEY",
        category="Secret Leak",
        title="Exposed Supabase Service Role Key in Client App",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-798: Use of Hard-coded Credentials",
        owasp="OWASP Top 10 A07:2021 - Identification & Authentication Failures",
        compliance_control="IAM-01",
        test_fn=_test_supabase_service_key,
        exploit="Service role keys bypass all Supabase Row Level Security (RLS) rules, granting full unrestricted DB access.",
        bad_code='const supabase = createClient(URL, "SUPABASE_SERVICE_ROLE_KEY_SECRET");',
        good_code="const supabase = createClient(URL, process.env.SUPABASE_ANON_KEY);",
        supported_languages=["polyglot"],
    ),
    RuleDefinition(
        rule_id="SEC-FLUTTER-SHARED-PREFS-PII",
        category="Privacy & Storage Security",
        title="Unencrypted Sensitive Token Stored in SharedPreferences",
        severity=SeverityLevel.HIGH,
        cwe="CWE-312: Cleartext Storage of Sensitive Information",
        owasp="OWASP Top 10 A02:2021 - Cryptographic Failures",
        compliance_control="DATA-01",
        test_fn=_test_flutter_shared_prefs_pii,
        exploit="SharedPreferences stores unencrypted XML/plist files easily readable on jailbroken devices or backups.",
        bad_code='prefs.setString("jwt_token", authToken);',
        good_code="await flutterSecureStorage.write(key: 'jwt_token', value: authToken);",
        supported_languages=["dart"],
    ),
    RuleDefinition(
        rule_id="SEC-SUPABASE-RLS-DISABLED",
        category="Database Access Control",
        title="Supabase Row Level Security Explicitly Disabled",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-284: Improper Access Control",
        owasp="OWASP Top 10 A01:2021 - Broken Access Control",
        compliance_control="DATA-03",
        test_fn=_test_supabase_rls_disabled,
        exploit="Disabling RLS allows any anonymous user possessing the public anon key to read and alter all rows.",
        bad_code="ALTER TABLE accounts DISABLE ROW LEVEL SECURITY;",
        good_code="ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;",
        supported_languages=["sql"],
    ),
    RuleDefinition(
        rule_id="SEC-CSHARP-MISSING-AUTHORIZE",
        category="Broken Access Control",
        title="Missing [Authorize] Attribute on C# Controller Endpoint",
        severity=SeverityLevel.HIGH,
        cwe="CWE-306: Missing Authentication for Critical Function",
        owasp="OWASP Top 10 A01:2021 - Broken Access Control",
        compliance_control="IAM-02",
        test_fn=_test_csharp_missing_authorize,
        exploit="Unprotected ASP.NET endpoints allow unauthenticated users to execute sensitive operations or administrative actions.",
        bad_code="[HttpPost]\npublic IActionResult DeleteUser(int id) { ... }",
        good_code="[Authorize(Roles = \"Admin\")]\n[HttpPost]\npublic IActionResult DeleteUser(int id) { ... }",
        supported_languages=["csharp"],
    ),
    RuleDefinition(
        rule_id="SEC-GO-UNCHECKED-ERROR",
        category="Error Handling & Robustness",
        title="Unchecked Error Condition (Go Blank Identifier '_ =')",
        severity=SeverityLevel.MEDIUM,
        cwe="CWE-391: Unchecked Error Condition",
        owasp="OWASP Top 10 A04:2021 - Insecure Design",
        compliance_control="OPS-02",
        test_fn=_test_go_unchecked_error,
        exploit="Discarding errors on critical operations (database commits, file writes, crypto) leads to silent corruption or bypass.",
        bad_code="_ = db.Exec(\"DELETE FROM sessions WHERE id = ?\", id)",
        good_code="if err := db.Exec(\"DELETE FROM sessions WHERE id = ?\", id); err != nil { return err }",
        supported_languages=["go"],
    ),
    RuleDefinition(
        rule_id="SEC-SWIFT-KEYCHAIN-INSECURE-STORAGE",
        category="Data Protection & Mobile Security",
        title="Sensitive Credential Stored in UserDefaults Instead of Keychain",
        severity=SeverityLevel.HIGH,
        cwe="CWE-312: Cleartext Storage of Sensitive Information",
        owasp="OWASP Top 10 A02:2021 - Cryptographic Failures",
        compliance_control="DATA-01",
        test_fn=_test_swift_keychain_storage,
        exploit="UserDefaults stores data in plaintext property lists easily readable from device backups or jailbroken devices.",
        bad_code="UserDefaults.standard.set(authToken, forKey: \"password\")",
        good_code="// Store securely in iOS Keychain via SecItemAdd / KeychainAccess library",
        supported_languages=["swift"],
    ),
    RuleDefinition(
        rule_id="PY-YAML-LOAD",
        category="Insecure Deserialization",
        title="Unsafe yaml.load deserialization",
        severity=SeverityLevel.HIGH,
        cwe="CWE-502: Deserialization of Untrusted Data",
        owasp="OWASP Top 10 A08:2021 - Software and Data Integrity Failures",
        compliance_control="OPS-01",
        test_fn=_test_py_yaml_load,
        exploit="Unsafe PyYAML loaders can instantiate arbitrary Python objects via !!python/object tags, leading to Remote Code Execution.",
        bad_code="return yaml.load(raw, Loader=yaml.Loader)",
        good_code="return yaml.safe_load(raw)",
        supported_languages=["python"],
    ),
    RuleDefinition(
        rule_id="SEC-SECRET-HARDCODED-CREDENTIALS",
        category="Secret Leak",
        title="Hardcoded Password or Secret in Properties/C/C++ Source",
        severity=SeverityLevel.CRITICAL,
        cwe="CWE-798: Use of Hard-coded Credentials",
        owasp="OWASP Top 10 A07:2021 - Identification & Authentication Failures",
        compliance_control="IAM-01",
        test_fn=_test_hardcoded_passwords_and_secrets,
        exploit="Hardcoded passwords and secrets in source files or configuration properties are easily extracted and abused.",
        bad_code="char *password = \"admin123\"; // or db.password=secret in .properties",
        good_code="const char *password = getenv(\"DB_PASSWORD\"); // or ${DB_PASSWORD} in properties",
        supported_languages=["c", "cpp", "properties", "env", "java", "polyglot"],
    ),
]


RULE_BY_ID: Dict[str, RuleDefinition] = {rule.rule_id: rule for rule in RULES}

# Rules upgraded to Python's built-in ast module in Phase 1.
AST_UPGRADED_PYTHON_RULES: Set[str] = {
    "SEC-SQLI-01",
    "SEC-RCE-EVAL",
    "SEC-CMD-INJECT",
    "SEC-CRYPTO-WEAK",
    "PY-YAML-LOAD",
}

# Rules upgraded to targeted Tree-sitter AST scanning for JS/JSX/TS/TSX in Phase 2.
AST_UPGRADED_JS_RULES: Set[str] = {
    "SEC-SQLI-01",
    "SEC-RCE-EVAL",
    "SEC-CMD-INJECT",
    "SEC-XSS-DOM",
    "SEC-CRYPTO-WEAK",
}

_SQL_VERB_RE = re.compile(
    r"(?:\bSELECT\s+[\w\*]+|\bINSERT\s+INTO\b|\bUPDATE\s+[a-zA-Z0-9_]+\s+SET\b|\bDELETE\s+FROM\b|\bDROP\s+TABLE\b|\bALTER\s+TABLE\b|\bCREATE\s+TABLE\b)",
    re.IGNORECASE,
)
_DB_RECEIVER_HINTS: Set[str] = {
    "cursor", "cur", "db", "conn", "connection", "sqlite", "sql", "tx", "session", "engine", "pool", "repo",
}
_SQL_SINK_METHODS: Set[str] = {"execute", "executemany", "executescript", "exec_driver_sql", "raw"}
_SUBPROCESS_SHELL_SINKS: Set[str] = {"Popen", "call", "run", "check_output", "check_call"}
_SUBPROCESS_ALWAYS_SHELL: Set[str] = {"getoutput", "getstatusoutput"}
_SAFE_YAML_LOADERS: Set[str] = {"SafeLoader", "CSafeLoader", "yaml.SafeLoader", "yaml.CSafeLoader"}


def _build_finding(
    rule: RuleDefinition,
    file_path: str,
    line_num: int,
    lines: List[str],
    engine: Literal["ast", "regex", "regex_fallback"] = "regex",
) -> Stage1Finding:
    """Create a Stage1Finding matching the canonical scanner output schema."""
    clamped = max(1, min(line_num, len(lines))) if lines else 1
    snippet = lines[clamped - 1].strip() if lines else ""
    fid = f"{rule.rule_id}-{Path(file_path).name}-{line_num}-{uuid.uuid4().hex[:6]}"
    return Stage1Finding(
        finding_id=fid,
        file_path=file_path,
        line=line_num,
        rule_id=rule.rule_id,
        category=rule.category,
        title=rule.title,
        severity=rule.severity,
        cwe=rule.cwe,
        owasp=rule.owasp,
        compliance_control=rule.compliance_control,
        exploit=rule.exploit,
        snippet=snippet,
        bad_code=rule.bad_code,
        good_code=rule.good_code,
        engine=engine,
    )


def _get_keyword(call: ast.Call, name: str) -> Optional[ast.AST]:
    """Return the AST value node for a named keyword argument if present."""
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _get_arg(call: ast.Call, pos: int, kw_name: str) -> Optional[ast.AST]:
    """Return positional argument at `pos` or keyword argument `kw_name`."""
    if len(call.args) > pos:
        return call.args[pos]
    return _get_keyword(call, kw_name)


def _has_keyword_bool(call: ast.Call, name: str, expected: bool) -> bool:
    """Return True if keyword `name` is an explicit boolean constant matching `expected`."""
    val_node = _get_keyword(call, name)
    return isinstance(val_node, ast.Constant) and val_node.value is expected


def _is_constant_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _inspect_string_expr(
    node: Optional[ast.AST],
    tainted_sql: Dict[str, bool],
    const_strs: Dict[str, str],
) -> Tuple[bool, bool, Optional[str]]:
    """Inspect an expression and return `(is_dynamic_str, has_sql_verb, const_str)`."""
    if node is None:
        return False, False, None

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return False, bool(_SQL_VERB_RE.search(node.value)), node.value

    if isinstance(node, ast.Name):
        if node.id in tainted_sql:
            return True, tainted_sql[node.id], None
        if node.id in const_strs:
            val = const_strs[node.id]
            return False, bool(_SQL_VERB_RE.search(val)), val
        return False, False, None

    if isinstance(node, ast.JoinedStr):
        has_fv = any(isinstance(v, ast.FormattedValue) for v in node.values)
        parts: List[str] = []
        sub_sql = False
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                parts.append(part.value)
            elif isinstance(part, ast.FormattedValue):
                parts.append(" x ")
                _, child_sql, child_const = _inspect_string_expr(part.value, tainted_sql, const_strs)
                if child_sql:
                    sub_sql = True
                if child_const:
                    parts.append(child_const)
        joined = "".join(parts)
        has_sql = sub_sql or bool(_SQL_VERB_RE.search(joined))
        if not has_fv:
            return False, has_sql, joined
        return True, has_sql, None

    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            l_dyn, l_sql, l_const = _inspect_string_expr(node.left, tainted_sql, const_strs)
            r_dyn, r_sql, r_const = _inspect_string_expr(node.right, tainted_sql, const_strs)
            if l_const is not None and r_const is not None:
                combined = l_const + r_const
                return False, bool(_SQL_VERB_RE.search(combined)), combined
            is_stringy = l_dyn or r_dyn or l_const is not None or r_const is not None
            if is_stringy:
                frag = (l_const if l_const is not None else " x ") + (r_const if r_const is not None else " x ")
                has_sql = l_sql or r_sql or bool(_SQL_VERB_RE.search(frag))
                return True, has_sql, None
            return False, False, None

        if isinstance(node.op, ast.Mod):
            l_dyn, l_sql, l_const = _inspect_string_expr(node.left, tainted_sql, const_strs)
            if l_dyn or l_const is not None:
                return True, l_sql, None
            return False, False, None

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format" and (node.args or node.keywords):
            b_dyn, b_sql, b_const = _inspect_string_expr(node.func.value, tainted_sql, const_strs)
            if b_dyn or b_const is not None:
                return True, b_sql, None

    return False, False, None


class _PythonAstAnalyzer(ast.NodeVisitor):
    """Intra-procedural Python AST analyzer for security sinks and YAML deserialization."""

    def __init__(self, file_path: str, lines: List[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.aliases: Dict[str, str] = {}
        self._scope_stack: List[Tuple[Dict[str, bool], Dict[str, str]]] = [({}, {})]
        self.findings: List[Stage1Finding] = []
        self._seen: Set[Tuple[str, int]] = set()

    @property
    def _current_scope(self) -> Tuple[Dict[str, bool], Dict[str, str]]:
        return self._scope_stack[-1]

    def _emit(self, rule_id: str, line_num: int) -> None:
        key = (rule_id, line_num)
        if key in self._seen:
            return
        rule = RULE_BY_ID.get(rule_id)
        if rule is None:
            return
        self._seen.add(key)
        self.findings.append(_build_finding(rule, self.file_path, line_num, self.lines, engine="ast"))

    def _resolve_callee(self, node: ast.AST) -> str:
        parts: List[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            base = self.aliases.get(cur.id, cur.id)
            parts.append(base)
            return ".".join(reversed(parts))
        return ""

    def _is_static_literal(self, node: ast.AST) -> bool:
        if _is_constant_str(node):
            return True
        if isinstance(node, ast.Name):
            tainted_sql, const_strs = self._current_scope
            return node.id in const_strs and node.id not in tainted_sql
        return False

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                top = alias.name.split(".")[0]
                self.aliases[top] = top
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                self.aliases[bound] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def _visit_scoped(self, node: ast.AST) -> None:
        self._scope_stack.append(({}, {}))
        try:
            self.generic_visit(node)
        finally:
            self._scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_scoped(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_scoped(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_scoped(node)

    def _record_assignment(self, var_name: str, value_node: Optional[ast.AST]) -> None:
        tainted_sql, const_strs = self._current_scope
        is_dyn, has_sql, const_val = _inspect_string_expr(value_node, tainted_sql, const_strs)
        if is_dyn:
            tainted_sql[var_name] = has_sql
            const_strs.pop(var_name, None)
        elif const_val is not None:
            const_strs[var_name] = const_val
            tainted_sql.pop(var_name, None)
        else:
            tainted_sql.pop(var_name, None)
            const_strs.pop(var_name, None)

    def visit_Assign(self, node: ast.Assign) -> None:
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            self._record_assignment(node.targets[0].id, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name):
            self._record_assignment(node.target.id, node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            var_name = node.target.id
            tainted_sql, const_strs = self._current_scope
            lhs_node = ast.Name(id=var_name, ctx=ast.Load())
            combined = ast.BinOp(left=lhs_node, op=ast.Add(), right=node.value)
            is_dyn, has_sql, const_val = _inspect_string_expr(combined, tainted_sql, const_strs)
            if is_dyn:
                tainted_sql[var_name] = has_sql
                const_strs.pop(var_name, None)
            elif const_val is not None:
                const_strs[var_name] = const_val
                tainted_sql.pop(var_name, None)
        self.generic_visit(node)

    def _check_rce_eval(self, node: ast.Call, callee: str) -> None:
        if callee in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self._emit("SEC-RCE-EVAL", node.lineno)
        elif callee in {"compile", "builtins.compile"}:
            src_arg = _get_arg(node, 0, "source")
            if src_arg is not None and not _is_constant_str(src_arg):
                self._emit("SEC-RCE-EVAL", node.lineno)

    def _check_cmd_inject(self, node: ast.Call, callee: str) -> None:
        if callee.startswith("subprocess."):
            fn = callee.split(".", 1)[1]
            if fn in _SUBPROCESS_SHELL_SINKS:
                shell_node = _get_keyword(node, "shell")
                if isinstance(shell_node, ast.Constant) and bool(shell_node.value):
                    self._emit("SEC-CMD-INJECT", node.lineno)
            elif fn in _SUBPROCESS_ALWAYS_SHELL:
                self._emit("SEC-CMD-INJECT", node.lineno)
        elif callee in {"os.system", "os.popen"}:
            cmd_arg = _get_arg(node, 0, "command") or _get_keyword(node, "cmd")
            if cmd_arg is not None and not self._is_static_literal(cmd_arg):
                self._emit("SEC-CMD-INJECT", node.lineno)

    def _check_crypto_weak(self, node: ast.Call, callee: str) -> None:
        if callee in {"hashlib.md5", "hashlib.sha1"}:
            if not _has_keyword_bool(node, "usedforsecurity", False):
                self._emit("SEC-CRYPTO-WEAK", node.lineno)
        elif callee == "hashlib.new":
            algo_node = _get_arg(node, 0, "name")
            if (
                isinstance(algo_node, ast.Constant)
                and isinstance(algo_node.value, str)
                and algo_node.value.lower().replace("-", "") in {"md5", "sha1"}
                and not _has_keyword_bool(node, "usedforsecurity", False)
            ):
                self._emit("SEC-CRYPTO-WEAK", node.lineno)
        elif callee in {
            "Crypto.Hash.MD5.new",
            "Crypto.Hash.SHA.new",
            "Crypto.Hash.SHA1.new",
            "Cryptodome.Hash.MD5.new",
            "Cryptodome.Hash.SHA.new",
            "Cryptodome.Hash.SHA1.new",
        }:
            self._emit("SEC-CRYPTO-WEAK", node.lineno)

    def _check_yaml_load(self, node: ast.Call, callee: str) -> None:
        if callee in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
            self._emit("PY-YAML-LOAD", node.lineno)
        elif callee in {"yaml.load", "yaml.load_all"}:
            loader_node = _get_arg(node, 1, "Loader")
            if loader_node is None:
                self._emit("PY-YAML-LOAD", node.lineno)
                return
            resolved_loader = self._resolve_callee(loader_node)
            loader_leaf = resolved_loader.split(".")[-1] if resolved_loader else ""
            if resolved_loader not in _SAFE_YAML_LOADERS and loader_leaf not in {"SafeLoader", "CSafeLoader"}:
                self._emit("PY-YAML-LOAD", node.lineno)

    def _check_sqli(self, node: ast.Call, callee: str) -> None:
        sink_arg: Optional[ast.AST] = None
        require_sql_verb = True

        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            receiver_name = self._resolve_callee(node.func.value).lower()
            receiver_tokens = set(receiver_name.replace("_", ".").split("."))
            is_db_receiver = bool(receiver_tokens & _DB_RECEIVER_HINTS)

            if method in _SQL_SINK_METHODS:
                sink_arg = _get_arg(node, 0, "sql") or _get_keyword(node, "statement") or _get_keyword(node, "query")
                require_sql_verb = not is_db_receiver
            elif method == "query" and is_db_receiver:
                sink_arg = _get_arg(node, 0, "sql") or _get_keyword(node, "query")
                require_sql_verb = True
        elif callee in {"text", "sqlalchemy.text"}:
            sink_arg = _get_arg(node, 0, "text")
            require_sql_verb = True

        if sink_arg is not None:
            tainted_sql, const_strs = self._current_scope
            is_dyn, has_sql, _ = _inspect_string_expr(sink_arg, tainted_sql, const_strs)
            if is_dyn and (has_sql or not require_sql_verb):
                self._emit("SEC-SQLI-01", node.lineno)

    def visit_Call(self, node: ast.Call) -> None:
        callee = self._resolve_callee(node.func)
        self._check_rce_eval(node, callee)
        self._check_cmd_inject(node, callee)
        self._check_crypto_weak(node, callee)
        self._check_yaml_load(node, callee)
        self._check_sqli(node, callee)
        self.generic_visit(node)


def _scan_python_ast(raw_code: str, file_path: str, lines: List[str]) -> Optional[List[Stage1Finding]]:
    """Parse Python source with stdlib `ast` and return findings, or None on SyntaxError."""
    try:
        tree = ast.parse(raw_code, filename=file_path)
    except (SyntaxError, ValueError, RecursionError):
        return None
    analyzer = _PythonAstAnalyzer(file_path=file_path, lines=lines)
    analyzer.visit(tree)
    return analyzer.findings


# ---------------------------------------------------------------------------
# Phase 2: Targeted Tree-sitter JS / JSX / TS / TSX AST Engine (Lazy Init)
# ---------------------------------------------------------------------------

_JS_TS_BASE_QUERY = """
(import_statement) @import_stmt
(variable_declarator) @var_decl
(assignment_expression) @assign_expr
(augmented_assignment_expression) @aug_assign
(new_expression) @new_expr
(call_expression) @call_expr
"""

_JS_TS_JSX_QUERY = """
(jsx_attribute (property_identifier) @jsx_attr (#eq? @jsx_attr "dangerouslySetInnerHTML"))
"""

_JS_SCOPE_NODE_TYPES: Set[str] = {
    "program",
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
    "generator_function",
}

_TS_WRAPPER_TYPES: Set[str] = {
    "parenthesized_expression",
    "as_expression",
    "type_assertion",
    "non_null_expression",
    "satisfies_expression",
    "await_expression",
}

_TS_LOCK = threading.Lock()
_TS_THREAD_LOCAL = threading.local()
_TS_LOAD_ATTEMPTED = False
_TS_RUNTIME: Optional[Dict[str, Any]] = None


def _get_ts_runtime() -> Optional[Dict[str, Any]]:
    """Lazily load Tree-sitter JS/TS grammars and compiled queries once per process."""
    global _TS_LOAD_ATTEMPTED, _TS_RUNTIME
    if _TS_LOAD_ATTEMPTED:
        return _TS_RUNTIME

    with _TS_LOCK:
        if _TS_LOAD_ATTEMPTED:
            return _TS_RUNTIME
        _TS_LOAD_ATTEMPTED = True
        try:
            import tree_sitter  # type: ignore
            import tree_sitter_javascript as tsjs  # type: ignore
            import tree_sitter_typescript as tsts  # type: ignore

            langs = {
                "js": tree_sitter.Language(tsjs.language()),
                "ts": tree_sitter.Language(tsts.language_typescript()),
                "tsx": tree_sitter.Language(tsts.language_tsx()),
            }
            runtime: Dict[str, Any] = {
                "parser_cls": tree_sitter.Parser,
                "query_cursor_cls": tree_sitter.QueryCursor,
                "grammars": {},
            }
            for key, lang in langs.items():
                runtime["grammars"][key] = {
                    "language": lang,
                    "base_query": tree_sitter.Query(lang, _JS_TS_BASE_QUERY),
                    "jsx_query": tree_sitter.Query(lang, _JS_TS_JSX_QUERY) if key in ("js", "tsx") else None,
                }
            _TS_RUNTIME = runtime
        except (ImportError, OSError, RuntimeError, TypeError, ValueError) as exc:
            logger.warning("Tree-sitter runtime unavailable; falling back to regex: %s", exc)
            _TS_RUNTIME = None
        return _TS_RUNTIME


def _get_thread_local_parser(parser_cls: Any, language: Any) -> Any:
    """Return a thread-local `tree_sitter.Parser` bound to `language` (TSParser is not thread-safe)."""
    parsers = getattr(_TS_THREAD_LOCAL, "parsers", None)
    if parsers is None:
        parsers = {}
        _TS_THREAD_LOCAL.parsers = parsers
    cache_key = id(language)
    parser = parsers.get(cache_key)
    if parser is None:
        parser = parser_cls(language)
        parsers[cache_key] = parser
    return parser


def _node_text(node: Any, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unwrap_ts_expr(node: Optional[Any]) -> Optional[Any]:
    cur = node
    while cur is not None and cur.type in _TS_WRAPPER_TYPES:
        inner = cur.child_by_field_name("expression")
        if inner is not None:
            cur = inner
            continue
        named = [c for c in cur.named_children if c.type not in ("type_identifier", "predefined_type")]
        if named:
            cur = named[0]
        else:
            break
    return cur


def _ts_string_literal_value(node: Optional[Any], source_bytes: bytes) -> Optional[str]:
    node = _unwrap_ts_expr(node)
    if node is None:
        return None
    if node.type == "string":
        raw = _node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
            return raw[1:-1]
        return raw
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        raw = _node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1]
        return raw
    return None


def _enclosing_js_scope_id(node: Any) -> int:
    cur = node.parent
    while cur is not None:
        if cur.type in _JS_SCOPE_NODE_TYPES:
            return int(cur.id)
        cur = cur.parent
    return 0


def _ts_inspect_string_expr(
    node: Optional[Any],
    source_bytes: bytes,
    tainted_sql: Dict[str, bool],
    const_strs: Dict[str, str],
) -> Tuple[bool, bool, Optional[str]]:
    """Inspect a JS/TS expression and return `(is_dynamic_str, has_sql_verb, const_str)`."""
    node = _unwrap_ts_expr(node)
    if node is None:
        return False, False, None

    lit = _ts_string_literal_value(node, source_bytes)
    if lit is not None:
        return False, bool(_SQL_VERB_RE.search(lit)), lit

    if node.type == "identifier":
        name = _node_text(node, source_bytes)
        if name in tainted_sql:
            return True, tainted_sql[name], None
        if name in const_strs:
            val = const_strs[name]
            return False, bool(_SQL_VERB_RE.search(val)), val
        return False, False, None

    if node.type == "template_string":
        has_sub = any(c.type == "template_substitution" for c in node.named_children)
        if not has_sub:
            raw = _node_text(node, source_bytes)[1:-1]
            return False, bool(_SQL_VERB_RE.search(raw)), raw
        parts: List[str] = []
        sub_sql = False
        for child in node.named_children:
            if child.type == "string_fragment":
                parts.append(_node_text(child, source_bytes))
            elif child.type == "template_substitution":
                parts.append(" x ")
                for inner in child.named_children:
                    _, c_sql, c_const = _ts_inspect_string_expr(inner, source_bytes, tainted_sql, const_strs)
                    if c_sql:
                        sub_sql = True
                    if c_const:
                        parts.append(c_const)
        joined = "".join(parts)
        return True, (sub_sql or bool(_SQL_VERB_RE.search(joined))), None

    if node.type == "binary_expression":
        op_node = node.child_by_field_name("operator")
        if op_node is not None and _node_text(op_node, source_bytes) == "+":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            l_dyn, l_sql, l_const = _ts_inspect_string_expr(left, source_bytes, tainted_sql, const_strs)
            r_dyn, r_sql, r_const = _ts_inspect_string_expr(right, source_bytes, tainted_sql, const_strs)
            if l_const is not None and r_const is not None:
                combined = l_const + r_const
                return False, bool(_SQL_VERB_RE.search(combined)), combined
            is_stringy = l_dyn or r_dyn or l_const is not None or r_const is not None
            if is_stringy:
                frag = (l_const if l_const is not None else " x ") + (r_const if r_const is not None else " x ")
                has_sql = l_sql or r_sql or bool(_SQL_VERB_RE.search(frag))
                return True, has_sql, None
        return False, False, None

    if node.type == "call_expression":
        fn = _unwrap_ts_expr(node.child_by_field_name("function"))
        if fn is not None and fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            if prop is not None and _node_text(prop, source_bytes) == "concat":
                obj = fn.child_by_field_name("object")
                o_dyn, o_sql, o_const = _ts_inspect_string_expr(obj, source_bytes, tainted_sql, const_strs)
                if o_dyn or o_const is not None:
                    args_node = node.child_by_field_name("arguments")
                    has_arg = bool(args_node and args_node.named_children)
                    if has_arg:
                        return True, o_sql, None

    return False, False, None


def _ts_call_args(call_node: Any) -> List[Any]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return list(args_node.named_children)


def _ts_is_require_module(node: Optional[Any], source_bytes: bytes, modules: Set[str]) -> bool:
    node = _unwrap_ts_expr(node)
    if node is None or node.type != "call_expression":
        return False
    fn = _unwrap_ts_expr(node.child_by_field_name("function"))
    if fn is None or fn.type != "identifier" or _node_text(fn, source_bytes) != "require":
        return False
    args = _ts_call_args(node)
    if not args:
        return False
    mod_name = _ts_string_literal_value(args[0], source_bytes)
    return mod_name in modules


def _ts_is_dynamic_cmd_arg(
    node: Optional[Any],
    source_bytes: bytes,
    tainted_sql: Dict[str, bool],
    const_strs: Dict[str, str],
) -> bool:
    node = _unwrap_ts_expr(node)
    if node is None:
        return False
    if _ts_string_literal_value(node, source_bytes) is not None:
        return False
    if node.type == "identifier":
        name = _node_text(node, source_bytes)
        if name in const_strs and name not in tainted_sql:
            return False
        return True
    return True


def _select_js_grammar_key(file_path: str, file_lang: str) -> str:
    ext = Path(file_path).suffix.lower()
    if ext == ".tsx":
        return "tsx"
    if ext == ".ts" or file_lang == "typescript":
        return "ts"
    return "js"


def _run_js_tree_sitter_parse(
    grammar_entry: Dict[str, Any],
    source_bytes: bytes,
) -> Optional[Tuple[Any, List[Tuple[str, Any]]]]:
    parser = _get_thread_local_parser(grammar_entry["parser_cls"], grammar_entry["language"])
    base_query = grammar_entry["base_query"]
    jsx_query = grammar_entry["jsx_query"]
    query_cursor_cls = grammar_entry["query_cursor_cls"]

    tree = parser.parse(source_bytes)
    if tree.root_node.has_error:
        return None

    captured: List[Tuple[str, Any]] = []
    seen_captures: Set[Tuple[str, int]] = set()
    for query in (base_query, jsx_query):
        if query is None:
            continue
        cursor = query_cursor_cls(query)
        raw_caps = cursor.captures(tree.root_node)
        for cap_name, nodes in raw_caps.items():
            for node in nodes:
                sig = (cap_name, int(node.id))
                if sig not in seen_captures:
                    seen_captures.add(sig)
                    captured.append((cap_name, node))

    captured.sort(key=lambda item: (item[1].start_point.row, item[1].start_point.column, item[0]))
    return tree, captured


def _scan_js_ast(
    raw_code: str,
    file_path: str,
    lines: List[str],
    file_lang: str,
) -> Optional[List[Stage1Finding]]:
    """Parse JS/JSX/TS/TSX with Tree-sitter and run AST sink/XSS/SQLi/Crypto checks."""
    runtime = _get_ts_runtime()
    if runtime is None:
        return None

    source_bytes = raw_code.encode("utf-8", errors="replace")
    grammar_key = _select_js_grammar_key(file_path, file_lang)
    grammar_bundle = runtime["grammars"].get(grammar_key)
    if grammar_bundle is None:
        return None

    bundle_with_cursor = {
        **grammar_bundle,
        "parser_cls": runtime["parser_cls"],
        "query_cursor_cls": runtime["query_cursor_cls"],
    }
    parsed = _run_js_tree_sitter_parse(bundle_with_cursor, source_bytes)
    if parsed is None and file_lang == "unknown" and grammar_key == "js":
        # Inline snippets may be TS or TSX; try TSX grammar if JS parse had errors.
        tsx_bundle = runtime["grammars"].get("tsx")
        if tsx_bundle is not None:
            parsed = _run_js_tree_sitter_parse(
                {
                    **tsx_bundle,
                    "parser_cls": runtime["parser_cls"],
                    "query_cursor_cls": runtime["query_cursor_cls"],
                },
                source_bytes,
            )
    if parsed is None:
        return None

    _, captured = parsed
    cp_namespaces: Set[str] = {"child_process"}
    cp_exec_funcs: Set[str] = set()
    crypto_namespaces: Set[str] = {"crypto"}
    crypto_create_hash_funcs: Set[str] = set()

    tainted_by_scope: Dict[int, Dict[str, bool]] = {}
    consts_by_scope: Dict[int, Dict[str, str]] = {}

    findings: List[Stage1Finding] = []
    seen_hits: Set[Tuple[str, int]] = set()

    def _emit_js(rule_id: str, node: Any) -> None:
        line_num = int(node.start_point.row) + 1
        key = (rule_id, line_num)
        if key in seen_hits:
            return
        rule = RULE_BY_ID.get(rule_id)
        if rule is None:
            return
        seen_hits.add(key)
        findings.append(_build_finding(rule, file_path, line_num, lines, engine="ast"))

    def _scope_dicts(node: Any) -> Tuple[Dict[str, bool], Dict[str, str]]:
        sid = _enclosing_js_scope_id(node)
        return tainted_by_scope.setdefault(sid, {}), consts_by_scope.setdefault(sid, {})

    def _update_var(var_name: str, val_node: Optional[Any], scope_node: Any) -> None:
        tainted, consts = _scope_dicts(scope_node)
        is_dyn, has_sql, const_val = _ts_inspect_string_expr(val_node, source_bytes, tainted, consts)
        if is_dyn:
            tainted[var_name] = has_sql
            consts.pop(var_name, None)
        elif const_val is not None:
            consts[var_name] = const_val
            tainted.pop(var_name, None)
        else:
            tainted.pop(var_name, None)
            consts.pop(var_name, None)

    for cap_name, node in captured:
        if cap_name == "import_stmt":
            src_node = node.child_by_field_name("source")
            mod = _ts_string_literal_value(src_node, source_bytes)
            if mod in {"child_process", "node:child_process", "crypto", "node:crypto"}:
                is_cp = mod.endswith("child_process")
                clause = next((c for c in node.named_children if c.type == "import_clause"), None)
                if clause is not None:
                    for ch in clause.named_children:
                        if ch.type == "identifier":
                            (cp_namespaces if is_cp else crypto_namespaces).add(_node_text(ch, source_bytes))
                        elif ch.type == "namespace_import":
                            ident = next((x for x in ch.named_children if x.type == "identifier"), None)
                            if ident is not None:
                                (cp_namespaces if is_cp else crypto_namespaces).add(_node_text(ident, source_bytes))
                        elif ch.type == "named_imports":
                            for spec in ch.named_children:
                                if spec.type != "import_specifier":
                                    continue
                                orig_node = spec.child_by_field_name("name")
                                alias_node = spec.child_by_field_name("alias")
                                if orig_node is None:
                                    continue
                                orig = _node_text(orig_node, source_bytes)
                                bound = _node_text(alias_node, source_bytes) if alias_node else orig
                                if is_cp and orig in {"exec", "execSync"}:
                                    cp_exec_funcs.add(bound)
                                elif (not is_cp) and orig == "createHash":
                                    crypto_create_hash_funcs.add(bound)

        elif cap_name == "var_decl":
            name_node = node.child_by_field_name("name")
            val_node = _unwrap_ts_expr(node.child_by_field_name("value"))
            if name_node is not None and val_node is not None:
                if _ts_is_require_module(val_node, source_bytes, {"child_process", "node:child_process"}):
                    if name_node.type == "identifier":
                        cp_namespaces.add(_node_text(name_node, source_bytes))
                    elif name_node.type == "object_pattern":
                        for item in name_node.named_children:
                            if item.type == "shorthand_property_identifier_pattern":
                                n = _node_text(item, source_bytes)
                                if n in {"exec", "execSync"}:
                                    cp_exec_funcs.add(n)
                            elif item.type == "pair_pattern":
                                k = item.child_by_field_name("key")
                                v = item.child_by_field_name("value")
                                if k is not None and v is not None and v.type == "identifier":
                                    if _node_text(k, source_bytes) in {"exec", "execSync"}:
                                        cp_exec_funcs.add(_node_text(v, source_bytes))
                    continue
                if _ts_is_require_module(val_node, source_bytes, {"crypto", "node:crypto"}):
                    if name_node.type == "identifier":
                        crypto_namespaces.add(_node_text(name_node, source_bytes))
                    elif name_node.type == "object_pattern":
                        for item in name_node.named_children:
                            if item.type == "shorthand_property_identifier_pattern" and _node_text(item, source_bytes) == "createHash":
                                crypto_create_hash_funcs.add("createHash")
                            elif item.type == "pair_pattern":
                                k = item.child_by_field_name("key")
                                v = item.child_by_field_name("value")
                                if k is not None and v is not None and v.type == "identifier" and _node_text(k, source_bytes) == "createHash":
                                    crypto_create_hash_funcs.add(_node_text(v, source_bytes))
                    continue
                if val_node.type == "member_expression":
                    obj = val_node.child_by_field_name("object")
                    prop = val_node.child_by_field_name("property")
                    if name_node.type == "identifier" and prop is not None:
                        prop_name = _node_text(prop, source_bytes)
                        if _ts_is_require_module(obj, source_bytes, {"child_process", "node:child_process"}) and prop_name in {"exec", "execSync"}:
                            cp_exec_funcs.add(_node_text(name_node, source_bytes))
                        elif _ts_is_require_module(obj, source_bytes, {"crypto", "node:crypto"}) and prop_name == "createHash":
                            crypto_create_hash_funcs.add(_node_text(name_node, source_bytes))

            if name_node is not None and name_node.type == "identifier":
                _update_var(_node_text(name_node, source_bytes), val_node, node)

        elif cap_name == "assign_expr":
            left = _unwrap_ts_expr(node.child_by_field_name("left"))
            right = node.child_by_field_name("right")
            if left is not None and left.type == "member_expression":
                prop = left.child_by_field_name("property")
                if prop is not None and _node_text(prop, source_bytes) in {"innerHTML", "outerHTML"}:
                    _emit_js("SEC-XSS-DOM", node)
            elif left is not None and left.type == "identifier":
                _update_var(_node_text(left, source_bytes), right, node)

        elif cap_name == "aug_assign":
            op_node = node.child_by_field_name("operator")
            left = _unwrap_ts_expr(node.child_by_field_name("left"))
            right = node.child_by_field_name("right")
            if op_node is not None and _node_text(op_node, source_bytes) == "+=" and left is not None and left.type == "identifier":
                var_name = _node_text(left, source_bytes)
                tainted, consts = _scope_dicts(node)
                l_dyn, l_sql, l_const = _ts_inspect_string_expr(left, source_bytes, tainted, consts)
                r_dyn, r_sql, r_const = _ts_inspect_string_expr(right, source_bytes, tainted, consts)
                if l_const is not None and r_const is not None:
                    consts[var_name] = l_const + r_const
                    tainted.pop(var_name, None)
                elif l_dyn or r_dyn or l_const is not None or r_const is not None:
                    frag = (l_const if l_const is not None else " x ") + (r_const if r_const is not None else " x ")
                    tainted[var_name] = l_sql or r_sql or bool(_SQL_VERB_RE.search(frag))
                    consts.pop(var_name, None)

        elif cap_name == "jsx_attr":
            _emit_js("SEC-XSS-DOM", node)

        elif cap_name == "new_expr":
            ctor = _unwrap_ts_expr(node.child_by_field_name("constructor"))
            if ctor is not None and ctor.type == "identifier" and _node_text(ctor, source_bytes) == "Function":
                _emit_js("SEC-RCE-EVAL", node)

        elif cap_name == "call_expr":
            fn = _unwrap_ts_expr(node.child_by_field_name("function"))
            if fn is None:
                continue
            args = _ts_call_args(node)
            arg0 = _unwrap_ts_expr(args[0]) if args else None
            tainted, consts = _scope_dicts(node)

            if fn.type == "identifier":
                fn_name = _node_text(fn, source_bytes)
                if fn_name == "eval":
                    _emit_js("SEC-RCE-EVAL", node)
                elif fn_name in {"setTimeout", "setInterval"} and arg0 is not None:
                    a_dyn, _, a_const = _ts_inspect_string_expr(arg0, source_bytes, tainted, consts)
                    if a_dyn or a_const is not None:
                        _emit_js("SEC-RCE-EVAL", node)
                elif fn_name in cp_exec_funcs and arg0 is not None:
                    if _ts_is_dynamic_cmd_arg(arg0, source_bytes, tainted, consts):
                        _emit_js("SEC-CMD-INJECT", node)
                elif fn_name in crypto_create_hash_funcs and arg0 is not None:
                    algo = _ts_string_literal_value(arg0, source_bytes)
                    if algo is not None and algo.lower() in {"md5", "sha1"}:
                        _emit_js("SEC-CRYPTO-WEAK", node)

            elif fn.type == "member_expression":
                obj = _unwrap_ts_expr(fn.child_by_field_name("object"))
                prop = fn.child_by_field_name("property")
                if obj is None or prop is None:
                    continue
                prop_name = _node_text(prop, source_bytes)
                obj_name = _node_text(obj, source_bytes) if obj.type == "identifier" else ""

                # SEC-RCE-EVAL: window.setTimeout("...", ...) / globalThis.setInterval("...", ...)
                if obj_name in {"window", "globalThis", "self"} and prop_name in {"setTimeout", "setInterval"} and arg0 is not None:
                    a_dyn, _, a_const = _ts_inspect_string_expr(arg0, source_bytes, tainted, consts)
                    if a_dyn or a_const is not None:
                        _emit_js("SEC-RCE-EVAL", node)

                # SEC-XSS-DOM: document.write(...) / document.writeln(...)
                if obj_name == "document" and prop_name in {"write", "writeln"}:
                    _emit_js("SEC-XSS-DOM", node)

                # SEC-CMD-INJECT: child_process.exec(...) / cp.execSync(...) / require("child_process").exec(...)
                if prop_name in {"exec", "execSync"} and (
                    obj_name in cp_namespaces
                    or _ts_is_require_module(obj, source_bytes, {"child_process", "node:child_process"})
                ):
                    if arg0 is not None and _ts_is_dynamic_cmd_arg(arg0, source_bytes, tainted, consts):
                        _emit_js("SEC-CMD-INJECT", node)

                # SEC-CRYPTO-WEAK: crypto.createHash("md5" | "sha1")
                if prop_name == "createHash" and (
                    obj_name in crypto_namespaces
                    or _ts_is_require_module(obj, source_bytes, {"crypto", "node:crypto"})
                ):
                    algo = _ts_string_literal_value(arg0, source_bytes)
                    if algo is not None and algo.lower() in {"md5", "sha1"}:
                        _emit_js("SEC-CRYPTO-WEAK", node)

                # SEC-SQLI-01: .query(...) / .execute(...) / .raw(...)
                if prop_name in {"query", "execute", "raw"} and arg0 is not None:
                    is_dyn, has_sql, _ = _ts_inspect_string_expr(arg0, source_bytes, tainted, consts)
                    if is_dyn and has_sql:
                        _emit_js("SEC-SQLI-01", node)

    return findings


def _detect_file_language(file_path: str) -> str:
    """Identify language from file extension for rule scoping."""
    ext = Path(file_path).suffix.lower()
    mapping = {
        ".py": "python", ".pyi": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
        ".mjs": "javascript", ".cjs": "javascript", ".dart": "dart", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
        ".cs": "csharp", ".c": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".h": "c", ".hpp": "cpp",
        ".rs": "rust", ".go": "go", ".rb": "ruby", ".php": "php", ".swift": "swift", ".scala": "scala",
        ".sql": "sql", ".html": "html", ".properties": "properties", ".env": "env",
    }
    return mapping.get(ext, "unknown")


def scan_code_string(raw_code: str, file_path: str = "inline_code") -> List[Stage1Finding]:
    """Scan code using a hybrid Python AST + Tree-sitter JS/TS AST + polyglot Regex strategy."""
    findings: List[Stage1Finding] = []
    seen_keys: Set[Tuple[str, int]] = set()
    lines = raw_code.split("\n")
    file_lang = _detect_file_language(file_path)
    ast_handled_rules: Set[str] = set()
    syntax_fallback_rules: Set[str] = set()

    if file_lang in ("python", "unknown"):
        ast_hits = _scan_python_ast(raw_code, file_path, lines)
        if ast_hits is not None:
            for finding in ast_hits:
                key = (finding.rule_id, finding.line)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(finding)
            if file_lang == "python":
                # Bypass regex equivalents only for explicit .py/.pyi files where AST succeeded;
                # inline_code ("unknown") preserves polyglot regex checks and deduplicates by (rule_id, line).
                ast_handled_rules = AST_UPGRADED_PYTHON_RULES
        elif file_lang == "python":
            syntax_fallback_rules = AST_UPGRADED_PYTHON_RULES

    if file_lang in ("javascript", "typescript", "unknown"):
        js_hits = _scan_js_ast(raw_code, file_path, lines, file_lang=file_lang)
        if js_hits is not None:
            for finding in js_hits:
                key = (finding.rule_id, finding.line)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(finding)
            if file_lang in ("javascript", "typescript"):
                ast_handled_rules = AST_UPGRADED_JS_RULES
        elif file_lang in ("javascript", "typescript"):
            syntax_fallback_rules = AST_UPGRADED_JS_RULES

    for idx, line_text in enumerate(lines):
        line_num = idx + 1
        trimmed = line_text.strip()

        # Skip comment lines unless they might conceal hardcoded secrets
        if (trimmed.startswith("//") or trimmed.startswith("#") or trimmed.startswith("/*") or trimmed.startswith("*")) and not any(
            k in trimmed for k in ("AKIA", "sk-", "postgres://", "ghp_")
        ):
            continue

        for rule in RULES:
            if rule.rule_id in ast_handled_rules:
                continue
            # Language scope filter
            if file_lang != "unknown" and "polyglot" not in rule.supported_languages and file_lang not in rule.supported_languages:
                continue
            try:
                if rule.test_fn(line_text, raw_code, idx, lines):
                    key = (rule.rule_id, line_num)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        engine_kind: Literal["ast", "regex", "regex_fallback"] = (
                            "regex_fallback"
                            if rule.rule_id in syntax_fallback_rules
                            else "regex"
                        )
                        findings.append(_build_finding(rule, file_path, line_num, lines, engine=engine_kind))
            except (AttributeError, IndexError, KeyError, re.error, TypeError, ValueError) as exc:
                logger.debug("Skipping rule %s at %s:%d due to error: %s", rule.rule_id, file_path, line_num, exc)
                continue

    rule_order = {r.rule_id: idx for idx, r in enumerate(RULES)}
    findings.sort(key=lambda f: (f.line, rule_order.get(f.rule_id, len(RULES))))
    return findings


DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".dart_tool",
    "build",
    ".venv",
    "__pycache__",
    ".lancedb",
    ".pytest_cache",
    "tests",
    "test",
    "policies",
    "docs",
}

DEFAULT_EXCLUDE_GLOBS: Tuple[str, ...] = (
    "stage1_scanner.py",
    "*/stage1_scanner.py",
    "latest_audit.json",
    "*/latest_audit.json",
)


def _load_cortexignore(root_dir: Path) -> List[str]:
    """Load optional .cortexignore glob patterns from root_dir."""
    ignore_file = root_dir / ".cortexignore"
    if not ignore_file.is_file():
        return []
    patterns: List[str] = []
    try:
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    except OSError as exc:
        logger.debug("Unable to read %s: %s", ignore_file, exc)
    return patterns


def _matches_exclude(file_path: Path, patterns: Sequence[str], base_dir: Optional[Path] = None) -> bool:
    """Return True if file_path matches any exclude glob pattern."""
    if not patterns:
        return False
    name = file_path.name
    if base_dir is not None:
        try:
            rel_posix = file_path.relative_to(base_dir).as_posix()
        except ValueError:
            rel_posix = file_path.as_posix()
    else:
        rel_posix = file_path.as_posix()

    for pat in patterns:
        norm = pat.replace("\\", "/")
        if fnmatch.fnmatch(name, norm) or fnmatch.fnmatch(rel_posix, norm):
            return True
    return False


def scan_file(file_path: Path, exclude: Optional[Sequence[str]] = None) -> List[Stage1Finding]:
    """Scan an individual file from disk unless excluded by explicit globs."""
    if exclude and _matches_exclude(file_path, exclude):
        return []
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return scan_code_string(content, file_path=str(file_path))
    except Exception as exc:
        print(f"[Stage1] Error reading {file_path}: {exc}", file=sys.stderr)
        return []


def scan_directory(
    dir_path: Path,
    extensions: Optional[List[str]] = None,
    exclude: Optional[Sequence[str]] = None,
) -> List[Stage1Finding]:
    """Scan an entire directory recursively across all supported polyglot languages."""
    import os

    if extensions is None:
        extensions = [
            ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".dart",
            ".java", ".kt", ".kts", ".cs", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp",
            ".rs", ".go", ".rb", ".php", ".swift", ".scala",
            ".sql", ".html", ".htm", ".css", ".yaml", ".yml", ".json", ".properties",
        ]
    ext_set = set(extensions)
    ignored_dirs = DEFAULT_IGNORED_DIRS
    exclude_patterns: List[str] = list(DEFAULT_EXCLUDE_GLOBS)
    exclude_patterns.extend(_load_cortexignore(dir_path))
    if exclude:
        exclude_patterns.extend(exclude)

    findings: List[Stage1Finding] = []
    for root, dirs, files in os.walk(dir_path):
        def should_ignore_dir(d: str, current_root: str = root) -> bool:
            if d in ignored_dirs or d.startswith("."):
                return True
            try:
                rel_dir = (Path(current_root) / d).relative_to(dir_path).as_posix()
            except ValueError:
                rel_dir = (Path(current_root) / d).as_posix()
            return any(
                ig == rel_dir or rel_dir.startswith(f"{ig}/") or f"/{ig}/" in f"/{rel_dir}/"
                for ig in ignored_dirs
            )

        dirs[:] = [d for d in dirs if not should_ignore_dir(d)]
        for f in files:
            p = Path(root) / f
            if _matches_exclude(p, exclude_patterns, base_dir=dir_path):
                continue
            if p.suffix.lower() in ext_set:
                findings.extend(scan_file(p))
    return findings


def main() -> None:
    """CLI Entrypoint for Stage 1 Scanner."""
    parser = argparse.ArgumentParser(description="Stage 1 Polyglot Deterministic SAST Scanner")
    parser.add_argument("target", nargs="?", default=".", help="File or directory to scan")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude (repeatable); also loads .cortexignore from target dir",
    )
    args = parser.parse_args()
    target_path = Path(args.target)
    if target_path.is_file():
        findings = scan_file(target_path, exclude=args.exclude)
    else:
        findings = scan_directory(target_path, exclude=args.exclude)

    print(f"[*] Stage 1 Polyglot Scanner completed. Found {len(findings)} potential violations.")
    for f in findings:
        print(f"  [{f.severity.value.upper()}] {f.rule_id} at {f.file_path}:{f.line} - {f.title}")


if __name__ == "__main__":
    main()
