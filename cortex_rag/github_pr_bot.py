"""GitHub PR Bot for Cortex-Compliance.

Analyzes PR changes and posts interactive inline code review comments with
GitHub 1-click mergeable suggestions, regulatory citations, and statutory penalty tables.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import httpx

from cortex_rag.config import settings
from cortex_rag.state import AuditFinding, ComplianceReport, SeverityLevel

logger = logging.getLogger(__name__)


class GitHubPRBot:
    """Automates pull request and issue compliance telemetry feedback."""

    def __init__(self, token: Optional[str] = None, repo: Optional[str] = None):
        self.token = token or os.getenv("GITHUB_TOKEN") or settings.github_token
        self.repo = repo or os.getenv("GITHUB_REPOSITORY") or settings.github_repository
        self.api_base = "https://api.github.com"

    def format_suggestion_comment(self, finding: AuditFinding) -> str:
        """Format an inline PR comment with a 1-click merge suggestion."""
        st1 = finding.stage1
        verd = finding.verdict
        pt = finding.patch

        sev_badge = {
            SeverityLevel.CRITICAL: "**[CRITICAL] CRITICAL VULNERABILITY**",
            SeverityLevel.HIGH: "**[HIGH] HIGH SEVERITY**",
            SeverityLevel.MEDIUM: "**[MEDIUM] MEDIUM SEVERITY**",
            SeverityLevel.LOW: "**[LOW] LOW SEVERITY**",
            SeverityLevel.INFO: "**[INFO] INFORMATIONAL**",
        }.get(st1.severity, "**[ALERT] COMPLIANCE ALERT**")

        lines = [
            f"### {sev_badge}: {st1.title}",
            "",
            f"- **Rule ID**: `{st1.rule_id}`",
            f"- **Standard**: {st1.owasp or 'OWASP Top 10'} | {st1.cwe or 'CWE'}",
            f"- **Compliance Control**: `{st1.compliance_control}`",
            "",
            f"**Root Cause**: {verd.root_cause_analysis if verd else st1.exploit}",
            "",
        ]

        # Citations Table
        if finding.citations:
            lines.extend([
                "#### Regulatory Legal Liabilities",
                "| Authority & Policy | Article / Clause | Statutory Penalties / Risks |",
                "| :--- | :--- | :--- |",
            ])
            for c in finding.citations[:3]:
                lines.append(f"| {c.policy_title} | {c.section_or_article} | {c.penalty_framework or c.legal_risk} |")
            lines.append("")

        # 1-Click Code Suggestion
        if pt and pt.proposed_code:
            lines.extend([
                "#### Self-Healing Auto-Patch (1-Click Apply)",
                "```suggestion",
                pt.proposed_code.strip(),
                "```",
                "",
                f"> **Why this works**: {pt.explanation}",
            ])

        return "\n".join(lines)

    def format_summary_comment(self, report: ComplianceReport) -> str:
        """Generate high-level markdown summary for the PR / Issue."""
        health_tag = "[HEALTHY]" if report.health_score >= 85 else ("[WARN]" if report.health_score >= 60 else "[CRITICAL]")

        lines = [
            f"## {health_tag} Cortex-Compliance Audit Report",
            f"**Audit ID**: `{report.audit_id}` | **Score**: **{report.health_score}/100**",
            "",
            "| Metric | Count | Status |",
            "| :--- | :--- | :--- |",
            f"| Total Findings | {report.total_findings} | Analyzed |",
            f"| Confirmed Violations | {report.confirmed_violations} | Action Required |",
            f"| Mitigated Externally | {report.mitigated_count} | Verified |",
            f"| False Positives | {report.false_positives} | Suppressed |",
            "",
            f"**Summary**: {report.scan_summary}",
            "",
            "### Detailed Finding Log",
            "| Rule | File | Severity | Verdict | Status |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]

        for f in report.findings:
            st1 = f.stage1
            verd = f.verdict
            v_status = verd.status.value if verd else "PENDING"
            lines.append(f"| `{st1.rule_id}` | `{Path(st1.file_path).name}:{st1.line}` | `{st1.severity.value}` | `{v_status}` | {'Patch Ready' if f.patch else 'Review'} |")

        lines.extend([
            "",
            "---",
            "*Telemetry synchronized with LanceDB vector memory and Supabase Realtime Command Center.*",
        ])
        return "\n".join(lines)

    def post_pr_summary(self, pr_number: int, report: ComplianceReport) -> bool:
        """Post the audit summary comment to a GitHub PR."""
        if not self.token or not self.repo:
            print("[GitHub Bot] Missing GITHUB_TOKEN or GITHUB_REPOSITORY. Skipping network post.")
            return False

        url = f"{self.api_base}/repos/{self.repo}/issues/{pr_number}/comments"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github.v3+json",
        }
        body = {"body": self.format_summary_comment(report)}

        try:
            with httpx.Client(timeout=10.0) as client:
                res = client.post(url, headers=headers, json=body)
                if res.status_code in (200, 201):
                    print(f"[GitHub Bot] Successfully posted comment to PR #{pr_number}")
                    return True
                else:
                    print(f"[GitHub Bot] Failed to post comment: HTTP {res.status_code} - {res.text}")
        except Exception as exc:
            print(f"[GitHub Bot] Error communicating with GitHub API: {exc}")
        return False

    @contextmanager
    def _client_ctx(self, http_client: Optional[httpx.Client] = None) -> Iterator[httpx.Client]:
        if http_client is not None:
            yield http_client
        else:
            with httpx.Client(timeout=15.0) as client:
                yield client

    def _api_headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _safe_error(self, action: str, res: httpx.Response) -> RuntimeError:
        body_snippet = ""
        try:
            body_snippet = res.json().get("message", "")[:200]
        except Exception:
            body_snippet = res.text[:200]
        if self.token:
            body_snippet = body_snippet.replace(self.token, "[REDACTED]")
        body_snippet = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1[REDACTED]", body_snippet)
        return RuntimeError(f"GitHub API {action} failed (HTTP {res.status_code}): {body_snippet}")

    @staticmethod
    def _parse_unified_diff_files(diff_text: str) -> Dict[str, List[str]]:
        files: Dict[str, List[str]] = {}
        current_path: Optional[str] = None
        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                current_path = line[6:].strip()
                files.setdefault(current_path, [])
            elif current_path is not None and not line.startswith("--- "):
                files[current_path].append(line)
        return files

    @staticmethod
    def _apply_unified_hunks(original_text: str, diff_lines: List[str]) -> str:
        orig_lines = original_text.splitlines(keepends=True)
        out: List[str] = []
        orig_idx = 0
        hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
        i = 0
        while i < len(diff_lines):
            m = hunk_re.match(diff_lines[i])
            if not m:
                i += 1
                continue
            old_start = max(1, int(m.group(1)))
            while orig_idx < old_start - 1 and orig_idx < len(orig_lines):
                out.append(orig_lines[orig_idx])
                orig_idx += 1
            i += 1
            while i < len(diff_lines) and not diff_lines[i].startswith("@@ "):
                dl = diff_lines[i]
                if dl.startswith(" "):
                    if orig_idx < len(orig_lines):
                        out.append(orig_lines[orig_idx])
                        orig_idx += 1
                    else:
                        out.append(dl[1:] + "\n")
                elif dl.startswith("-"):
                    orig_idx += 1
                elif dl.startswith("+"):
                    out.append(dl[1:] + "\n")
                i += 1
        while orig_idx < len(orig_lines):
            out.append(orig_lines[orig_idx])
            orig_idx += 1
        return "".join(out)

    def find_existing_open_pr(
        self,
        repo: str,
        branch_name: str,
        *,
        http_client: Optional[httpx.Client] = None,
    ) -> Optional[Dict[str, Any]]:
        """Check whether an open PR already exists for `owner:branch_name`."""
        owner = repo.split("/")[0]
        url = f"{self.api_base}/repos/{repo}/pulls"
        with self._client_ctx(http_client) as client:
            res = client.get(
                url,
                headers=self._api_headers(),
                params={"state": "open", "head": f"{owner}:{branch_name}"},
            )
        if res.status_code != 200:
            raise self._safe_error("list open pulls", res)
        pulls = res.json()
        if isinstance(pulls, list) and pulls:
            return pulls[0]
        return None

    def ensure_branch_and_commit_diff(
        self,
        *,
        repo: str,
        base_branch: str,
        branch_name: str,
        diff_text: str,
        commit_message: str,
        http_client: Optional[httpx.Client] = None,
    ) -> str:
        """Create/update `branch_name` and commit patched files via GitHub Git Data API."""
        with self._client_ctx(http_client) as client:
            base_ref = client.get(
                f"{self.api_base}/repos/{repo}/git/ref/heads/{base_branch}",
                headers=self._api_headers(),
            )
            if base_ref.status_code != 200:
                raise self._safe_error("get base branch ref", base_ref)
            base_sha = base_ref.json()["object"]["sha"]

            head_ref = client.get(
                f"{self.api_base}/repos/{repo}/git/ref/heads/{branch_name}",
                headers=self._api_headers(),
            )
            if head_ref.status_code == 404:
                created_ref = client.post(
                    f"{self.api_base}/repos/{repo}/git/refs",
                    headers=self._api_headers(),
                    json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
                )
                if created_ref.status_code not in (200, 201):
                    raise self._safe_error("create branch ref", created_ref)
            elif head_ref.status_code != 200:
                raise self._safe_error("check branch ref", head_ref)

            file_diffs = self._parse_unified_diff_files(diff_text)
            if not file_diffs:
                return base_sha

            base_commit_res = client.get(
                f"{self.api_base}/repos/{repo}/git/commits/{base_sha}",
                headers=self._api_headers(),
            )
            if base_commit_res.status_code != 200:
                raise self._safe_error("get base commit", base_commit_res)
            base_tree_sha = base_commit_res.json()["tree"]["sha"]

            tree_entries: List[Dict[str, str]] = []
            for rel_path, hunks in file_diffs.items():
                content_res = client.get(
                    f"{self.api_base}/repos/{repo}/contents/{rel_path}",
                    headers=self._api_headers(),
                    params={"ref": base_branch},
                )
                if content_res.status_code == 200 and "content" in content_res.json():
                    orig_b64 = content_res.json()["content"]
                    orig_text = base64.b64decode(orig_b64).decode("utf-8", errors="replace")
                    new_text = self._apply_unified_hunks(orig_text, hunks)
                else:
                    new_text = "\n".join(
                        ln[1:] for ln in hunks if ln.startswith("+") and not ln.startswith("+++")
                    ) + "\n"

                blob_res = client.post(
                    f"{self.api_base}/repos/{repo}/git/blobs",
                    headers=self._api_headers(),
                    json={"content": new_text, "encoding": "utf-8"},
                )
                if blob_res.status_code not in (200, 201):
                    raise self._safe_error(f"create blob for {rel_path}", blob_res)
                tree_entries.append({
                    "path": rel_path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": blob_res.json()["sha"],
                })

            tree_res = client.post(
                f"{self.api_base}/repos/{repo}/git/trees",
                headers=self._api_headers(),
                json={"base_tree": base_tree_sha, "tree": tree_entries},
            )
            if tree_res.status_code not in (200, 201):
                raise self._safe_error("create git tree", tree_res)

            commit_res = client.post(
                f"{self.api_base}/repos/{repo}/git/commits",
                headers=self._api_headers(),
                json={
                    "message": commit_message,
                    "tree": tree_res.json()["sha"],
                    "parents": [base_sha],
                },
            )
            if commit_res.status_code not in (200, 201):
                raise self._safe_error("create git commit", commit_res)
            new_commit_sha = commit_res.json()["sha"]

            upd_ref = client.patch(
                f"{self.api_base}/repos/{repo}/git/refs/heads/{branch_name}",
                headers=self._api_headers(),
                json={"sha": new_commit_sha, "force": True},
            )
            if upd_ref.status_code not in (200, 201):
                raise self._safe_error("update branch ref", upd_ref)
            return new_commit_sha

    def create_idempotent_pr(
        self,
        *,
        repo: str,
        base_branch: str,
        branch_name: str,
        title: str,
        body: str,
        diff_text: str = "",
        commit_message: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> Dict[str, Any]:
        """Idempotently create or reuse an open GitHub PR on `branch_name`."""
        if not self.token:
            raise RuntimeError("Missing GITHUB_TOKEN for live GitHub PR creation.")

        existing = self.find_existing_open_pr(repo, branch_name, http_client=http_client)
        if existing:
            return {
                "pr_url": existing["html_url"],
                "branch_name": branch_name,
                "idempotent_reused": True,
            }

        self.ensure_branch_and_commit_diff(
            repo=repo,
            base_branch=base_branch,
            branch_name=branch_name,
            diff_text=diff_text,
            commit_message=commit_message or f"fix(patchgate): {title}",
            http_client=http_client,
        )

        safe_body = body.replace(self.token, "[REDACTED]") if self.token else body
        with self._client_ctx(http_client) as client:
            pr_res = client.post(
                f"{self.api_base}/repos/{repo}/pulls",
                headers=self._api_headers(),
                json={
                    "title": title,
                    "head": branch_name,
                    "base": base_branch,
                    "body": safe_body,
                },
            )
        if pr_res.status_code in (200, 201):
            return {
                "pr_url": pr_res.json()["html_url"],
                "branch_name": branch_name,
                "idempotent_reused": False,
            }
        if pr_res.status_code == 422:
            existing_after = self.find_existing_open_pr(repo, branch_name, http_client=http_client)
            if existing_after:
                return {
                    "pr_url": existing_after["html_url"],
                    "branch_name": branch_name,
                    "idempotent_reused": True,
                }
        raise self._safe_error("create pull request", pr_res)


def main() -> None:
    """CLI runner for PR Bot."""
    audit_file = sys.argv[1] if len(sys.argv) > 1 else str(settings.audit_output_path)
    p = Path(audit_file)
    if not p.exists():
        print(f"[GitHub Bot] Audit file not found: {p}")
        return

    report = ComplianceReport(**json.loads(p.read_text(encoding="utf-8")))
    bot = GitHubPRBot()
    summary_md = bot.format_summary_comment(report)

    # If running in GitHub Actions PR context
    event_path = os.getenv("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).exists():
        try:
            event_data = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr_num = event_data.get("pull_request", {}).get("number")
            if pr_num:
                bot.post_pr_summary(pr_num, report)
                return
        except (OSError, json.JSONDecodeError, httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            logger.warning("Failed to post PR summary from event payload %s: %s", event_path, exc)

    # Fallback: print formatted summary to stdout
    print(summary_md)


if __name__ == "__main__":
    main()
