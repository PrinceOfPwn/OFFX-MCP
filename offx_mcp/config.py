from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Settings:
    workspace_root: Path
    default_timeout: int
    max_output_chars: int
    expected_egress_ip: str
    forbidden_egress_ip: str
    route_probe_ip: str
    job_workers: int
    github_token: str
    nvd_api_key: str
    tavily_api_key: str

    @property
    def runs_root(self) -> Path:
        return self.workspace_root / "runs"

    @property
    def reports_root(self) -> Path:
        return self.workspace_root / "reports"

    @property
    def evidence_root(self) -> Path:
        return self.workspace_root / "evidence"

    @property
    def knowledge_sync_root(self) -> Path:
        return self.workspace_root / "knowledge_sync"

    def ensure_workspace(self) -> None:
        for path in (
            self.workspace_root,
            self.runs_root,
            self.reports_root,
            self.evidence_root,
            self.knowledge_sync_root,
            self.workspace_root / "intel",
            self.workspace_root / "prompts",
            self.workspace_root / "specs",
            self.workspace_root / "templates",
        ):
            path.mkdir(parents=True, exist_ok=True)


def _resolve_root() -> Path:
    env_root = os.environ.get("OFFX_WORKSPACE_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    return Path(__file__).resolve().parents[1]


def get_settings() -> Settings:
    settings = Settings(
        workspace_root=_resolve_root(),
        default_timeout=int(os.environ.get("OFFX_TIMEOUT", "300")),
        max_output_chars=int(os.environ.get("OFFX_MAX_OUTPUT_CHARS", "32000")),
        # No hardcoded IPs — must be set via environment variables
        expected_egress_ip=os.environ.get("OFFX_EXPECTED_EGRESS_IP", ""),
        forbidden_egress_ip=os.environ.get("OFFX_FORBIDDEN_EGRESS_IP", ""),
        route_probe_ip=os.environ.get("OFFX_ROUTE_PROBE_IP", "1.1.1.1"),
        job_workers=int(os.environ.get("OFFX_JOB_WORKERS", "5")),
        github_token=os.environ.get("GITHUB_TOKEN", ""),
        nvd_api_key=os.environ.get("NVD_API_KEY", ""),
        tavily_api_key=os.environ.get("TAVILY_API_KEY", ""),
    )
    settings.ensure_workspace()
    return settings


def safe_slug(parts: Iterable[str]) -> str:
    raw = "-".join([p.strip().lower() for p in parts if p and p.strip()])
    cleaned = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in raw)
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-_") or "item"
