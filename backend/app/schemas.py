from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


class UserRegister(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=8, max_length=128)
    organization: Optional[str] = Field(default="", max_length=120)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email address.")
        return v


class UserLogin(BaseModel):
    email: str
    password: str


class DiscoveryRequest(BaseModel):
    query: str = Field(default="ai agent mcp", max_length=200)
    sources: List[str] = Field(default_factory=lambda: ["github", "mcp_registry"])
    limit: int = Field(default=15, ge=1, le=50)
    candidate_urls: List[str] = Field(default_factory=list)


class ManualAgentSubmit(BaseModel):
    name: Optional[str] = Field(default=None, max_length=150)
    endpoint: str = Field(min_length=8, max_length=500)
    description: Optional[str] = Field(default="", max_length=2000)
    category: Optional[str] = Field(default="general", max_length=80)
    protocol: Optional[str] = Field(default="auto", max_length=40)


class AgentRegisterRequest(BaseModel):
    discovery_id: Optional[str] = None
    name: Optional[str] = None
    endpoint: Optional[str] = None
    description: Optional[str] = ""
    protocol: Optional[str] = "Unknown"
    category: Optional[str] = "general"
    enable_monitoring: bool = True
    check_interval_minutes: int = Field(default=60, ge=5, le=1440)
    policy_require_https: bool = True
    policy_require_auth: bool = False
    policy_max_response_ms: int = Field(default=5000, ge=200, le=30000)


class AgentUpdateRequest(BaseModel):
    monitoring_enabled: Optional[bool] = None
    check_interval_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
    policy_require_https: Optional[bool] = None
    policy_require_auth: Optional[bool] = None
    policy_max_response_ms: Optional[int] = Field(default=None, ge=200, le=30000)


class DomainVerificationCreate(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    method: Literal["dns_txt", "http_file"] = "dns_txt"


class WebsiteScanRequest(BaseModel):
    url: str = Field(min_length=8, max_length=500)
    mode: Literal["passive", "active_authorized"] = "passive"
    authorization_confirmed: bool = False
    use_zap: bool = False
    use_nuclei: bool = False
    agent_id: Optional[str] = None


class GitScanRequest(BaseModel):
    repo_url: str = Field(min_length=10, max_length=500)
    branch: Optional[str] = Field(default="main", max_length=120)
    authorization_confirmed: bool = False
    scanners: List[str] = Field(default_factory=list)


class AISecurityScanRequest(BaseModel):
    target_name: str = Field(min_length=2, max_length=150)
    endpoint: Optional[str] = Field(default=None, max_length=500)
    agent_id: Optional[str] = None
    declared_capabilities: List[str] = Field(default_factory=list)
    declared_tools: List[Dict[str, Any]] = Field(default_factory=list)
    authentication_type: Optional[str] = Field(default="unknown", max_length=80)
    authorization_confirmed: bool = False
    system_context: Optional[str] = Field(default="", max_length=4000)
    # Optional config JSON (e.g., Agent Card, MCP manifest, OpenAPI spec)
    manifest_json: Optional[Dict[str, Any]] = None


class VulnerabilityUpdate(BaseModel):
    status: Optional[Literal["open", "in_review", "remediated", "false_positive", "accepted_risk"]] = None
    notes: Optional[str] = Field(default=None, max_length=2000)


class AIAnalysisRequest(BaseModel):
    scan_id: Optional[str] = None
    vulnerability_ids: List[str] = Field(default_factory=list)


class RemediationRequest(BaseModel):
    vulnerability_id: str
    additional_context: Optional[str] = Field(default="", max_length=2000)


class IntegrationConfigUpdate(BaseModel):
    LLM_PROVIDER: Optional[str] = None
    LLM_MODEL: Optional[str] = None
    GEMINI_API_KEY: Optional[str] = None
    OPENAI_API_KEY: Optional[str] = None
    ANTHROPIC_API_KEY: Optional[str] = None
    OLLAMA_BASE_URL: Optional[str] = None
    GITHUB_TOKEN: Optional[str] = None
    SHODAN_API_KEY: Optional[str] = None
    SERPER_API_KEY: Optional[str] = None
    ZAP_API_URL: Optional[str] = None
    ZAP_API_KEY: Optional[str] = None
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: Optional[str] = None
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_FROM: Optional[str] = None
    SMTP_USE_TLS: Optional[str] = None
    ALERT_EMAIL_TO: Optional[str] = None
    RESEND_API_KEY: Optional[str] = None
    BREVO_API_KEY: Optional[str] = None
    WATCHDOG_ENABLED: Optional[str] = None
    WATCHDOG_INTERVAL_MINUTES: Optional[str] = None
    WATCHDOG_MIN_EMAIL_SEVERITY: Optional[str] = None
    WATCHDOG_MONITOR_AGENTS: Optional[str] = None

