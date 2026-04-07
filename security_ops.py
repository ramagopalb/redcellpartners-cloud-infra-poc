"""
security_ops.py — Security hardening and compliance operations for cloud infrastructure.

Demonstrates:
- CIS Benchmark hardening checks for EC2/Linux instances
- GuardDuty threat detection event simulation and routing
- Security Hub compliance score aggregation (NIST 800-171, SOC 2, CMMC)
- KMS-backed secrets rotation automation
- Audit evidence artifact generation
"""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


# ---------------------------------------------------------------------------
# CIS Benchmark Checker
# ---------------------------------------------------------------------------

class CISControl(Enum):
    DISABLE_ROOT_LOGIN = "1.1"
    REQUIRE_MFA = "1.14"
    ENCRYPT_EBS = "2.2.1"
    CLOUDTRAIL_ENABLED = "3.1"
    CLOUDTRAIL_ENCRYPTED = "3.7"
    LOG_METRIC_FILTERS = "4.1"
    SECURITY_GROUPS_RESTRICT_SSH = "5.2"
    NO_WILDCARD_IAM = "1.16"


@dataclass
class CISFinding:
    control: str
    status: str  # "PASS" | "FAIL" | "WARN"
    resource_id: str
    message: str
    severity: str = "MEDIUM"


class CISBenchmarkChecker:
    """Applies CIS Benchmark checks against instance/account configuration."""

    def __init__(self):
        self._findings: list[CISFinding] = []

    def check_instance(self, instance_config: dict[str, Any]) -> list[CISFinding]:
        """Run CIS checks on an EC2 instance configuration."""
        findings = []

        # 1.1 — Root login disabled
        if instance_config.get("root_login_disabled", False):
            findings.append(CISFinding(CISControl.DISABLE_ROOT_LOGIN.value, "PASS", instance_config.get("id", "unknown"), "Root login disabled"))
        else:
            findings.append(CISFinding(CISControl.DISABLE_ROOT_LOGIN.value, "FAIL", instance_config.get("id", "unknown"), "Root login not disabled", "HIGH"))

        # 2.2.1 — EBS encryption
        if instance_config.get("ebs_encrypted", False):
            findings.append(CISFinding(CISControl.ENCRYPT_EBS.value, "PASS", instance_config.get("id", "unknown"), "EBS volumes encrypted"))
        else:
            findings.append(CISFinding(CISControl.ENCRYPT_EBS.value, "FAIL", instance_config.get("id", "unknown"), "EBS volumes not encrypted", "HIGH"))

        # 5.2 — SSH not open to world
        sg_rules = instance_config.get("security_group_rules", [])
        ssh_open = any(r.get("port") == 22 and r.get("cidr") == "0.0.0.0/0" for r in sg_rules)
        if not ssh_open:
            findings.append(CISFinding(CISControl.SECURITY_GROUPS_RESTRICT_SSH.value, "PASS", instance_config.get("id", "unknown"), "SSH restricted"))
        else:
            findings.append(CISFinding(CISControl.SECURITY_GROUPS_RESTRICT_SSH.value, "FAIL", instance_config.get("id", "unknown"), "SSH open to 0.0.0.0/0", "CRITICAL"))

        self._findings.extend(findings)
        return findings

    def check_account(self, account_config: dict[str, Any]) -> list[CISFinding]:
        """Run CIS checks on an AWS account configuration."""
        findings = []

        # 1.14 — MFA on root
        if account_config.get("root_mfa_enabled", False):
            findings.append(CISFinding(CISControl.REQUIRE_MFA.value, "PASS", "account", "Root MFA enabled"))
        else:
            findings.append(CISFinding(CISControl.REQUIRE_MFA.value, "FAIL", "account", "Root MFA not enabled", "CRITICAL"))

        # 3.1 — CloudTrail enabled
        if account_config.get("cloudtrail_enabled", False):
            findings.append(CISFinding(CISControl.CLOUDTRAIL_ENABLED.value, "PASS", "account", "CloudTrail enabled"))
        else:
            findings.append(CISFinding(CISControl.CLOUDTRAIL_ENABLED.value, "FAIL", "account", "CloudTrail not enabled", "HIGH"))

        # 3.7 — CloudTrail logs encrypted
        if account_config.get("cloudtrail_kms_encrypted", False):
            findings.append(CISFinding(CISControl.CLOUDTRAIL_ENCRYPTED.value, "PASS", "account", "CloudTrail KMS encrypted"))
        else:
            findings.append(CISFinding(CISControl.CLOUDTRAIL_ENCRYPTED.value, "WARN", "account", "CloudTrail logs not KMS encrypted"))

        # 1.16 — No wildcard IAM policies
        if not account_config.get("has_wildcard_iam", True):
            findings.append(CISFinding(CISControl.NO_WILDCARD_IAM.value, "PASS", "account", "No wildcard IAM policies"))
        else:
            findings.append(CISFinding(CISControl.NO_WILDCARD_IAM.value, "FAIL", "account", "Wildcard IAM policies found", "HIGH"))

        self._findings.extend(findings)
        return findings

    def compliance_score(self) -> float:
        """Return percentage of PASS findings."""
        if not self._findings:
            return 0.0
        passed = sum(1 for f in self._findings if f.status == "PASS")
        return round(passed / len(self._findings) * 100, 2)

    def get_findings_by_severity(self, severity: str) -> list[CISFinding]:
        return [f for f in self._findings if f.severity == severity]

    def clear(self) -> None:
        self._findings.clear()


# ---------------------------------------------------------------------------
# GuardDuty Simulator
# ---------------------------------------------------------------------------

class ThreatSeverity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class GuardDutyFinding:
    finding_id: str
    finding_type: str
    severity: ThreatSeverity
    account_id: str
    region: str
    resource_arn: str
    description: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class GuardDutySimulator:
    """Simulates AWS GuardDuty threat detection findings and routing."""

    FINDING_TYPES = [
        "UnauthorizedAccess:EC2/SSHBruteForce",
        "Recon:IAMUser/MaliciousIPCaller",
        "CryptoCurrency:EC2/BitcoinTool.B",
        "Trojan:EC2/BlackholeTraffic",
        "Policy:IAMUser/RootCredentialUsage",
        "UnauthorizedAccess:IAMUser/TorIPCaller",
    ]

    def __init__(self, account_id: str = "123456789012", region: str = "us-east-1"):
        self.account_id = account_id
        self.region = region
        self._findings: list[GuardDutyFinding] = []
        self._alert_routes: dict[str, list[str]] = {}

    def emit_finding(self, finding_type: str, severity: ThreatSeverity, resource_arn: str, description: str = "") -> GuardDutyFinding:
        finding_id = hashlib.md5(f"{finding_type}{resource_arn}{len(self._findings)}".encode()).hexdigest()
        finding = GuardDutyFinding(
            finding_id=finding_id,
            finding_type=finding_type,
            severity=severity,
            account_id=self.account_id,
            region=self.region,
            resource_arn=resource_arn,
            description=description or f"GuardDuty detected: {finding_type}",
        )
        self._findings.append(finding)
        return finding

    def add_alert_route(self, severity: str, destinations: list[str]) -> None:
        self._alert_routes[severity] = destinations

    def route_finding(self, finding: GuardDutyFinding) -> list[str]:
        return self._alert_routes.get(finding.severity.value, [])

    def get_findings_by_type(self, finding_type: str) -> list[GuardDutyFinding]:
        return [f for f in self._findings if f.finding_type == finding_type]

    def get_findings_by_severity(self, severity: ThreatSeverity) -> list[GuardDutyFinding]:
        return [f for f in self._findings if f.severity == severity]

    def suppress_finding(self, finding_id: str) -> bool:
        before = len(self._findings)
        self._findings = [f for f in self._findings if f.finding_id != finding_id]
        return len(self._findings) < before

    def summary(self) -> dict:
        by_severity: dict[str, int] = {}
        for f in self._findings:
            by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
        return {"total": len(self._findings), "by_severity": by_severity}


# ---------------------------------------------------------------------------
# Security Hub Aggregator
# ---------------------------------------------------------------------------

class ComplianceFramework(Enum):
    NIST_800_171 = "NIST_800-171"
    SOC2 = "SOC2"
    CMMC = "CMMC"
    HIPAA = "HIPAA"


@dataclass
class ControlCheck:
    control_id: str
    framework: ComplianceFramework
    status: str  # PASS | FAIL | NOT_APPLICABLE
    resource_id: str
    remediation: str = ""


class SecurityHubAggregator:
    """Aggregates compliance scores across multiple frameworks."""

    def __init__(self):
        self._checks: list[ControlCheck] = []

    def add_check(self, check: ControlCheck) -> None:
        self._checks.append(check)

    def score_by_framework(self, framework: ComplianceFramework) -> float:
        relevant = [c for c in self._checks if c.framework == framework and c.status != "NOT_APPLICABLE"]
        if not relevant:
            return 0.0
        passed = sum(1 for c in relevant if c.status == "PASS")
        return round(passed / len(relevant) * 100, 2)

    def overall_score(self) -> float:
        applicable = [c for c in self._checks if c.status != "NOT_APPLICABLE"]
        if not applicable:
            return 0.0
        passed = sum(1 for c in applicable if c.status == "PASS")
        return round(passed / len(applicable) * 100, 2)

    def get_failed_controls(self, framework: ComplianceFramework | None = None) -> list[ControlCheck]:
        checks = self._checks if framework is None else [c for c in self._checks if c.framework == framework]
        return [c for c in checks if c.status == "FAIL"]

    def generate_audit_report(self) -> dict:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_checks": len(self._checks),
            "overall_score": self.overall_score(),
            "by_framework": {
                fw.value: self.score_by_framework(fw)
                for fw in ComplianceFramework
            },
            "failed_count": len(self.get_failed_controls()),
        }


# ---------------------------------------------------------------------------
# Secret Rotator (KMS-backed)
# ---------------------------------------------------------------------------

class SecretRotator:
    """Simulates KMS-backed secrets rotation automation."""

    def __init__(self, kms_key_id: str = "arn:aws:kms:us-east-1:123456789012:key/test-key"):
        self.kms_key_id = kms_key_id
        self._secrets: dict[str, dict] = {}
        self._rotation_log: list[dict] = []

    def store_secret(self, name: str, value: str, rotation_days: int = 90) -> dict:
        encrypted = hashlib.sha256(f"{self.kms_key_id}:{value}".encode()).hexdigest()
        secret = {
            "name": name,
            "encrypted_value": encrypted,
            "kms_key_id": self.kms_key_id,
            "rotation_days": rotation_days,
            "version": 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._secrets[name] = secret
        return secret

    def rotate_secret(self, name: str, new_value: str) -> dict:
        if name not in self._secrets:
            raise KeyError(f"Secret {name} not found")
        old_version = self._secrets[name]["version"]
        encrypted = hashlib.sha256(f"{self.kms_key_id}:{new_value}".encode()).hexdigest()
        self._secrets[name]["encrypted_value"] = encrypted
        self._secrets[name]["version"] = old_version + 1
        self._rotation_log.append({
            "name": name,
            "old_version": old_version,
            "new_version": old_version + 1,
            "rotated_at": datetime.now(timezone.utc).isoformat(),
        })
        return self._secrets[name]

    def list_secrets(self) -> list[str]:
        return list(self._secrets.keys())

    def rotation_history(self, name: str) -> list[dict]:
        return [r for r in self._rotation_log if r["name"] == name]

    def needs_rotation(self, name: str, days_since_rotation: int) -> bool:
        if name not in self._secrets:
            raise KeyError(f"Secret {name} not found")
        return days_since_rotation >= self._secrets[name]["rotation_days"]
