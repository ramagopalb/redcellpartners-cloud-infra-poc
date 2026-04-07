"""
Tests for redcellpartners-cloud-infra-poc

Covers: TerraformModule, VPCProvisioner, EKSCluster, IAMPolicyEngine,
        InfraStateManager, CISBenchmarkChecker, GuardDutySimulator,
        SecurityHubAggregator, SecretRotator
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from infrastructure import (
    TerraformModule, VPCProvisioner, EKSCluster, NodeGroup,
    IAMPolicyEngine, InfraStateManager,
)
from security_ops import (
    CISBenchmarkChecker, GuardDutySimulator, ThreatSeverity,
    SecurityHubAggregator, ComplianceFramework, ControlCheck,
    SecretRotator,
)


# ---------------------------------------------------------------------------
# TerraformModule tests
# ---------------------------------------------------------------------------

class TestTerraformModule:
    def test_apply_records_state(self):
        mod = TerraformModule("vpc", "1.0.0")
        diff = mod.apply({"cidr": "10.0.0.0/16", "name": "prod"})
        assert "cidr" in diff
        assert diff["cidr"]["before"] is None
        assert diff["cidr"]["after"] == "10.0.0.0/16"

    def test_apply_detects_changes(self):
        mod = TerraformModule("vpc", "1.0.0")
        mod.apply({"cidr": "10.0.0.0/16"})
        diff = mod.apply({"cidr": "10.1.0.0/16"})
        assert diff["cidr"]["before"] == "10.0.0.0/16"

    def test_apply_no_change_returns_empty_diff(self):
        mod = TerraformModule("vpc", "1.0.0")
        mod.apply({"cidr": "10.0.0.0/16"})
        diff = mod.apply({"cidr": "10.0.0.0/16"})
        assert diff == {}

    def test_detect_drift(self):
        mod = TerraformModule("ec2", "1.0.0")
        mod.apply({"type": "t3.micro", "region": "us-east-1"})
        drift = mod.detect_drift({"type": "t3.medium", "region": "us-east-1"})
        assert "type" in drift

    def test_no_drift_when_identical(self):
        mod = TerraformModule("ec2", "1.0.0")
        mod.apply({"type": "t3.micro"})
        drift = mod.detect_drift({"type": "t3.micro"})
        assert drift == {}

    def test_state_checksum_is_deterministic(self):
        mod = TerraformModule("s3", "1.0.0")
        mod.apply({"bucket": "my-bucket"})
        c1 = mod.state_checksum()
        c2 = mod.state_checksum()
        assert c1 == c2

    def test_destroy_clears_state(self):
        mod = TerraformModule("vpc", "1.0.0")
        mod.apply({"cidr": "10.0.0.0/16"})
        destroyed = mod.destroy()
        assert "cidr" in destroyed
        assert mod.get_state() == {}


# ---------------------------------------------------------------------------
# VPCProvisioner tests
# ---------------------------------------------------------------------------

class TestVPCProvisioner:
    def test_create_vpc(self):
        prov = VPCProvisioner()
        vpc = prov.create_vpc("10.0.0.0/16", "prod-vpc")
        assert vpc["cidr"] == "10.0.0.0/16"
        assert vpc["state"] == "available"

    def test_invalid_cidr_raises(self):
        prov = VPCProvisioner()
        with pytest.raises(ValueError):
            prov.create_vpc("invalid", "bad-vpc")

    def test_add_subnet(self):
        prov = VPCProvisioner()
        vpc = prov.create_vpc("10.0.0.0/16", "test")
        subnet = prov.add_subnet(vpc["id"], "10.0.1.0/24", "us-east-1a")
        assert subnet["cidr"] == "10.0.1.0/24"
        assert len(prov.get_vpc(vpc["id"])["subnets"]) == 1

    def test_create_security_group(self):
        prov = VPCProvisioner()
        vpc = prov.create_vpc("10.0.0.0/16", "test")
        sg = prov.create_security_group(vpc["id"], "web-sg", "Web tier SG")
        assert sg["name"] == "web-sg"
        assert sg["vpc_id"] == vpc["id"]

    def test_delete_vpc(self):
        prov = VPCProvisioner()
        vpc = prov.create_vpc("10.0.0.0/16", "temp")
        result = prov.delete_vpc(vpc["id"])
        assert result is True
        assert len(prov.list_vpcs()) == 0


# ---------------------------------------------------------------------------
# EKSCluster tests
# ---------------------------------------------------------------------------

class TestEKSCluster:
    def test_create_cluster(self):
        cluster = EKSCluster("prod-eks", "1.29", "vpc-abc", ["subnet-1", "subnet-2"])
        assert cluster.status == "ACTIVE"
        assert "eks.amazonaws.com" in cluster.endpoint

    def test_unsupported_version_raises(self):
        with pytest.raises(ValueError, match="Unsupported EKS version"):
            EKSCluster("test", "1.20", "vpc-abc", ["subnet-1"])

    def test_add_node_group(self):
        cluster = EKSCluster("prod", "1.29", "vpc-abc", ["subnet-1"])
        ng = NodeGroup("workers", "t3.medium", 1, 5, 3)
        result = cluster.add_node_group(ng)
        assert result["status"] == "ACTIVE"
        assert len(cluster.node_groups) == 1

    def test_scale_node_group(self):
        cluster = EKSCluster("prod", "1.29", "vpc-abc", ["subnet-1"])
        ng = NodeGroup("workers", "t3.medium", 1, 10, 3)
        cluster.add_node_group(ng)
        cluster.scale_node_group("workers", 7)
        assert cluster.node_groups["workers"].desired_size == 7

    def test_scale_out_of_range_raises(self):
        cluster = EKSCluster("prod", "1.29", "vpc-abc", ["subnet-1"])
        ng = NodeGroup("workers", "t3.medium", 1, 5, 2)
        cluster.add_node_group(ng)
        with pytest.raises(ValueError):
            cluster.scale_node_group("workers", 10)


# ---------------------------------------------------------------------------
# IAMPolicyEngine tests
# ---------------------------------------------------------------------------

class TestIAMPolicyEngine:
    def test_create_policy(self):
        engine = IAMPolicyEngine()
        policy = engine.create_policy("s3-read", [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::my-bucket/*"}
        ])
        assert "arn:aws:iam::" in policy["arn"]

    def test_least_privilege_pass(self):
        engine = IAMPolicyEngine()
        engine.create_policy("narrow", [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::bucket/*"}
        ])
        result = engine.validate_least_privilege("narrow")
        assert result["compliant"] is True

    def test_least_privilege_fail_on_wildcard(self):
        engine = IAMPolicyEngine()
        engine.create_policy("wide", [
            {"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}
        ])
        result = engine.validate_least_privilege("wide")
        assert result["compliant"] is False
        assert len(result["violations"]) > 0

    def test_irsa_policy(self):
        engine = IAMPolicyEngine()
        policy = engine.generate_irsa_policy("default", "my-sa", ["s3:GetObject"], ["arn:aws:s3:::my-bucket/*"])
        assert "irsa-default-my-sa" == policy["name"]


# ---------------------------------------------------------------------------
# InfraStateManager tests
# ---------------------------------------------------------------------------

class TestInfraStateManager:
    def test_record_and_detect_no_drift(self):
        mgr = InfraStateManager()
        config = {"type": "t3.micro", "az": "us-east-1a"}
        mgr.record("i-12345", "ec2", config)
        result = mgr.detect_drift("i-12345", config)
        assert result["drifted"] is False

    def test_detect_drift_on_change(self):
        mgr = InfraStateManager()
        mgr.record("i-12345", "ec2", {"type": "t3.micro"})
        result = mgr.detect_drift("i-12345", {"type": "t3.large"})
        assert result["drifted"] is True
        assert "type" in result["diff"]

    def test_summary(self):
        mgr = InfraStateManager("s3")
        mgr.record("vpc-1", "vpc", {"cidr": "10.0.0.0/16"})
        s = mgr.summary()
        assert s["total_resources"] == 1
        assert s["backend"] == "s3"


# ---------------------------------------------------------------------------
# CISBenchmarkChecker tests
# ---------------------------------------------------------------------------

class TestCISBenchmarkChecker:
    def test_pass_instance(self):
        checker = CISBenchmarkChecker()
        findings = checker.check_instance({
            "id": "i-abc", "root_login_disabled": True,
            "ebs_encrypted": True, "security_group_rules": []
        })
        statuses = {f.control: f.status for f in findings}
        assert statuses["1.1"] == "PASS"
        assert statuses["2.2.1"] == "PASS"

    def test_fail_ssh_open(self):
        checker = CISBenchmarkChecker()
        findings = checker.check_instance({
            "id": "i-bad", "root_login_disabled": True,
            "ebs_encrypted": True,
            "security_group_rules": [{"port": 22, "cidr": "0.0.0.0/0"}],
        })
        statuses = {f.control: f.status for f in findings}
        assert statuses["5.2"] == "FAIL"

    def test_compliance_score(self):
        checker = CISBenchmarkChecker()
        checker.check_instance({
            "id": "i-x", "root_login_disabled": True,
            "ebs_encrypted": True, "security_group_rules": []
        })
        score = checker.compliance_score()
        assert score > 0


# ---------------------------------------------------------------------------
# GuardDutySimulator tests
# ---------------------------------------------------------------------------

class TestGuardDutySimulator:
    def test_emit_finding(self):
        gd = GuardDutySimulator()
        f = gd.emit_finding("UnauthorizedAccess:EC2/SSHBruteForce", ThreatSeverity.HIGH, "arn:aws:ec2:::i-123")
        assert f.severity == ThreatSeverity.HIGH
        assert "SSHBruteForce" in f.finding_type

    def test_route_finding(self):
        gd = GuardDutySimulator()
        gd.add_alert_route("CRITICAL", ["sns:arn:critical-topic", "slack:security-alerts"])
        f = gd.emit_finding("Policy:IAMUser/RootCredentialUsage", ThreatSeverity.CRITICAL, "arn:aws:iam:::root")
        routes = gd.route_finding(f)
        assert len(routes) == 2

    def test_suppress_finding(self):
        gd = GuardDutySimulator()
        f = gd.emit_finding("Recon:IAMUser/MaliciousIPCaller", ThreatSeverity.MEDIUM, "arn:aws:iam:::user/test")
        assert gd.suppress_finding(f.finding_id) is True
        assert gd.summary()["total"] == 0

    def test_summary(self):
        gd = GuardDutySimulator()
        gd.emit_finding("T1", ThreatSeverity.HIGH, "arn1")
        gd.emit_finding("T2", ThreatSeverity.CRITICAL, "arn2")
        s = gd.summary()
        assert s["total"] == 2


# ---------------------------------------------------------------------------
# SecurityHubAggregator tests
# ---------------------------------------------------------------------------

class TestSecurityHubAggregator:
    def test_score_by_framework(self):
        hub = SecurityHubAggregator()
        hub.add_check(ControlCheck("NIST-3.1", ComplianceFramework.NIST_800_171, "PASS", "account"))
        hub.add_check(ControlCheck("NIST-3.2", ComplianceFramework.NIST_800_171, "FAIL", "account"))
        score = hub.score_by_framework(ComplianceFramework.NIST_800_171)
        assert score == 50.0

    def test_overall_score(self):
        hub = SecurityHubAggregator()
        for i in range(4):
            hub.add_check(ControlCheck(f"C-{i}", ComplianceFramework.SOC2, "PASS", "r"))
        hub.add_check(ControlCheck("C-4", ComplianceFramework.SOC2, "FAIL", "r"))
        assert hub.overall_score() == 80.0

    def test_audit_report(self):
        hub = SecurityHubAggregator()
        hub.add_check(ControlCheck("C-1", ComplianceFramework.HIPAA, "PASS", "r"))
        report = hub.generate_audit_report()
        assert "overall_score" in report
        assert "by_framework" in report


# ---------------------------------------------------------------------------
# SecretRotator tests
# ---------------------------------------------------------------------------

class TestSecretRotator:
    def test_store_and_rotate(self):
        rotator = SecretRotator()
        rotator.store_secret("db-password", "secret123")
        rotated = rotator.rotate_secret("db-password", "newsecret456")
        assert rotated["version"] == 2

    def test_rotation_history(self):
        rotator = SecretRotator()
        rotator.store_secret("api-key", "key1")
        rotator.rotate_secret("api-key", "key2")
        rotator.rotate_secret("api-key", "key3")
        history = rotator.rotation_history("api-key")
        assert len(history) == 2

    def test_needs_rotation(self):
        rotator = SecretRotator()
        rotator.store_secret("cert", "val", rotation_days=30)
        assert rotator.needs_rotation("cert", 31) is True
        assert rotator.needs_rotation("cert", 10) is False
