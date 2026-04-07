"""
infrastructure.py — Modular IaC engine for AWS cloud infrastructure.

Demonstrates:
- Terraform-style modular resource provisioning with state management
- VPC/subnet/security group/NACL lifecycle management
- EKS cluster provisioning with node groups
- IAM policy engine with least-privilege generation
- Remote state drift detection and remediation
"""
from __future__ import annotations
import json
import hashlib
import copy
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Module system (Terraform-style modular IaC)
# ---------------------------------------------------------------------------

@dataclass
class TerraformModule:
    """Represents a reusable IaC module with versioned state."""
    name: str
    version: str
    inputs: dict[str, Any] = field(default_factory=dict)
    _state: dict[str, Any] = field(default_factory=dict, repr=False)

    def apply(self, resources: dict[str, Any]) -> dict[str, Any]:
        """Apply resources and update state. Returns diff."""
        diff = {}
        for key, value in resources.items():
            if key not in self._state or self._state[key] != value:
                diff[key] = {"before": self._state.get(key), "after": value}
            self._state[key] = value
        return diff

    def detect_drift(self, live_state: dict[str, Any]) -> dict[str, Any]:
        """Detect drift between stored state and live cloud state."""
        drifted = {}
        for key, expected in self._state.items():
            live = live_state.get(key)
            if live != expected:
                drifted[key] = {"expected": expected, "actual": live}
        return drifted

    def state_checksum(self) -> str:
        """Return SHA256 checksum of current module state."""
        return hashlib.sha256(json.dumps(self._state, sort_keys=True).encode()).hexdigest()

    def get_state(self) -> dict[str, Any]:
        return copy.deepcopy(self._state)

    def destroy(self) -> list[str]:
        """Destroy all resources, return list of destroyed resource IDs."""
        destroyed = list(self._state.keys())
        self._state.clear()
        return destroyed


# ---------------------------------------------------------------------------
# VPC Provisioner
# ---------------------------------------------------------------------------

class VPCProvisioner:
    """Provisions and manages AWS VPC resources."""

    def __init__(self, region: str = "us-east-1"):
        self.region = region
        self._vpcs: dict[str, dict] = {}
        self._security_groups: dict[str, dict] = {}
        self._nacls: dict[str, dict] = {}

    def create_vpc(self, cidr: str, name: str, tags: dict | None = None) -> dict:
        if not self._valid_cidr(cidr):
            raise ValueError(f"Invalid CIDR block: {cidr}")
        vpc_id = f"vpc-{hashlib.md5(name.encode()).hexdigest()[:8]}"
        vpc = {
            "id": vpc_id,
            "cidr": cidr,
            "name": name,
            "region": self.region,
            "state": "available",
            "tags": tags or {},
            "subnets": [],
        }
        self._vpcs[vpc_id] = vpc
        return vpc

    def add_subnet(self, vpc_id: str, cidr: str, az: str, public: bool = False) -> dict:
        if vpc_id not in self._vpcs:
            raise KeyError(f"VPC {vpc_id} not found")
        subnet = {
            "id": f"subnet-{hashlib.md5(f'{vpc_id}{cidr}'.encode()).hexdigest()[:8]}",
            "vpc_id": vpc_id,
            "cidr": cidr,
            "az": az,
            "public": public,
        }
        self._vpcs[vpc_id]["subnets"].append(subnet)
        return subnet

    def create_security_group(self, vpc_id: str, name: str, description: str,
                               ingress_rules: list | None = None,
                               egress_rules: list | None = None) -> dict:
        if vpc_id not in self._vpcs:
            raise KeyError(f"VPC {vpc_id} not found")
        sg_id = f"sg-{hashlib.md5(f'{vpc_id}{name}'.encode()).hexdigest()[:8]}"
        sg = {
            "id": sg_id,
            "vpc_id": vpc_id,
            "name": name,
            "description": description,
            "ingress": ingress_rules or [],
            "egress": egress_rules or [{"protocol": "-1", "cidr": "0.0.0.0/0"}],
        }
        self._security_groups[sg_id] = sg
        return sg

    def create_nacl(self, vpc_id: str, rules: list[dict]) -> dict:
        nacl_id = f"acl-{hashlib.md5(vpc_id.encode()).hexdigest()[:8]}"
        nacl = {"id": nacl_id, "vpc_id": vpc_id, "rules": rules}
        self._nacls[nacl_id] = nacl
        return nacl

    def list_vpcs(self) -> list[dict]:
        return list(self._vpcs.values())

    def get_vpc(self, vpc_id: str) -> dict:
        if vpc_id not in self._vpcs:
            raise KeyError(f"VPC {vpc_id} not found")
        return self._vpcs[vpc_id]

    def delete_vpc(self, vpc_id: str) -> bool:
        if vpc_id not in self._vpcs:
            return False
        del self._vpcs[vpc_id]
        return True

    @staticmethod
    def _valid_cidr(cidr: str) -> bool:
        parts = cidr.split("/")
        if len(parts) != 2:
            return False
        try:
            octets = parts[0].split(".")
            if len(octets) != 4:
                return False
            for o in octets:
                if not (0 <= int(o) <= 255):
                    return False
            prefix = int(parts[1])
            return 0 <= prefix <= 32
        except ValueError:
            return False


# ---------------------------------------------------------------------------
# EKS Cluster Manager
# ---------------------------------------------------------------------------

@dataclass
class NodeGroup:
    name: str
    instance_type: str
    min_size: int
    max_size: int
    desired_size: int
    labels: dict[str, str] = field(default_factory=dict)

    def validate(self) -> list[str]:
        errors = []
        if self.min_size < 0:
            errors.append("min_size must be >= 0")
        if self.max_size < self.min_size:
            errors.append("max_size must be >= min_size")
        if not (self.min_size <= self.desired_size <= self.max_size):
            errors.append("desired_size must be between min_size and max_size")
        return errors


class EKSCluster:
    """Manages EKS cluster lifecycle with node groups."""

    SUPPORTED_VERSIONS = ["1.27", "1.28", "1.29", "1.30"]

    def __init__(self, name: str, version: str, vpc_id: str, subnet_ids: list[str]):
        if version not in self.SUPPORTED_VERSIONS:
            raise ValueError(f"Unsupported EKS version: {version}. Supported: {self.SUPPORTED_VERSIONS}")
        self.name = name
        self.version = version
        self.vpc_id = vpc_id
        self.subnet_ids = subnet_ids
        self.status = "CREATING"
        self.node_groups: dict[str, NodeGroup] = {}
        self.endpoint = f"https://{hashlib.md5(name.encode()).hexdigest()[:16]}.eks.amazonaws.com"
        self.status = "ACTIVE"

    def add_node_group(self, node_group: NodeGroup) -> dict:
        errors = node_group.validate()
        if errors:
            raise ValueError(f"NodeGroup validation failed: {errors}")
        self.node_groups[node_group.name] = node_group
        return {"name": node_group.name, "status": "ACTIVE", "cluster": self.name}

    def scale_node_group(self, name: str, desired: int) -> bool:
        if name not in self.node_groups:
            raise KeyError(f"Node group {name} not found")
        ng = self.node_groups[name]
        if not (ng.min_size <= desired <= ng.max_size):
            raise ValueError(f"desired={desired} out of range [{ng.min_size},{ng.max_size}]")
        ng.desired_size = desired
        return True

    def upgrade_version(self, new_version: str) -> bool:
        if new_version not in self.SUPPORTED_VERSIONS:
            raise ValueError(f"Unsupported version: {new_version}")
        self.version = new_version
        return True

    def get_cluster_info(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "status": self.status,
            "endpoint": self.endpoint,
            "vpc_id": self.vpc_id,
            "node_groups": len(self.node_groups),
        }

    def delete(self) -> bool:
        if self.node_groups:
            raise RuntimeError("Cannot delete cluster with active node groups")
        self.status = "DELETED"
        return True


# ---------------------------------------------------------------------------
# IAM Policy Engine
# ---------------------------------------------------------------------------

class IAMPolicyEngine:
    """Generates and validates least-privilege IAM policies."""

    SENSITIVE_ACTIONS = {"*", "iam:*", "sts:AssumeRole", "s3:*", "ec2:*"}

    def __init__(self):
        self._policies: dict[str, dict] = {}
        self._roles: dict[str, dict] = {}

    def create_policy(self, name: str, statements: list[dict]) -> dict:
        for stmt in statements:
            if "Effect" not in stmt or "Action" not in stmt or "Resource" not in stmt:
                raise ValueError(f"Statement missing required fields: {stmt}")
        policy = {
            "name": name,
            "version": "2012-10-17",
            "statements": statements,
            "arn": f"arn:aws:iam::123456789012:policy/{name}",
        }
        self._policies[name] = policy
        return policy

    def validate_least_privilege(self, policy_name: str) -> dict:
        if policy_name not in self._policies:
            raise KeyError(f"Policy {policy_name} not found")
        policy = self._policies[policy_name]
        violations = []
        for stmt in policy["statements"]:
            if stmt.get("Effect") == "Allow":
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                for action in actions:
                    if action in self.SENSITIVE_ACTIONS:
                        violations.append(f"Overly permissive action: {action}")
                if stmt.get("Resource") == "*" and any(a for a in actions if "*" in a):
                    violations.append("Wildcard action on wildcard resource")
        return {"policy": policy_name, "violations": violations, "compliant": len(violations) == 0}

    def create_role(self, name: str, trust_policy: dict, policy_names: list[str]) -> dict:
        missing = [p for p in policy_names if p not in self._policies]
        if missing:
            raise KeyError(f"Policies not found: {missing}")
        role = {
            "name": name,
            "arn": f"arn:aws:iam::123456789012:role/{name}",
            "trust_policy": trust_policy,
            "attached_policies": policy_names,
        }
        self._roles[name] = role
        return role

    def generate_irsa_policy(self, namespace: str, service_account: str,
                              allowed_actions: list[str], resources: list[str]) -> dict:
        """Generate IAM Roles for Service Accounts (IRSA) policy."""
        policy_name = f"irsa-{namespace}-{service_account}"
        return self.create_policy(policy_name, [{
            "Effect": "Allow",
            "Action": allowed_actions,
            "Resource": resources,
        }])

    def list_policies(self) -> list[str]:
        return list(self._policies.keys())


# ---------------------------------------------------------------------------
# Infrastructure State Manager (remote state simulation)
# ---------------------------------------------------------------------------

class InfraStateManager:
    """Manages infrastructure state with drift detection."""

    def __init__(self, backend: str = "s3"):
        self.backend = backend
        self._state: dict[str, Any] = {}
        self._history: list[dict] = []

    def record(self, resource_id: str, resource_type: str, config: dict[str, Any]) -> None:
        self._state[resource_id] = {
            "type": resource_type,
            "config": copy.deepcopy(config),
            "checksum": hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest(),
        }
        self._history.append({"action": "record", "resource_id": resource_id})

    def detect_drift(self, resource_id: str, live_config: dict[str, Any]) -> dict:
        if resource_id not in self._state:
            return {"status": "unknown", "resource_id": resource_id}
        stored = self._state[resource_id]
        live_checksum = hashlib.sha256(json.dumps(live_config, sort_keys=True).encode()).hexdigest()
        drifted = live_checksum != stored["checksum"]
        result = {
            "resource_id": resource_id,
            "drifted": drifted,
            "stored_checksum": stored["checksum"],
            "live_checksum": live_checksum,
        }
        if drifted:
            result["diff"] = {
                k: {"stored": stored["config"].get(k), "live": live_config.get(k)}
                for k in set(list(stored["config"].keys()) + list(live_config.keys()))
                if stored["config"].get(k) != live_config.get(k)
            }
        return result

    def remediate(self, resource_id: str) -> dict:
        if resource_id not in self._state:
            raise KeyError(f"Resource {resource_id} not in state")
        return {"action": "remediated", "resource_id": resource_id, "target": self._state[resource_id]["config"]}

    def get_all_resources(self) -> list[str]:
        return list(self._state.keys())

    def summary(self) -> dict:
        return {
            "backend": self.backend,
            "total_resources": len(self._state),
            "history_entries": len(self._history),
        }
