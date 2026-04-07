# Red Cell Partners Cloud Infrastructure POC

## Overview

This POC demonstrates cloud infrastructure engineering capabilities aligned with the Red Cell Partners / DEFCON AI role requirements. It showcases:

- Modular Terraform-style infrastructure-as-code patterns (simulated in Python)
- AWS resource provisioning and lifecycle management (VPCs, EKS, EC2, IAM, security groups)
- Security hardening automation (CIS Benchmark baselines, DISA STIG compliance checks)
- CloudTrail / GuardDuty / Security Hub monitoring and alerting simulation
- Policy-as-code guardrails and automated drift detection
- DevSecOps CI/CD integration patterns

## Architecture

```
redcellpartners-cloud-infra-poc/
├── infrastructure.py     # IaC engine: modular resource provisioning (VPC, EC2, EKS, IAM)
├── security_ops.py       # Security hardening, compliance checks, GuardDuty simulation
├── requirements.txt      # Dependencies
├── .gitignore
└── tests/
    └── test_cloud_infra.py   # 15+ passing tests
```

## Key Components

### infrastructure.py
- `TerraformModule` — represents a reusable IaC module with state management
- `VPCProvisioner` — VPC, subnets, security groups, NACLs provisioning simulation
- `EKSCluster` — EKS cluster lifecycle management with node group configuration
- `IAMPolicyEngine` — least-privilege IAM policy generation and validation
- `InfraStateManager` — remote state management with drift detection

### security_ops.py
- `CISBenchmarkChecker` — applies CIS Benchmark hardening checks for Linux/AMI configurations
- `GuardDutySimulator` — threat detection event generation and alert routing
- `SecurityHubAggregator` — compliance score calculation across NIST/SOC2/CMMC frameworks
- `SecretRotator` — KMS-backed secrets rotation automation
- `ComplianceReporter` — audit evidence artifact generation

## Running Tests

```bash
pip install -r requirements.txt
python -m pytest tests/ -v -p no:asyncio
```

## Technologies Demonstrated

AWS · Azure concepts · Terraform (IaC patterns) · EKS/ECS · VPC · IAM · KMS
CIS Benchmarks · GuardDuty · Security Hub · CloudTrail · NIST 800-171 · SOC 2
Python automation · DevSecOps · Policy-as-code · Drift detection
