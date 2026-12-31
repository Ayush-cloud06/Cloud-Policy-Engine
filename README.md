# Cloud Policy Engine

[![Policy CI](https://github.com/Ayush-cloud06/Cloud-Policy-Engine/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ayush-cloud06/Cloud-Policy-Engine/actions/workflows/ci.yml)

A tested OPA/Rego policy library for AWS. It judges **Terraform plans** before anything is deployed and **runtime inventory snapshots** of a live account, maps every finding to a control with an **ISO/IEC 27001:2022 Annex A** reference, and returns one fail-closed decision: **pass**, **warn** (a person reviews) or **fail**.

## 1. What it shows

| | |
|---|---|
| Plan-time rules | 23 rules across EC2 and security groups, S3, IAM and VPC |
| Runtime rules | 5 rules for an inventory snapshot (S3, EC2, IAM users) |
| Rego unit tests | 81, with at least 95% coverage enforced in CI |
| Python tests | evaluator, metadata consistency, toolchain pins |
| Regression fixtures | an insecure plan that **must fail** with 24 named findings, and a secure plan that **must pass** with none |

The insecure fixture is the point: a policy set that has never been shown to catch anything proves nothing. CI plans both fixtures with mock credentials on every pull request and compares the complete list of active rule IDs and resource addresses. Missing, duplicate and unexpected findings all fail CI.

## 2. How it works

```mermaid
flowchart LR
    TF["terraform plan<br/>show -json"] --> IN[("input JSON")]
    INV["runtime inventory<br/>(buckets, instances, users)"] --> IN
    IN --> R["rule packages<br/>terraform.aws.ec2 / s3 / iam / vpc<br/>runtime.aws"]
    R --> M["main.rego"]
    C[("metadata/controls.yaml<br/>severity, ISO 27001 refs")] --> M
    X[("exceptions/exceptions.yaml<br/>reason, owner, expiry")] --> M
    M --> D{"decision"}
    D -->|"any HIGH"| F["fail"]
    D -->|"any MEDIUM"| W["warn"]
    D -->|"LOW or none"| P["pass"]
    M --> E["evaluate.py<br/>report.json, report.md,<br/>manifest.json with SHA-256"]
```

- **Rules only find things.** Each rule returns `{id, resource, message}`. Severity is not decided in the rule.
- **The control decides the severity.** `main.rego` looks the rule ID up in [`metadata/controls.yaml`](metadata/controls.yaml). A rule ID with no entry, or an invalid severity, counts as MEDIUM, so a person still sees it.
- **Exceptions are reviewed, owned and temporary.** An entry in [`exceptions/exceptions.yaml`](exceptions/exceptions.yaml) needs a rule ID, a resource, a reason, an owner and an expiry date. An incomplete entry is itself a deny. An expired entry stops matching, so the finding counts again. Excepted findings still appear in the report.
- **Resources are linked through plan references.** For a new bucket, `bucket = aws_s3_bucket.data.id` is unknown until apply. The library reads the plan's `configuration` block to see which bucket a public access block, encryption, versioning or logging resource belongs to, in the root module and in child modules.

### Trace a finding from plan to report

The [insecure fixture](fixtures/terraform/insecure/main.tf) creates two VPCs in a plan. Only `aws_vpc.main[0]` has a flow log. Terraform lists both the exact reference and the shared block `aws_vpc.main` as dependencies. The [linker](policy/lib/terraform.rego) gives known values priority. When the ID is unknown, it requires an unambiguous reference in the same module instance.

| Plan address | Expected result for `VPC_FLOW_LOGS_MISSING` |
|---|---|
| `aws_vpc.main[0]` | No finding. The log names this instance. |
| `aws_vpc.main[1]` | MEDIUM · ISO 27001 A.8.15 and A.8.16. Add a flow log for this instance. |

Run `bash scripts/regression.sh` and inspect `output/insecure/report.md`, or download `policy-evidence` from the [CI run](https://github.com/Ayush-cloud06/Cloud-Policy-Engine/actions/workflows/ci.yml). The [expected rows](fixtures/terraform/insecure/expected-findings.txt) capture this distinction. The [unit tests](tests/terraform/links_test.rego) also cover a bucket selected by a string key, indexed modules and ambiguous targets. These checks evaluate plans with mock credentials. They do not verify log delivery.

## 3. Rules

| Rule | Severity | ISO 27001:2022 | What it catches |
|---|---|---|---|
| `EC2_SG_ADMIN_PORT_PUBLIC` | HIGH | A.8.20, A.8.21 | 22 or 3389 open to `0.0.0.0/0` or `::/0`, including port ranges and all-protocol rules, in all three security group rule styles |
| `EC2_SG_HTTP_PUBLIC` | MEDIUM | A.8.20, A.8.24 | Port 80 open to the internet |
| `EC2_IMDSV2_NOT_REQUIRED` | HIGH | A.8.9, A.5.17 | Instances and launch templates without `http_tokens = "required"` |
| `EC2_ROOT_VOLUME_UNENCRYPTED` | HIGH | A.8.24 | Unencrypted root volume, unless the plan enables EBS default encryption |
| `EC2_REQUIRED_TAGS_MISSING` | LOW | A.5.9 | Missing `Environment`, `Owner`, `CostCenter` (provider `default_tags` count; list overridable) |
| `EC2_PROD_UNDERSIZED` | LOW | A.8.6 | nano/micro burstable sizes in production |
| `EC2_PROD_SPOT` | MEDIUM | A.8.14, A.8.6 | Spot capacity in production |
| `S3_PUBLIC_ACL` | HIGH | A.8.3, A.8.12 | Public canned ACLs and grants to AllUsers / AuthenticatedUsers |
| `S3_PUBLIC_ACCESS_BLOCK_MISSING` | HIGH | A.8.3, A.8.12 | No full public access block on the bucket or the account |
| `S3_SSE_NOT_DECLARED` | MEDIUM | A.8.24 | No encryption configuration in code (AWS's SSE-S3 default exists, but the key choice should be reviewable) |
| `S3_VERSIONING_DISABLED` | LOW | A.8.13 | Versioning missing or suspended |
| `S3_ACCESS_LOGGING_MISSING` | LOW | A.8.15 | No server access logging |
| `IAM_POLICY_FULL_ADMIN` | HIGH | A.8.2, A.5.15 | `"*"` actions on `"*"` resources |
| `IAM_POLICY_SERVICE_WILDCARD` | MEDIUM | A.5.15, A.5.18 | `service:*` on all resources |
| `IAM_INLINE_POLICY` | MEDIUM | A.5.18 | Role, user or group inline policies |
| `IAM_USER_DEFINED` | MEDIUM | A.5.16, A.8.5 | IAM users instead of federated roles |
| `IAM_USER_ACCESS_KEY` | HIGH | A.5.17, A.8.5 | Access keys created by Terraform (the secret lands in state) |
| `IAM_ROLE_TRUSTS_ANY_PRINCIPAL` | HIGH | A.5.15, A.8.2 | Trust policy with a `"*"` principal and no condition |
| `VPC_FLOW_LOGS_MISSING` | MEDIUM | A.8.15, A.8.16 | VPC without a flow log |
| `VPC_DEFAULT_VPC_MANAGED` | LOW | A.8.22 | Default VPC brought into use |
| `VPC_DEFAULT_SG_ALLOWS_TRAFFIC` | MEDIUM | A.8.20, A.8.22 | Default security group with rules |
| `VPC_NACL_ADMIN_PORT_PUBLIC` | MEDIUM | A.8.20 | NACL allowing 22 or 3389 from the internet |
| `VPC_SUBNET_AUTO_PUBLIC_IP` | LOW | A.8.20, A.8.22 | `map_public_ip_on_launch = true` |
| `RT_S3_PUBLIC_ACCESS_BLOCK` | HIGH | A.8.3, A.8.12 | Runtime: bucket without a full public access block |
| `RT_S3_PUBLIC_ACL` | HIGH | A.8.3, A.8.12 | Runtime: public ACL grant |
| `RT_EC2_IMDSV2_NOT_REQUIRED` | HIGH | A.8.9, A.5.17 | Runtime: instance accepts IMDSv1 |
| `RT_IAM_CONSOLE_WITHOUT_MFA` | HIGH | A.8.5 | Runtime: console password without MFA |
| `RT_IAM_ACCESS_KEY_OLD` | MEDIUM | A.5.17 | Runtime: active key older than 90 days |

The rationale and remediation for each rule are in [`metadata/controls.yaml`](metadata/controls.yaml). A test checks that every rule ID has an entry, that every entry is used, and that every reference is a real Annex A control.

## 4. Capability status

- **Implemented** = runs in CI, and a test or fixture shows it doing the real thing.
- **Planned** = designed or written down only.

| Capability | Status | Evidence |
|---|---|---|
| Plan-time rules for EC2, S3, IAM, VPC, root and child modules | ✅ Implemented | `policy/terraform/aws/`, `tests/terraform/` |
| Reference-based linking of S3 child resources and flow logs | ✅ Implemented | `lib/terraform.rego` `links`, `test_link_through_configuration_reference` |
| Runtime inventory rules | ✅ Implemented against fixture data | `policy/runtime/aws/`, `fixtures/runtime/inventory.json` |
| Severity from control metadata, fail closed on unmapped rules | ✅ Implemented | `main.rego`, `test_unmapped_rule_counts_as_medium` |
| Exceptions with reason, owner and expiry; expired and invalid entries surfaced | ✅ Implemented | `exceptions.yaml`, `tests/main_test.rego` |
| Evaluator with exit codes and fail-closed input handling | ✅ Implemented | `scripts/evaluate.py`, `tests/test_evaluate.py` |
| Report and manifest with SHA-256 of input, policies, metadata and outputs | ✅ Implemented (integrity between steps, not tamper-proof: the hashes travel with the files) | `manifest.json` in the CI artifact |
| Regression fixtures: insecure must fail with named findings, secure must pass | ✅ Implemented | `scripts/regression.sh`, `fixtures/terraform/` |
| Pinned OPA (checksum) and actions (commit SHA), checked by a test | ✅ Implemented | `toolchain.versions`, `tests/test_toolchain.py` |
| conftest compatibility (`deny` / `warn` in package `main`) | ✅ Works, checked locally with conftest 0.58.0; not run in CI | `main.rego` |
| Runtime inventory collector | 📐 Planned: today the inventory JSON is written by hand or by another tool; [cloud-security-compliance-automation](https://github.com/Ayush-cloud06/cloud-security-compliance-automation) is the natural source | — |
| Policies for RDS, KMS, CloudTrail, EKS | 📐 Planned | — |

**Not claimed:** SOC 2 or CIS benchmark mappings, continuous monitoring, auto-remediation, deployment of anything.

## 5. Run it locally

Needs OPA 1.23.3, Python 3.11+, and for the fixtures Terraform 1.17.3 and `jq`.

```bash
opa test policy tests metadata exceptions --coverage --threshold 95
pip install -r requirements-dev.txt && OPA=$(command -v opa) pytest -q
bash scripts/regression.sh
```

Check your own plan:

```bash
terraform plan -out=tfplan && terraform show -json tfplan > plan.json
python3 scripts/evaluate.py plan.json --out output/
# or, if you already use conftest:
conftest test --policy policy --data metadata --data exceptions plan.json
```

Another repository can keep its own reviewed exceptions and pass them with `--exceptions path/to/dir`; the sample file here is then ignored, and the manifest records the external file's hash. [aws-automated-remediation-guardrails](https://github.com/Ayush-cloud06/aws-automated-remediation-guardrails) consumes this library that way, pinned to a commit.

`evaluate.py` exits `0` pass, `1` fail, `2` warn, `3` tool or input error, so a pipeline can stop on anything but `0`, or send `2` to a manual approval step.

## 6. Known limitations

- A policy document that references a resource created in the same apply (for example a bucket ARN from `aws_s3_bucket.x.arn`) is unknown at plan time and absent from `planned_values`. The IAM rules cannot judge it; a scanner that reads source (Checkov, tfsec) or the runtime rules should cover the same control.
- Configuration references describe dependencies. Dynamic keys such as `each.key` and conditionals with multiple targets may leave the instance unresolved. The corresponding finding stays active when no other evidence establishes coverage. Check the resolved plan or runtime configuration before accepting an exception.
- `S3_SSE_NOT_DECLARED` asks for an explicit configuration. It does not claim the bucket is unencrypted, because AWS encrypts new objects with SSE-S3 by default.
- The runtime rules trust their input. They do not collect it.
- Exception matching is by rule ID and exact resource address; one entry never covers a whole module.

## 7. Repository map

| Path | What it is |
|---|---|
| [`policy/lib/`](policy/lib/) | Plan walking, reference linking, IAM statement helpers |
| [`policy/terraform/aws/`](policy/terraform/aws/) | Plan-time rules |
| [`policy/runtime/aws/`](policy/runtime/aws/) | Runtime inventory rules |
| [`policy/main.rego`](policy/main.rego) | Severity, exceptions, decision, report, conftest interface |
| [`metadata/controls.yaml`](metadata/controls.yaml) | One entry per rule: severity, rationale, ISO 27001 references, remediation |
| [`exceptions/exceptions.yaml`](exceptions/exceptions.yaml) | Reviewed exceptions |
| [`fixtures/`](fixtures/) | Insecure and secure Terraform, sample runtime inventory |
| [`scripts/`](scripts/) | `evaluate.py` and `regression.sh` |
| [`tests/`](tests/) | Rego unit tests and Python tests |

## History

The first version (January 2026) was a set of standalone deny rules evaluated by hand with `opa eval`. Several of them never fired because of typos in resource types and attribute paths, and none had tests. This version keeps the same purpose and rule areas, fixes those rules, and adds tests, metadata, exceptions and the regression fixtures.

## About

Built by [Ayush Kumar Yadav](https://github.com/Ayush-cloud06) ([ayushcloud.dev](https://www.ayushcloud.dev/)). I design the controls, write the requirements and tests, and review every change; AI coding agents help with the implementation. More in [How I build](https://github.com/Ayush-cloud06#how-i-build).

Related: [Cloud Security & Compliance Automation](https://github.com/Ayush-cloud06/cloud-security-compliance-automation) (at runtime) · [AWS Automated Remediation Guardrails](https://github.com/Ayush-cloud06/aws-automated-remediation-guardrails) (after a finding) · [Ayka compliance gate](https://github.com/Ayush-cloud06/Ayka-Secure-Technologies-GmbH) · [Cloud Platform Control Plane](https://github.com/Ayush-cloud06/cloud-platform-control-plane)

## License

[Apache 2.0](LICENSE)
