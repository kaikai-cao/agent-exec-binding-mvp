# S5.2-D.2 — REJECTED 证据方案比较

**目标**：比较 `REJECTED`、`CONFLICT`、`NO_CHANGE` 非成功结果的证据方案，并选择最小可测规范。  
**状态**：规范草案；未实现、未部署。  
**关键边界**：拒绝证据不是状态变化证据；Provider 签名拒绝证据证明的是 Provider 对某请求实例作出某决定的签名声明，不自动证明 Provider 代码正确，也不自动证明审批合法。

---

## 1. 待比较方案

| 方案 | 定义 | 独立可验证 | 欺骗者顾虑 |
|---|---|---|---|
| R0 | 仅 HTTP 4xx 响应 | NO | 客户端可伪造响应文本 |
| R1 | Gateway / Journal 本地记录拒绝 | NO | 审计者必须信任 Journal |
| R2 | Provider 签名 Decision Evidence | PARTIAL / YES（信任 Provider 签名时） | 恶意 Provider 仍可签署虚假“未执行”声明 |
| R3 | R2 + 当前版本/状态承诺 | PARTIAL / YES | 证明观察到的条件状态，不证明 Provider 代码正确 |
| R4 | R2/R3 +透明日志包含证明 | PARTIAL | 证明日志存在与顺序，不证明记录内容真实 |
| R5 | TEE / 可验证执行环境内生成拒绝证据 | CONDITIONAL | 需要远程证明与应用级语义绑定，未实现未测量 |

本阶段选择：

```text
MINIMUM_REJECTION_EVIDENCE = R2
CONFLICT_EVIDENCE_OPTIONAL_ENHANCEMENT = R3
R4 = OUT_OF_SCOPE
R5 = DIAGNOSTIC_DIRECTION_ONLY
```

---

## 2. 推荐最小证据对象

```text
DecisionEvidence = {
  evidence_type: "PROVIDER_DECISION",
  provider,
  request_ref,
  request_digest,
  outcome,
  reason_code,
  observed_version,
  expected_version,
  version_before,
  version_after,
  txn,
  jti,
  decided_at,
  signer_key_id,
  signature
}
```

对 `REJECTED`，必须满足：

```text
outcome == REJECTED
reason_code in REJECTION_REASON_CODES
version_before == version_after
no State-change SET generated
RequestRecord persisted
```

---

## 3. 标准 reason_code

最小枚举：

```text
APPROVAL_INVALID
APPROVAL_SIGNATURE_INVALID
APPROVAL_EXPIRED
APPROVAL_REVOKED
APPROVAL_POLICY_VERSION_STALE
ISSUER_UNAUTHORIZED
AGENT_MISMATCH
PROVIDER_MISMATCH
TARGET_MISMATCH
OPERATION_MISMATCH
REQUEST_DIGEST_MISMATCH
IF_MATCH_MISMATCH
SCHEMA_INVALID
METHOD_UNSUPPORTED
RESOURCE_UNSUPPORTED
RATE_LIMITED
INTERNAL_ERROR
```

其中：

- `REQUEST_DIGEST_MISMATCH` 和 `IF_MATCH_MISMATCH` 更适合映射到 `CONFLICT`；
- `APPROVAL_*`、`ISSUER_UNAUTHORIZED`、`AGENT_MISMATCH`、`PROVIDER_MISMATCH`、`TARGET_MISMATCH`、`OPERATION_MISMATCH`、`SCHEMA_INVALID` 映射到 `REJECTED`；
- `INTERNAL_ERROR` 不应当被当作业务拒绝，除非协议明确把失败终态纳入审计。

---

## 4. 每类方案的结论

### R0 — HTTP 响应

不可接受。  
响应文本没有签名，也不绑定 Provider 身份、请求摘要或事务实例。独立审计者无法与审批实例关联。

### R1 — Gateway/Journal 记录

对内部运维有用，但不能作为独立证据。  
D.1 已经确认：不信任 Journal 的第三方无法仅凭本地记录验证请求实例归属。

### R2 — Provider 签名 Decision Evidence

作为最小规范可接受。  
它提供：

```text
某 Provider 对 request_ref=request_digest 对应关系作出 outcome=REJECTED 的签名声明
```

配合 Approval 验证：

```text
VerifyApproval(A, ctx) = 1
∧ VerifyProviderSignature(E) = 1
∧ E.request_ref == A.request_ref
∧ E.request_digest == A.request_digest
```

可以非隐私地证明：

```text
这份审批对应的请求实例被 Provider 报告为拒绝
```

不能推出：

```text
Provider 内部代码真的按声明路径执行
审批身份属性在世界范围内保密
```

### R3 — R2 + 当前版本/状态承诺

对 `CONFLICT` 特别有价值。  
若声明 `IF_MATCH_MISMATCH`，证据应包含：

```text
expected_version
observed_version
observed_state_commitment
```

这允许审计者检查条件为何不满足，但仍不证明状态承诺与实际状态之间的密码学关系，除非额外定义 state opening 或状态证明。

### R4 — 透明日志包含证明

可以增加“证据何时被记录、是否被篡改”的保证。  
但日志包含性不等于记录内容真实；且本阶段未定义日志部署、写入门槛和隐私泄露，保持 OUT_OF_SCOPE。

### R5 — TEE / 可验证执行

理论上可缩小恶意 Provider 自由签发虚假拒绝证据的空间，但 B.1.1 已经表明远程证明只证明代码/平台/TCB，不自动证明应用级语义。  
本阶段只记为诊断方向，不写入规范承诺。

---

## 5. 隐私版本边界

非隐私版可以直接公开：

```text
request_ref, request_digest, reason_code, version, timestamp
```

隐私版至少要隐藏：

```text
target_member, target_group, operation details, issuer identity
```

可选方案：

```text
公开 commitment，ZK 证明 request_ref/digest/approval 字段一致
```

但 D.1 的 P4 仍是：

```text
P4_FEASIBILITY = PLAUSIBLE
ZK_INCREMENTAL_VALUE = UNPROVEN
```

本阶段不把隐私版标记为 DEFINED。

---

## 6. 结论

```text
REJECTION_EVIDENCE = DEFINED
MINIMUM_SCHEME = R2_PROVIDER_SIGNED_DECISION_EVIDENCE
CONFLICT_ENHANCEMENT = R3_OBSERVED_VERSION_OR_STATE_COMMITMENT
R4 = OUT_OF_SCOPE
R5 = DIAGNOSTIC_DIRECTION_ONLY
PRIVACY_VERSION = UNRESOLVED
IMPLEMENTED = NO
DEPLOYED = NO
```

最小规范选择 R2：Provider 对拒绝/冲突/无变化结果签发 Decision Evidence。  
该证据不能冒充 State-change SET，也不能单独证明真实执行或密码学状态变化。
