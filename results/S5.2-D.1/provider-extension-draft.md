# S5.2-D.1 — 最小 Provider 扩展规范草案

**状态**：草案；非标准、未实现、未测试。  
**目标**：为 P1–P3 提供最小可独立验证的 Provider 证据，不把范围扩展到通用 IAM 状态证明。

---

## 1. 扩展字段

Provider 签发的 SET 在顶层或约定扩展命名空间中新增：

| 字段 | 必需性 | 含义 | 约束 |
|---|---|---|---|
| `request_ref` | REQUIRED（C 方案） | 客户端请求实例引用 | 直接使用 Idempotency-Key \(k\)，256-bit 随机值；不同审批必须不同 |
| `request_digest` | REQUIRED（C 方案） | 规范化请求承诺 | `sha256:hex`，计算 `H("SCIM-ACTION-v1" || Canon(Q))` |
| `outcome` | REQUIRED（C 方案） | Provider 处理结果语义 | `APPLIED / NO_CHANGE / REJECTED` |
| `txn` | REQUIRED（RFC 9967 异步） | Provider 事务标识 | 沿用 RFC 9967，不替换为 request_ref |
| `jti` | REQUIRED（RFC 8417） | SET token 标识 | 沿用 RFC 8417，不替换为 request_ref |
| `version` | REQUIRED（RFC 9967） | 结果资源 ETag | 不得解释为前后状态 Merkle Root |

可选增强字段，仅用于独立状态关系证明：

| 字段 | 含义 |
|---|---|
| `old_version` / `new_version` | 变更前/后资源 ETag |
| `state_before_commitment` | Provider 认证的成员集合前状态承诺 |
| `state_after_commitment` | Provider 认证的成员集合后状态承诺 |
| `delta_commitment` | Provider 认证的成员集合变化承诺 |

---

## 2. Canon(Q) 定义

```text
Q = {
  provider: normalized issuer/base URI,
  method: uppercase HTTP method,
  resource: normalized SCIM resource path,
  if_match: exact If-Match header value,
  patch_body: canonicalized SCIM PatchOp JSON
}
```

规范：

1. JSON 采用 RFC 8785 JCS 或等价确定性序列化；
2. `PatchBody.Operations` 数组顺序必须保留；
3. 方法大小写归一化，但资源标识与 If-Match 值按原语义精确处理；
4. 域分离字符串固定为 `"SCIM-ACTION-v1"`；
5. 摘要算法与编码必须写入 SET 扩展规范，避免跨版本歧义。

---

## 3. Provider 处理不变量

### REQ-1 原子持久化

Provider 必须在同一持久化事务中记录：

```text
(request_ref, request_digest, txn, jti, outcome, result, version)
```

并保证：

- 状态变更已提交后才签发成功 SET；
- 若事务崩溃回滚，不签发成功 SET；
- 若 SET 签发后响应丢失，可通过 request_ref/txn 查询原结果。

### REQ-2 同 Key 同请求重试

同 `request_ref`、同 `request_digest` 的重试返回原事务结果，不启动新事务。

### REQ-3 同 Key 异请求拒绝

同 `request_ref`、不同 `request_digest` 必须拒绝，建议 HTTP `422`。这是本阶段 B/C 的强化要求；draft-09 的 fingerprint 本身只是 `MAY compute`。

### REQ-4 不同 Key 同请求分别处理

不同 `request_ref` 即使 `request_digest` 相同，也分别处理。第二个请求可能得到 `NO_CHANGE`。

### REQ-5 outcome 由成员集合实际变化决定

```text
APPLIED    = 请求接受且成员集合实际变化
NO_CHANGE  = 请求接受但成员集合未变化
REJECTED   = 请求未接受
```

不能把 HTTP `200/204` 直接映射为 `APPLIED`。

### REQ-6 字段签名完整性

`request_ref/request_digest/outcome/txn/jti/version` 必须在 Provider 签名覆盖范围内。若作为 JWT/SET claim，不得放在未签名 unprotected header 中。

### REQ-7 replay 语义外部化

Provider 签名事件只能证明“某请求实例收到某结果”。验证方若要保证同一事件不被多次消费，必须维护：

```text
Consumed[jti] / Consumed[txn] / Consumed[request_ref]
```

或共享 nullifier / ledger。

### REQ-8 状态增强可选

若要求证明成员集合前后关系，Provider 必须额外认证前后状态承诺。ETag、version、`prov:patch:full` 的 PATCH 命令都不等价于状态承诺。

---

## 4. 审计者验证算法

非隐私版：

```text
VerifyProviderSignature(E)
∧ E.request_ref == Approval.request_ref
∧ E.request_digest == Approval.request_digest
∧ Approval.policy_valid == 1
∧ E.outcome != REJECTED
∧ ReplayLedger[E.jti, E.txn, E.request_ref] == fresh
```

隐私版 P4 另需：

```text
ZKProve{
  E: signed provider event,
  A: approval,
  hidden: member_id, group_id, full PatchBody
}:
  VerifyProviderSignature(E)
  ∧ E.request_ref == A.request_ref
  ∧ E.request_digest == A.request_digest
  ∧ A.policy_valid == 1
  ∧ outcome predicate
```

隐私版不得公开成员 ID、Group ID 与完整 PatchBody；但必须公开足够的验证键、版本/replay 材料与证明承诺。

---

## 5. 错误语义

| 情况 | Provider 行为 |
|---|---|
| 缺 Idempotency-Key / request_ref | 按强化策略拒绝或要求文档化行为 |
| 同 Key 异 digest | 422 |
| 原事务处理中重试 | 409 |
| 同 Key 同 digest 已完成 | 返回原事务结果 |
| 同 Key 同 digest 但 outcome=NO_CHANGE | 返回 NO_CHANGE，不伪造 APPLIED |
| SET 重放给同一验证者 | 验证方 replay ledger 拒绝 |
| 状态签名声明与真实状态不一致 | 属于 Provider 可信边界问题，不是本扩展单独解决 |

---

## 6. 最小性边界

该扩展只解决：

```text
审批实例归属 + 请求完整性 + 重放检测 + 恢复
```

不解决：

```text
成员集合真实前后状态
Provider 作恶
策略真实性
可见 sink 内容泄露
通用 IAM 状态证明
```

---

## 7. 阶段判定

```text
PROVIDER_EXTENSION_DEFINED = YES
PROVIDER_EXTENSION_NOVELTY = ENGINEERING_EVIDENCE_BINDING
STATE_PROOF_REQUIRES_MORE = YES
IMPLEMENTED = NO
BENCHMARKED = NO
PAPER_GO = NO
```
