# S5.2-D.2 — If-Match 与 Outcome 语义闭合

**目标**：闭合 D.1 遗留的 T4 条件更新问题，明确 `APPLIED`、`NO_CHANGE`、`CONFLICT`、`REJECTED` 的可验证语义。  
**状态**：协议规范草案；未实现、未部署。  
**口径来源**：RFC 9110 条件请求语义；RFC 7644/9967 的 SCIM 操作与 SET 语义。

---

## 1. 规范选择

RFC 9110 的 If-Match 使用强比较，服务器必须在执行方法前评估条件；条件为假时不得执行请求方法，通常返回 412。  
规范也承认某些情况下状态看起来已经应用时可以返回 2xx，但该行为会引入多用户并发下的歧义。

本阶段作出如下规范选择：

```text
IF_MATCH_COMPARISON = STRONG
IF_MATCH_FALSE_RESULT = CONFLICT_412
SUCCESS_2XX_WHEN_PRECONDITION_FALSE = FORBIDDEN_IN_THIS_PROTOCOL
IF_MATCH_MUST_BE_IN_REQUEST_DIGEST = YES
```

理由：独立审计者需要确定性语义。若允许“条件为假但返回 2xx”，审计者无法仅凭 outcome 判断请求是否改变了目标状态，也无法稳定区分 `APPLIED`、`NO_CHANGE` 与 `CONFLICT`。

---

## 2. 请求字段

规范化请求扩展为：

```text
Q = {
  provider,
  method,
  resource,
  if_match,
  patch_body,
  patch_operation_order
}
```

请求摘要：

```text
d = H("SCIM-ACTION-v1" || Canon(Q))
```

要求：

1. `if_match` 必须进入 `d`；
2. `if_match` 缺省不能被静默忽略；
3. `If-Match: *` 若允许，必须以字面值进入 `d`；
4. Provider 必须把实际比较的 version/ETag 记录在 RequestRecord 中；
5. 弱 ETag 不能作为本协议的强条件更新凭证。

---

## 3. 四类 Outcome 定义

### 3.1 APPLIED

条件：

```text
VerifyApproval = 1
∧ If-Match true
∧ request schema valid
∧ Canon(state_after) != Canon(state_before)
∧ transaction committed
```

语义：

```text
资源发生可检测变化
version_after != version_before
生成 State-change SET
```

证据：

```text
ProviderSignedEvidence {
  outcome = APPLIED,
  request_ref,
  request_digest,
  txn,
  jti,
  version_before,
  version_after,
  result_commitment
}
```

`APPLIED` 是唯一可以自然对应状态变化 SET 的成功结果。

---

### 3.2 NO_CHANGE

条件：

```text
VerifyApproval = 1
∧ If-Match true
∧ request schema valid
∧ Canon(state_after) == Canon(state_before)
∧ transaction committed
```

语义：

```text
条件满足
请求合法
但没有可检测状态变化
不得生成 State-change SET
```

证据：

```text
ProviderSignedDecisionEvidence {
  outcome = NO_CHANGE,
  request_ref,
  request_digest,
  txn,
  jti,
  version_before,
  version_after = version_before,
  observed_state_commitment
}
```

HTTP 层可以返回 2xx，但审计语义不是“本次请求改变了状态”。  
它最多表示：Provider 在指定条件版本上确认目标状态已经满足请求。

---

### 3.3 CONFLICT

条件：

```text
If-Match false
∨ request_ref 已存在但 request_digest 不一致
∨ observed version 不满足强比较
```

语义：

```text
不得执行资源变更
不得生成 State-change SET
必须持久化 RequestRecord(outcome=CONFLICT)
```

响应：

```text
HTTP 412 Precondition Failed
```

证据：

```text
ProviderSignedDecisionEvidence {
  outcome = CONFLICT,
  reason_code = IF_MATCH_MISMATCH | REQUEST_DIGEST_MISMATCH,
  request_ref,
  request_digest,
  expected_version,
  observed_version,
  txn,
  jti
}
```

对审计者而言，`CONFLICT` 证明 Provider 看到了一个不匹配的条件或请求实例，不证明目标状态已改变。

---

### 3.4 REJECTED

条件：

```text
approval invalid
∨ issuer unauthorized
∨ expired/revoked
∨ policy denied
∨ schema invalid
∨ unsupported method/resource
```

语义：

```text
不得执行资源变更
不得生成 State-change SET
持久化 RequestRecord(outcome=REJECTED)
```

证据：

```text
ProviderSignedDecisionEvidence {
  outcome = REJECTED,
  reason_code = APPROVAL_INVALID | APPROVAL_REVOKED | POLICY_DENIED | SCHEMA_INVALID | ...,
  request_ref,
  request_digest,
  txn,
  jti,
  observed_version,
  timestamp
}
```

`REJECTED` 与 `CONFLICT` 分开：

- `CONFLICT` 表示请求实例/条件不匹配；
- `REJECTED` 表示授权、策略或格式层面的拒绝。

---

## 4. Outcome 判定表

| 条件 | 资源变化 | HTTP 口径 | Outcome | 是否 State-change SET |
|---|---:|---|---|---|
| 审批有效，If-Match true，状态变化 | YES | 2xx | APPLIED | YES |
| 审批有效，If-Match true，状态未变化 | NO | 2xx | NO_CHANGE | NO |
| If-Match false | NO | 412 | CONFLICT | NO |
| 同 request_ref 异 digest | NO | 412 | CONFLICT | NO |
| 审批无效/过期/撤销/策略拒绝 | NO | 4xx | REJECTED | NO |
| 事务提交前崩溃 | NO | 可重试 | 无终态 | NO |
| 提交后响应丢失 | 已按原结果确定 | 重试返回原结果 | 原终态 | 按原终态 |

---

## 5. 对 T4 的修正

D.1 的 T4 是“不同 request_ref、相同 PATCH Body”。本阶段进一步区分：

### 5.1 命令语义

```text
k1 和 k2 是两个不同请求实例
若审批均有效且条件均满足，可以执行两次
```

此时：

- 第一次可能 `APPLIED`；
- 第二次可能 `APPLIED`，也可能 `NO_CHANGE`；
- `NO_CHANGE` 不是拒绝，也不是冲突；
- 不能因为 Body 相同就判定为重放。

### 5.2 目标状态语义

若协议目标是“确保资源达到某目标状态”，则：

```text
已处于目标状态 -> NO_CHANGE 是正常终态
```

但这改变了被证明的命题：

```text
命令语义：这次具体请求被授权并执行
目标状态语义：Provider 观察到的状态满足目标
```

后者不能自动推出前者。

---

## 6. 对独立验证者的可见性

独立审计者应能验证：

```text
VerifyProviderSignature(E) = 1
∧ E.request_ref == A.request_ref
∧ E.request_digest == H("SCIM-ACTION-v1" || Canon(Q))
∧ E.outcome in {APPLIED, NO_CHANGE, CONFLICT, REJECTED}
```

但不同的 outcome 支持不同结论：

| Outcome | 可推出 | 不可推出 |
|---|---|---|
| APPLIED | 签名事件声称状态已变化 | 前后状态密码学证明 |
| NO_CHANGE | 目标状态已满足，且未发生可检测变化 | 本次请求造成了变化 |
| CONFLICT | 条件/实例不匹配 | 请求已执行 |
| REJECTED | 请求被拒绝 | Provider 状态已改变 |

---

## 7. 结论

```text
IF_MATCH_SEMANTICS = DEFINED
OUTCOME_SEMANTICS = DEFINED
STATE_CHANGE_SET_LIMITED_TO_APPLIED = YES
DECISION_EVIDENCE_REQUIRED_FOR_NON_APPLIED = YES
SUCCESS_2XX_ON_FALSE_IF_MATCH = FORBIDDEN
IMPLEMENTED = NO
DEPLOYED = NO
```

本阶段没有实现或验证 Provider 行为，只完成协议语义的可测定义。
