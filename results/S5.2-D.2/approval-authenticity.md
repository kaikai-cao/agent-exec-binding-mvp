# S5.2-D.2 — Approval Authenticity 补全

**目标**：补全 D.1 中缺失的审批真实性、有效性、撤销与版本验证关系。  
**状态**：规范草案；未实现、未部署。

---

## 1. Approval 数据模型

```text
Approval = {
  approval_id,
  issuer,
  agent_id,
  provider,
  target_member,
  target_group,
  operation,
  request_ref,
  request_digest,
  policy_version,
  nonce,
  issued_at,
  expires_at,
  status
}
```

该模型是待验证数据模型，不假定所有字段必须对外部审计者公开。隐私版本中可对 `target_member`、`target_group`、`operation` 使用隐藏承诺，并在证明中断言相等关系。

---

## 2. 字段职责

| 字段 | 职责 | 能否复用 | 说明 |
|---|---|---|---|
| `approval_nonce` | 审批实例及一次性授权语义 | 不应与 request_ref 直接等同 | 标识“这次批准”，防止旧批准跨请求复用 |
| `request_ref` | Provider 请求实例 | 可复用 Idempotency-Key | 标识“这次请求”，用于签名 SET 与重试 |
| `Idempotency-Key` | 请求重试和重复处理控制 | 可作为 request_ref | 仅表达同请求重试，不表达审批批准事实 |
| `request_digest` | 请求语义承诺 | 不复用 | 绑定 Provider、method、resource、If-Match、PatchBody |
| `approval_id` | 审批记录标识 | 可与 nonce 不同 | 用于策略/审计记录定位 |
| `status` | ACTIVE / CONSUMED / REVOKED / EXPIRED / DENIED | 必需 | 由审批服务维护 |

结论：

```text
approval_nonce ≠ request_ref ≠ Idempotency-Key
```

若工程上令 `request_ref = Idempotency-Key`，必须明确：它表达的是“客户端请求实例”，不是“审批实例”；审批实例仍由 `approval_nonce` 标识。

---

## 3. VerifyApproval 定义

\[
VerifyApproval(A, ctx, t_{now}) = 1
\]

当且仅当：

```text
1. VerifyIssuerSignature(A) = 1
2. IssuerAuthorized(issuer, provider, operation, policy_version) = 1
3. A.agent_id == ctx.agent_id
4. A.provider == ctx.provider
5. A.target_member == ctx.target_member
6. A.target_group == ctx.target_group
7. A.operation == ctx.operation
8. A.request_digest == H("SCIM-ACTION-v1" || Canon(Q))
9. A.nonce fresh and not consumed
10. A.policy_version == current policy version for (provider, group, operation)
11. A.issued_at <= t_now < A.expires_at
12. A.status == ACTIVE
13. RevocationRoot(provider, group) == A.revocation_root
14. A.request_ref bound to request instance in signed Provider evidence
```

### 3.1 签发者权限

签发者可以是：

- 管理员策略服务；
- 组织批准服务；
- 上游委托链中的授权主体。

无论哪种，`IssuerAuthorized` 都必须基于：

```text
issuer identity/authenticity
+ delegation chain or policy statement
+ resource scope
+ operation scope
+ policy_version
```

不能只因 Approval 有合法签名就认定其有权批准目标操作。

### 3.2 request_digest 覆盖范围

`Canon(Q)` 必须覆盖所有影响 SCIM 处理语义的字段：

```text
provider
HTTP method
resource path
If-Match header
PatchBody
Patch Operations 数组顺序
```

只覆盖 PATCH Body 不足以防止：

- 替换 Provider；
- 替换 Group；
- 替换 HTTP 方法；
- 删除/替换 If-Match；
- 重排 Operations 数组导致语义变化。

---

## 4. 威胁模型

对手能力：

- 获得一份合法 Approval；
- 修改请求目标 Provider / Group / Member；
- 替换 PATCH Body 或操作顺序；
- 在过期后重放 Approval；
- 在策略版本变化后继续使用旧 Approval；
- 在撤销后继续使用旧 Approval；
- 尝试把 A1 的 request_ref 替换到 A2。

对手不能：

- 伪造 Approval issuer 签名；
- 修改 Provider 签名密钥；
- 修改策略服务的撤销根（除非单独假设失陷）。

---

## 5. 五个失败场景

### F1 目标 Group 替换

```text
Approval approves AddMember(p, g1)
Request executes AddMember(p, g2)
```

若 `target_group` 未进入 VerifyApproval 或 request_digest，验证误通过。

### F2 Provider 替换

```text
Approval for provider P1
Request sent to provider P2
```

若 `provider` 不在 approval 和 digest 中，合法审批可跨 Provider 使用。

### F3 旧策略版本复用

```text
Approval issued under policy_v=1
policy_v changes to 2
Approval replayed
```

若没有 `policy_version == current`，旧批准仍可通过。

### F4 审批撤销后使用

```text
Approval ACTIVE at t0
REVOKED at t1
Used at t2 > t1
```

若没有执行时 status/撤销根检查，旧批准仍被接受。

### F5 nonce 与 request_ref 混用

```text
A1.nonce = k1
A1.request_ref = k1
Approval reused for A2 with same content but different authorization intent
```

若 nonce 与 request_ref 被视为同一字段，会把“审批实例”和“请求实例”混为一谈。必须分别记录，即使底层值可相同。

### F6 请求内容替换

```text
Approval digest covers PatchBody only
Request changes If-Match from v1 to absent
```

若 digest 不覆盖 If-Match，条件更新语义被绕过。

---

## 6. 与 Provider 签名的接口

Provider 签名 SET 只证明：

```text
某 request_ref 对应某请求摘要和处理结果
```

Approval 签名证明：

```text
某审批实例授权某请求实例
```

完整绑定需同时验证：

```text
VerifyApproval(A, ctx)=1
∧ VerifyProviderSignature(E)=1
∧ E.request_ref == A.request_ref
∧ E.request_digest == A.request_digest
```

不能把 Provider 签名声明等同于审批真实性。

---

## 7. 判定

```text
APPROVAL_AUTHENTICITY = DEFINED
IMPLEMENTED = NO
DEPLOYED = NO
PRIVACY_VERSION = UNRESOLVED
```

定义完整，但隐私版本中哪些字段公开、哪些承诺、哪些进入 ZK 证明，仍需在后续独立阶段确定。
