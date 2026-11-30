# S5.2-D.1 — 固定场景与形式模型

**阶段**：S5.2-D.1 Formalize Approval–Effect Instance Binding  
**基线**：`4d82ce9c48df64720b2d11d4200016c2bc621c18`（S5.1）  
**分支**：`s5-2-d1-formalize-approval-effect-instance-binding`  
**性质**：纯研究审查；不写电路、不改生产代码、不创建实现分支。

---

## 1. 固定场景

存在两份独立审批 \(A_1,A_2\)：

- 允许 Agent 对同一个 SCIM Group 执行完全相同的成员添加操作；
- 审批内容相同；
- 审批 nonce 与请求引用不同：\(k_1\neq k_2\)。

规范化请求：

\[
Q=(Provider, Method, Resource, IfMatch, PatchBody)
\]

请求承诺：

\[
d=H(\text{"SCIM-ACTION-v1"}\parallel Canon(Q))
\]

Gateway 在发送前持久化：

\[
Journal[k]=(Approval,d,INTENT)
\]

Provider 处理成功后签发 SET 事件 \(E\)。

---

## 2. 对象定义

### 2.1 审批对象

\[
A_i=(content_i, nonce_i, k_i, d_i, policy\_valid_i)
\]

其中 `content` 可相同，但 `nonce` 与 `k` 必须不同。

### 2.2 Provider 事件

\[
E=(jti, txn, sub\_id, events, version, sig_{Provider})
\]

扩展后的事件：

\[
E^+=(jti, txn, request\_ref, request\_digest, outcome, version, sig_{Provider})
\]

其中：

- `jti`：SET token 唯一标识（RFC 8417 §2.2）；
- `txn`：Provider 事务标识，可跨多个相关 SET（RFC 8417 §2.2、RFC 9967 §2.2）；
- `request_ref`：客户端请求实例引用，本阶段建议直接复用 Idempotency-Key \(k\)；
- `request_digest`：规范化请求承诺 \(d\)；
- `outcome`：成员操作结果语义，至少为 `APPLIED / NO_CHANGE / REJECTED`。

### 2.3 满足关系

定义“事件 E 满足审批 A”：

\[
E \models A \iff
\begin{cases}
VerifyProviderSig(E)=1 \\
\land E.request\_ref=A.k \\
\land E.request\_digest=A.d \\
\land A.policy\_valid=1 \\
\land E.outcome\neq REJECTED \\
\land ReplayLedger[E.jti,E.txn,A.k]=fresh
\end{cases}
\]

非扩展事件 \(E\) 没有 `request_ref/request_digest/outcome`，因此外部审计者必须通过本地 Journal 补足映射。

---

## 3. 三套方案定义

### A：RFC 9967 + PoE Journal

- 使用 RFC 9967 SET / `prov:patch:full` 与异步 `Set-Txn/txn`；
- Gateway 本地 PoE Journal 记录审批、请求摘要与事件映射；
- Provider 事件本身不携带客户端请求实例引用；
- 审计者要相信 Journal 中的 approval↔event 映射。

### B：A + Provider 持久化 Idempotency-Key

B 是**有意强化的 Provider 实现基线**，不是“所有 SCIM Provider 都已支持”的现有标准行为：

1. Provider 持久化 `Key`、请求指纹、原事务标识与处理结果；
2. 同 Key、同请求重试，返回原事务结果；
3. 同 Key、不同请求内容，拒绝（草案建议 422）；
4. 不同 Key、相同请求内容，分别处理；
5. 若响应丢失，重试可恢复原结果。

注意：Idempotency-Key draft-09 §2.4 的 fingerprint 是 `MAY compute`；本阶段 B 要求强制实现，属于强化基线。

### C：B + Provider 签名 SET 携带 `request_ref/request_digest`

C 在 B 的基础上把客户端请求实例引用和请求摘要写入 Provider 签名的 SET。  
`request_ref` 可复用 Idempotency-Key，不另造随机标识；它不是 ZKP 原语，而是把已有工程字段提升为可独立验证的签名证据。

---

## 4. 四个安全性质

### P1 — Approval Instance Binding

\[
k_A\neq k_B \Rightarrow E_A\not\models Approval_B
\]

即使两个批准操作内容完全相同，第一份 Provider 事件也不能满足第二份审批。

### P2 — Request Integrity

Provider 对应实际处理请求必须与审批请求一致。摘要覆盖：

```text
Provider, HTTP Method, Resource, If-Match, PatchBody
+ Patch Operations 数组顺序
```

不能只覆盖 PATCH Body。

### P3 — Replay Resistance

同一个 SET 或同一个 Provider 事务不能重复消费以满足多个不同审批。

字段语义必须区分：

```text
jti          = token instance
txn          = provider transaction
request_ref  = client request instance
```

三者不可互相替代。

### P4 — Privacy-Preserving Verification

审计者能验证 P1–P3，但不需要获得真实成员 ID 与 Group ID。  
这是 ZKP 可能发挥作用的层，但 ZKP 不能自动推出真实状态变化。

---

## 5. 信任模型

| 组件 | A | B | C |
|---|---|---|---|
| Gateway PoE Journal | 必须可信 | 仍用于审批侧，但恢复依赖 Provider | 不再是外部审计的唯一信任根 |
| Provider 持久化映射 | 不承担外部证明 | 对重试恢复可信；外部验证仍需信任查询接口 | 映射字段进入签名事件 |
| Provider 签名密钥 | 用于事件真实性 | 同左 | 用于独立验证 request_ref/digest |
| 审计者 | 信任 Journal 映射 | 信任 Provider 映射查询 | 只需 Provider VK + Approval + SET |
| 证明系统 | 无 | 无 | 非隐私版无；P4 版可能引入 |

---

## 6. 非目标

本阶段不证明：

- 成员集合真实从旧状态变为新状态；
- ETag 是状态承诺；
- `prov:patch:full` 是前后状态快照；
- ZKP 已完成实现或成本测量；
- C 已具备论文级创新。

RFC 9967 §2.4.2 的 `prov:patch:full` data 是 Provider 处理的 SCIM PATCH 命令；`version` 是结果资源 ETag，不是 Merkle Root。RFC 7644 §3.5.2.1/3.5.2.2 明确允许 add 已存在成员 / remove 不存在成员成功但不改变资源。

---

## 7. 初始结论

```text
INSTANCE_BINDING_GAP = PLAUSIBLE
PROVIDER_EXTENSION_VALUE = TESTABLE
ZK_INCREMENTAL_VALUE = UNPROVEN
PAPER_GO = NO
```

P1–P3 可作为最低限度研究目标；状态关系证明保留为独立增强目标。
