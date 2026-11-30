# S5.2-D.2 — 更新后的攻击场景

**目标**：把 D.1 六条攻击时序扩展到 D.2 规范边界，检查审批真实性、账本范围、崩溃恢复、If-Match 与 outcome 语义是否闭合。  
**状态**：规范推演；未实现、未做故障注入、未测量。

---

## 1. T1 — A1 事件冒充 A2

```text
A1 与 A2 内容相同
A1.request_ref = k1
A2.request_ref = k2
k1 != k2
Provider 签发 E(k1)
攻击者声称 E(k1) 满足 A2
```

D.2 判定：

- A：若 Journal 映射被信任，可内部解释；独立审计不可判断。
- B：Provider ledger 可查 k1，但不能让外部从事件本身判断归属。
- C：若 `E.request_ref=k1` 且 `E.request_digest=A2.request_digest`，审计者可直接拒绝 A2。
- D：目标状态相同，因此 D 无法区分 A1/A2；这是 D 不能替代 C 的核心原因。

结论：

```text
C 阻断非隐私版实例冒用
D 不适用
```

---

## 2. T2 — Provider 已提交但响应丢失

```text
本地事务已 COMMIT
RequestRecord 已持久化
Outbox 已持久化
HTTP 响应丢失
客户端以同 request_ref 重试
```

D.2 判定：

- 同 request_ref、同 digest：返回原终态与原结果；
- 不重复执行资源变更；
- Outbox 继续异步投递；
- 审计者暂时看不到 SET 不等于事件不存在。

结论：

```text
PROVIDER_CRASH_RECOVERY 覆盖
EXACTLY_ONCE 不声称
```

---

## 3. T3 — 同 request_ref 异 request_digest

```text
RequestRecord[k] = digest d1
retry with request_ref=k, digest d2 != d1
```

D.2 判定：

```text
no mutation
outcome=CONFLICT
reason_code=REQUEST_DIGEST_MISMATCH
DecisionEvidence signed by Provider
```

若没有 digest 持久化或 digest 不覆盖 If-Match/PatchBody，则 PATCH Body 替换可能绕过授权。

结论：

```text
REQUEST_INSTANCE_BINDING + REQUEST_INTEGRITY 覆盖
```

---

## 4. T4 — 异 request_ref 同 PATCH Body

```text
k1 != k2
Q1 == Q2
A1/A2 均有效
```

D.2 进一步区分：

### 命令语义

两个请求实例均可处理。第二次可能：

```text
APPLIED 或 NO_CHANGE
```

不得仅因 Body 相同判为重放。

### 目标状态语义

D 方案可把第二次判为：

```text
NO_CHANGE / target already satisfied
```

但这证明的是目标状态，不是“第二次审批造成状态变化”。

结论：

```text
T4 已拆分为命令语义与目标状态语义
```

---

## 5. T5 — 旧 jti/txn/request_ref 重放

四类账本各司其职：

| 重放对象 | 正确账本 | 结果 |
|---|---|---|
| 同一 HTTP 请求 | Provider request ledger | 返回原终态或 CONFLICT |
| 同一 SET | Event Inbox | 按 receiver_id+jti 去重 |
| 同一事件被不同审批引用 | Approval consumption ledger | 检查 approval_nonce/request_ref 绑定 |
| 同一事件被多个审计者验证 | Auditor verification state | 默认允许 VERIFIED，不自动 CONSUMED |

关键边界：

```text
VERIFIED != CONSUMED
```

结论：

```text
REPLAY_SCOPE 已定义
GLOBAL_NULLIFIER_REQUIRED = NO，仅一次性消费语义需要
```

---

## 6. T6 — PATCH 成功但 NO_CHANGE

```text
If-Match true
PatchBody 合法
成员已存在或状态已满足
Canon(state_after) == Canon(state_before)
```

D.2 判定：

```text
outcome=NO_CHANGE
version_after=version_before
DecisionEvidence
不生成 State-change SET
```

审计结论只能是“Provider 报告目标状态已满足且本次未造成可检测变化”，不能说“本次执行改变了状态”。

结论：

```text
OUTCOME_SEMANTICS 覆盖
```

---

## 7. T7 — 提交后、响应前崩溃

```text
资源变更已提交
RequestRecord 已提交
Outbox 已提交
进程崩溃
```

恢复：

```text
同 request_ref 重试 -> 返回 RequestRecord 的终态
Outbox Publisher -> 继续投递
```

结论：

```text
RESPONSE_RECOVERY = DEFINED
```

---

## 8. T8 — Outbox 重复投递

```text
Publish 成功
Outbox 状态回写失败
同一 jti 被投递两次
```

D.2 判定：

- 允许至少一次投递；
- Event Inbox 按 `receiver_id + jti` 去重；
- 不声称 exactly-once；
- 审计者可验证两份事件签名相同，但业务处理只应执行一次。

结论：

```text
AT_LEAST_ONCE + RECEIVER_DEDUP
```

---

## 9. T9 — 陈旧 If-Match

```text
Approval.request_digest 绑定 If-Match=v1
Provider 当前 version=v2
```

D.2 判定：

```text
If-Match evaluated atomically before mutation
false => MUST NOT perform mutation
outcome=CONFLICT
reason_code=IF_MATCH_MISMATCH
expected_version=v1
observed_version=v2
HTTP 412
```

不能为了返回 2xx 把冲突改写成 NO_CHANGE。

结论：

```text
IF_MATCH_SEMANTICS 覆盖
```

---

## 10. T10 — 弱拒绝证据

```text
Gateway 展示 4xx 响应
或 Journal 记录 REJECTED
但无 Provider 签名
```

D.2 判定：

- R0/R1 不足；
- 最小可接受为 R2 Provider 签名 Decision Evidence；
- R2 只证明 Provider 签名声明，不证明 Provider 代码正确；
- R5 TEE/可验证执行仍是诊断方向。

结论：

```text
REJECTION_EVIDENCE 最小方案确定
```

---

## 11. T11 — 跨 Provider / 跨 Group / 跨操作替换

```text
Approval approves AddMember(P1, G1, m)
Request executes AddMember(P1, G2, m)
或 Request executes AddMember(P2, G1, m)
```

D.2 判定：

`VerifyApproval` 必须同时检查：

```text
provider
target_member
target_group
operation
request_digest
policy_version
status / revocation_root
```

`request_digest` 必须覆盖 Provider、method、resource、If-Match 和 PatchBody。

结论：

```text
APPROVAL_AUTHENTICITY 覆盖
```

---

## 12. T12 — 目标状态满足的过度推论

```text
Provider 签名状态 S
S 满足 desired predicate G
攻击者声称 A 对应的请求导致 S
```

D.2 判定：

```text
S satisfies G  !=  A caused S
S satisfies G  !=  request k was executed
```

D 方案可支持“目标状态已满足”，但不能支持 P1。

结论：

```text
COMMAND_VS_DESIRED_STATE 比较完成
D 不替代 C
```

---

## 13. 总结表

| 场景 | A | B | C | D | D.2 规范覆盖 |
|---|---|---|---|---|---|
| T1 事件冒充 | FAILED | PARTIAL | BLOCKED | N/A | C |
| T2 响应丢失 | PARTIAL | BLOCKED | BLOCKED | PARTIAL | Crash recovery |
| T3 同 Key 异 Body | FAILED | BLOCKED | BLOCKED | PARTIAL | Digest binding |
| T4 异 Key 同 Body | PARTIAL | 分别处理 | 分别处理/NO_CHANGE | NATIVE | Outcome split |
| T5 旧字段重放 | PARTIAL | PARTIAL | PARTIAL/BLOCKED | PARTIAL | Ledger scope |
| T6 NO_CHANGE | FAILED | FAILED | BLOCKED | NATIVE | Outcome evidence |
| T7 提交后崩溃 | PARTIAL | BLOCKED | BLOCKED | PARTIAL | RequestRecord |
| T8 Outbox 重复 | FAILED | PARTIAL | BLOCKED by inbox | PARTIAL | At-least-once |
| T9 陈旧 If-Match | FAILED | PARTIAL | BLOCKED | PARTIAL | 412 CONFLICT |
| T10 弱拒绝证据 | FAILED | PARTIAL | BLOCKED | PARTIAL | R2 evidence |
| T11 目标替换 | FAILED | PARTIAL | BLOCKED | N/A | VerifyApproval |
| T12 状态过度推论 | FAILED | FAILED | PARTIAL | FAILED if overclaimed | D boundary |

---

## 14. 结论

```text
ATTACK_SCENARIOS = UPDATED
D2_BOUNDARIES_COVERED = YES
NO_EXACTLY_ONCE_CLAIM = YES
NO_DISTRIBUTED_ATOMICITY_CLAIM = YES
IMPLEMENTATION_TESTS = NOT_RUN
```
