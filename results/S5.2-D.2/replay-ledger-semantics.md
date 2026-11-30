# S5.2-D.2 — Replay Ledger 范围澄清

**核心原则**：不要把所有 replay 都设计成全局共享 nullifier。  
事件重复投递、命令重复执行、一次性审批消费和不同审计者读取同一证据，是四种不同问题。

---

## 1. 四种场景

| 场景 | 要解决的问题 | 正确机制 | 是否需要全局共享 |
|---|---|---|---|
| 相同请求重试 | 不产生新的 Provider 操作 | Provider request ledger / Idempotency-Key | Provider 内一致即可 |
| 同一 SET 重复投递 | 接收端不重复处理 | Event Inbox 按 jti 去重 | 每个接收端或共享 inbox |
| 同一事件被不同审批引用 | 不允许跨审批冒用 | request_ref/request_digest 签名绑定 + approval ledger | 不需要全局 nullifier，但需要本地审批消费状态 |
| 同一有效事件被多个审计者读取 | 是否允许重复验证 | 默认允许；只读验证不是消费 | 只有一次性消费要求时才需共享 |

---

## 2. 四类状态

```text
Provider request ledger:
  Key/request_ref -> (request_digest, txn, jti, outcome, result)

Event Inbox:
  receiver_id + jti -> processed / pending / failed

Approval consumption ledger:
  approval_nonce + request_ref -> consumed / active / revoked / expired

Auditor verification state:
  auditor_id + proof_hash/event_hash -> verified_at / notes
```

关键区分：

```text
VERIFIED ≠ CONSUMED
```

同一份真实签名事件被两个独立审计者验证，是只读审计中的正常行为；只有当协议明确要求“一次性消费”时，才需要共享消费状态或 nullifier。

---

## 3. 数据流

```text
Gateway
  |  Approval(A, nonce, request_ref=k, digest=d)
  v
Provider request ledger
  |  (k,d) -> txn T, outcome O, jti J, result R
  v
Event Outbox -> Event Publisher -> SET(E)
  |
  +--> Auditor 1: verify Evidence; store VERIFIED
  +--> Auditor 2: verify Evidence; store VERIFIED
  |
  +--> Agent/Gateway: consume approval once
```

---

## 4. 七个问题的回答

### Q1 Provider 是否需要持久化唯一 request_ref 索引？

**YES，在强化 B/C 中必须。**  
Provider request ledger 用 request_ref 识别重试，绑定 digest、txn、jti、outcome 与结果。其职责是请求处理幂等与恢复，不是外部审批真实性证明。

### Q2 Event Inbox 是否需要根据 jti 去重？

**YES，在接收端处理副作用时。**  
jti 是 SET token 唯一标识，适合 Event Inbox 去重。若多个接收端互不通信，各自去重即可；若共享业务状态，则 inbox 必须共享或使用唯一约束。

### Q3 txn 是否需要记录消费状态？

**条件性 YES。**  
当同一 Provider 事务可产生多个 SET 时，`txn` 用于识别同一逻辑事务。如果业务要求“一个事务只能被某流程消费一次”，记录 txn 消费状态；只读审计不天然要求。

### Q4 一次性 Approval 的消费是否需要共享原子账本？

**YES，若同一审批可能被多个执行点并发消费。**  
若只有一个 Gateway/策略服务负责消费，本地原子账本足够；若多个执行节点共享审批权限，则需共享事务或唯一约束。

### Q5 多个互不通信的审计者是否真的需要共享 nullifier？

**NO，除非存在跨审计者一次性消费语义。**  
只读验证不是消费。两个审计者各自保存“已验证”状态即可。若要把 proof/SET 用作可支付、可领取或可放行的一次性凭证，才需要共享 nullifier。

### Q6 离线审计时如何表达“已验证”与“已消费”？

```text
VERIFIED: 保存 proof_hash/event_hash、验证时间、验证结论、verifier key
CONSUMED: 在该审计域内标记 approval_nonce/request_ref 已被使用
```

离线审计通常只能表达本地 VERIFIED；CONSUMED 必须相对某个明确的执行域，不能说“全局已消费”。

### Q7 账本保留期限结束后，旧事件如何处理？

- 保留期内的事件：可正常去重、恢复和消费判断；
- 超期事件：只能作为历史证据验证签名与关系，不能作为当前一次性消费凭证；
- 超期后的重放：若不影响当前状态，可允许验证为历史事件；若试图重新触发授权，必须因过期/撤销/策略版本不匹配拒绝。

---

## 5. 四类账本职责边界

| 账本 | 键 | 写入者 |  readers | 不能承担 |
|---|---|---|---|---|
| Provider request ledger | request_ref/Idempotency-Key | Provider | Provider、授权查询接口 | 审批真实性 |
| Event Inbox | receiver_id + jti | 接收端 | 接收端 | Provider 是否真实执行 |
| Approval consumption ledger | approval_nonce + context | Gateway/策略服务 | 执行网关 | SET 是否重复投递 |
| Auditor verification state | auditor_id + proof/event hash | 审计者 | 审计者自己 | 跨审计者一次性消费 |

---

## 6. 结论

```text
REPLAY_SCOPE = DEFINED
GLOBAL_NULLIFIER_REQUIRED = NO, only for one-time consumption semantics
VERIFIED_VS_CONSUMED = DISTINCT
```

本阶段不为所有场景设计统一全局 nullifier。正确做法是按职责拆账本，并在文档中明确每个账本的信任域、生命周期和保留期。
