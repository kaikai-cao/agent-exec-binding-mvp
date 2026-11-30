# S5.2-D.2 — Provider 原子提交与崩溃恢复规范

**目标**：把 D.1 的 Provider 扩展从“签名事件字段”补全为“可恢复的请求处理状态机”。  
**状态**：协议规范草案；未实现、未部署、未测量。  
**核心边界**：本文件只描述单个 Provider 本地数据库事务与 Outbox 的规范，不把它描述成跨远程系统的分布式原子事务。

---

## 1. 最小本地事务边界

D.1 需要强化为如下本地事务：

```text
BEGIN TRANSACTION

  L1. 幂等检查：
      lookup request_ref

  L2. 请求一致性检查：
      if found and request_digest != stored.request_digest:
          store/reuse REQUEST_DIGEST_MISMATCH decision
          COMMIT
          return conflict

  L3. 条件更新检查：
      evaluate If-Match atomically with mutation

  L4. 资源变更：
      apply PatchBody to resource, or record NO_CHANGE / CONFLICT

  L5. 请求记录：
      RequestRecord(
        request_ref,
        request_digest,
        approval_nonce_ref,
        txn,
        jti,
        outcome,
        version_before,
        version_after,
        result_snapshot,
        decision_reason
      )

  L6. 事件 Outbox：
      OutboxRecord(
        jti,
        txn,
        request_ref,
        request_digest,
        outcome,
        version_before,
        version_after,
        event_payload,
        status=PENDING
      )

COMMIT
```

必须同事务持久化的是：

```text
Resource Mutation
+ Request Record
+ Event Outbox
```

但只能在以下意义上成立：

```text
LOCAL_DATABASE_ATOMICITY = YES
CROSS_PROVIDER_DISTRIBUTED_ATOMICITY = NO
EXACTLY_ONCE_DELIVERY = NO
GLOBAL_ORDER_ACROSS_PROVIDERS = NO
```

---

## 2. 为什么 Outbox 不是分布式事务

Transactional Outbox 解决的是“业务状态与待发送消息在本地数据库中一起提交”的问题。  
它保证崩溃时不会出现：

```text
资源已改，但没有任何持久化事件记录
```

它不保证：

```text
远程接收者一定收到事件
远程接收者只收到一次
多个 Provider 之间顺序一致
外部远程系统与本数据库原子提交
```

Outbox Publisher 仍是异步进程：

```text
Outbox(PENDING) -> publish -> Outbox(SENT/DELIVERED)
```

若 publish 成功但状态未及时写回，接收端可能看到重复 SET。  
因此 Event Inbox 必须按 `receiver_id + jti` 做幂等处理。

---

## 3. 崩溃点分析

| 崩溃点 | 已持久状态 | 恢复行为 | 可验证结论 |
|---|---|---|---|
| C0：事务提交前 | 无资源变更，无 RequestRecord，无 Outbox | 客户端用同一 `request_ref` 重试 | 不允许把未提交操作当成已执行 |
| C1：提交后、返回响应前 | 资源结果、RequestRecord、Outbox 均已提交 | 同 `request_ref` 重试返回 RequestRecord 中保存的结果 | 响应恢复由本地事务提供，不依赖重新执行 PATCH |
| C2：Outbox 已提交、Publisher 未运行 | 事件待发布 | Publisher 恢复后继续发布 | 审计者暂时看不到事件不等于事件不存在 |
| C3：Publisher 发布后、状态回写前 | 接收端可能已收到事件，Outbox 仍 PENDING | 可能重复发布；接收端按 jti 去重 | 不得声称 exactly-once |
| C4：响应已返回、事件发布延迟 | 客户端已有结果，审计者尚未看到 SET | Outbox 最终投递 | 响应成功与审计可见性是两个时刻 |
| C5：外部副作用不在同一事务中 | 本地状态可能已提交，外部副作用未知 | 需要外部系统幂等键或补偿 | 本地 Outbox 不能覆盖远程副作用原子性 |

---

## 4. 请求记录的状态机

```text
NEW(request_ref)
  -> PRECONDITION_FAILED
  -> CONFLICT
  -> REJECTED
  -> NO_CHANGE
  -> APPLIED
```

其中：

- `APPLIED`：资源表示或成员集合发生可检测变化；
- `NO_CHANGE`：条件满足，但规范化后的资源状态未变化；
- `CONFLICT`：If-Match 不满足，或同 `request_ref` 已绑定不同 digest；
- `REJECTED`：审批、格式、策略或授权检查失败；
- `PRECONDITION_FAILED`：可作为 `CONFLICT` 的 HTTP 子类，但不单独作为成功效果。

任何终态都必须持久化：

```text
(request_ref, request_digest, outcome, reason_code, txn, jti, version_before, version_after)
```

重试时：

```text
same request_ref + same request_digest  -> 返回原终态和原结果
same request_ref + different digest     -> CONFLICT / REQUEST_DIGEST_MISMATCH
different request_ref + same digest     -> 作为新请求处理
```

---

## 5. 条件更新的原子性要求

If-Match 不能在事务外先读后写。

错误实现：

```text
read version
compare If-Match
write resource
```

该实现存在 TOCTOU 窗口。

规范要求：

```text
compare-and-swap on version/ETag
```

或等价机制：

```text
SELECT ... FOR UPDATE
SERIALIZABLE transaction
row version check in UPDATE ... WHERE version = expected
```

提交前必须保证：

```text
If-Match evaluated before mutation
If-Match false => MUST NOT perform mutation
```

条件失败时：

```text
no Resource Mutation
RequestRecord(outcome=CONFLICT)
optional DecisionEvidence(outcome=CONFLICT)
no state-change SET
```

---

## 6. 事件与决策证据的区分

D.2 将 Provider 输出拆成两类：

### 6.1 State-change SET

只有当资源发生可检测变化且事务提交时使用：

```text
SET(jti, txn, request_ref, request_digest, outcome=APPLIED,
    version_before, version_after, result_snapshot)
```

它不是命令，而是“已经发生的状态变化”的事件证据。

### 6.2 Decision Evidence

用于 `NO_CHANGE`、`CONFLICT`、`REJECTED`：

```text
DecisionEvidence(jti, txn, request_ref, request_digest,
                 outcome, reason_code, observed_version,
                 version_before, version_after, timestamp)
```

Decision Evidence 证明 Provider 对某请求实例作出某决定。  
它不能冒充状态变化 SET，也不能单独证明成员集合已经改变。

---

## 7. 对 D.1 六条性质的补全

| 性质 | D.1 状态 | D.2 补全 |
|---|---|---|
| 响应恢复 | B 可提供 | 明确由 RequestRecord 在同一本地事务中提供 |
| 请求实例归属 | C 可验证 | 明确 `request_ref` 必须持久化并进入签名证据 |
| 重复事件 | ledger 分片 | Event Inbox 按 jti 去重；Outbox 允许至少一次投递 |
| 重复请求 | 部分 | 同 request_ref 同 digest 返回原终态；异 digest 冲突 |
| NO_CHANGE | 部分 | 终态、版本和 Decision Evidence 明确化 |
| 外部执行原子性 | 未定义 | 明确只本地原子，不声称分布式原子 |

---

## 8. 规范结论

```text
PROVIDER_CRASH_RECOVERY = DEFINED
LOCAL_TRANSACTIONAL_ATOMICITY = REQUIRED
OUTBOX_DELIVERY = AT_LEAST_ONCE
EVENT_DEDUPLICATION = RECEIVER_SIDE_BY_JTI
DISTRIBUTED_ATOMICITY_CLAIM = FORBIDDEN
EXACTLY_ONCE_CLAIM = FORBIDDEN
IMPLEMENTED = NO
DEPLOYED = NO
MEASURED = NO
```

本阶段只完成规范闭合。没有实现 Provider、Outbox Publisher 或 Event Inbox，也没有运行故障注入测试。
