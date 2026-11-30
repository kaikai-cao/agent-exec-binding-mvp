# S5.2-D.2 — 更新后的 A/B/C/D 方案比较

**目标**：在 D.1 的 A/B/C 基础上加入方案 D：目标状态协调（Desired-State Reconciliation），并按 D.2 补全后的规范重新比较。  
**状态**：规范比较；未实现、未部署、未测量。

---

## 1. 方案定义

| 方案 | 名称 | 定义 |
|---|---|---|
| A | RFC 9967 + Gateway Journal | Provider 签发 SET；Gateway 维护 approval↔event Journal；审计者必须信任 Journal |
| B | Provider 请求账本强化 | A + Provider 持久化 request_ref、fingerprint、原事务、结果与响应恢复 |
| C | 签名请求实例绑定 | B + Provider 签名证据携带 request_ref、request_digest、outcome、txn、jti、version；非成功结果使用 Decision Evidence |
| D | 目标状态协调 | 验证 Provider 签名的当前状态/状态承诺是否满足目标状态；不强求证明某次审批导致状态变化 |

方案 D 的原话语义是：

```text
Desired-State Reconciliation
```

它证明的命题接近：

```text
Provider 观察到的当前状态 S 满足目标条件 G
```

而不是：

```text
审批 A 对应的请求 k 被执行并导致 S
```

因此 D 是补充，不是 C 的替代。

---

## 2. 性质覆盖矩阵

| 维度 | A | B | C | D |
|---|---|---|---|---|
| Approval Authenticity | PARTIAL | PARTIAL | YES（非隐私版） | PARTIAL / OPTIONAL |
| P1 Approval Instance Binding | NO | PARTIAL | YES（非隐私版） | NO |
| P2 Request Integrity | PARTIAL | YES（内部） | YES（非隐私版） | PARTIAL |
| P3 Replay Resistance | PARTIAL | PARTIAL | PARTIAL / YES | PARTIAL |
| P4 Privacy-Preserving Verification | NO | NO | PLAUSIBLE / UNPROVEN | PLAUSIBLE / UNPROVEN |
| 响应恢复 | PARTIAL | YES | YES | N/A / PARTIAL |
| 本地事务原子性 | 未定义 | PARTIAL | YES（规范要求） | PARTIAL |
| Outbox 至少一次投递 | NO | PARTIAL | YES（规范要求） | PARTIAL |
| If-Match 确定性语义 | NO | PARTIAL | YES | YES（若目标包含版本） |
| APPLIED / NO_CHANGE 区分 | NO | NO | YES | YES |
| REJECTED 证据 | NO | PARTIAL | YES（R2） | PARTIAL |
| 脱离 Gateway/Journal 独立验证 | NO | NO / PARTIAL | YES | YES（仅限状态观察） |
| 证明成员集合真实变化 | NO | NO | NO | NO |
| 证明目标状态已满足 | NO | NO | PARTIAL | YES（信任 Provider 签名状态时） |
| 成本已测量 | NO | NO | NO | NO |

---

## 3. 关键差异

### 3.1 A 与 B

B 相较 A 的价值主要在工程可恢复性：

```text
同 request_ref + 同 digest -> 返回原终态
同 request_ref + 异 digest -> CONFLICT
```

但 B 的账本在 Provider 内部。外部审计者若不信任 Provider 查询接口或没有签名证据，仍无法独立判断事件归属。

### 3.2 B 与 C

C 的关键增量不是字段本身，而是把字段放入 Provider 签名覆盖范围：

```text
request_ref
request_digest
outcome
txn
jti
version_before / version_after
```

这使得非隐私版 P1/P2 可以脱离 Gateway Journal 被验证。  
D.2 进一步要求非成功结果使用 Decision Evidence，避免把 `NO_CHANGE`、`CONFLICT`、`REJECTED` 伪装成状态变化 SET。

### 3.3 C 与 D

C 证明“请求实例与审批实例对应并被 Provider 报告为某 outcome”。  
D 证明“当前状态符合目标描述”。

二者不可互相替代：

| 审计问题 | 适用方案 |
|---|---|
| 这份审批是否对应那次请求？ | C |
| 同一内容但不同 request_ref 的两份审批是否串用？ | C |
| 请求重试是否没有重复执行？ | B/C |
| 成员是否已经加入目标 Group？ | D |
| 目标状态已经满足但本次未变化，应如何表达？ | D + C 的 NO_CHANGE Decision Evidence |
| 是否能证明成员集合变化的密码学正确性？ | 均不能，需要独立状态证明 |

---

## 4. 对 D.1 六条攻击的更新结论

| 攻击 | A | B | C | D |
|---|---|---|---|---|
| A1 事件冒充 A2 | FAILED | PARTIAL | BLOCKED（非隐私版） | NOT_APPLICABLE |
| 响应丢失 | PARTIAL | BLOCKED | BLOCKED | PARTIAL |
| 同 Key 异 Body | FAILED | BLOCKED | BLOCKED | PARTIAL |
| 异 Key 同 Body | PARTIAL | 分别处理 | 分别处理；NO_CHANGE 明确 | 可判 NO_CHANGE |
| 旧 jti/txn/request_ref 重放 | PARTIAL | PARTIAL | PARTIAL/BLOCKED | PARTIAL |
| PATCH 成功但 NO_CHANGE | FAILED | FAILED | BLOCKED by outcome semantics | NATIVE |

D 对“异 Key 同 Body”和“NO_CHANGE”更自然，但不能阻断 A1 这类实例冒用攻击。

---

## 5. 推荐组合

```text
主路线：C
补强：B 的 RequestRecord + 本地事务 Outbox
补充语义：D 用于目标状态协调
非成功结果：R2 Decision Evidence
```

推荐命题：

```text
对“某次审批对应的确切执行实例”这一研究问题，C 是必要基线；
D 只能作为状态层补充，不能替代 C 的请求实例绑定。
```

---

## 6. 不能声称的内容

本比较不得推出：

```text
Provider 签名事件 = 真实执行
透明日志包含 = 事件内容真实
TEE 远程证明 = 应用级语义正确
本地 Outbox = 跨系统分布式原子事务
NO_CHANGE = APPLIED
目标状态满足 = 某次审批导致该状态
```

---

## 7. 结论

```text
COMMAND_VS_DESIRED_STATE = COMPARED
PRIMARY_SCHEME = C
COMPLEMENTARY_SCHEME = D
B_ALONE_INSUFFICIENT_FOR_INDEPENDENT_AUDIT = YES
D_CANNOT_REPLACE_C = YES
PAPER_GO = NO
IMPLEMENTATION_GO = NO
MEASURED_COST = NO
```

D 的加入没有改变 S5.2-D 的原始研究问题，只是明确了另一类常见系统实践与命令实例绑定的边界。
