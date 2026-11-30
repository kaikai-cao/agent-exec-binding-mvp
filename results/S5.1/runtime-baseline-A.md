# S5.1 — 运行时优先方案 A

**方案定义**：A = AIMS-01 风格 OAuth/WIMSE 授权 + ADR-0030 action-bound approval + Transaction Tokens + 运行时能力门控（AgentCap / DelegateGuard / Macaroons/OCAP 可比组件）。  
**目标场景**：\(\Delta=\operatorname{Grant}(p,r,o,t_{\mathrm{exp}})\)。  
**证据等级**：逐项标注；未获得证据的项保持 `UNKNOWN`。

---

## 1. A 的信任边界

A 的核心假设：

```text
策略服务真实；
审批链身份可认证；
执行网关完整调解；
审批状态可持久化；
目标系统响应能反映自身状态；
必要时外部审计者接受网关导出的审计视图。
```

证据等级：`INFERRED`；ADR-0030 §5–6、DelegateGuard §6、AgentCap §2 支持相关边界（`FULL TEXT`）。

---

## 2. 组件对照

| 组件 | 对 \(\Delta\) 的绑定 | 状态/消费 | 隐私 | 成熟度 | 证据 |
|---|---|---|---|---|---|
| ADR-0030 ActionBinding | YES：subject/resource/operation/parameters/tool schema version | terminal allow + consume | 无隐藏，参数可不持久化但 digest 可链接 | `IMPLEMENTED=PARTIAL` | `FULL TEXT` + `IMPLEMENTATION` |
| OAuth Transaction Tokens | PARTIAL：`tctx/rctx/txn/scope/exp` | 自身不抗 replay；workload 可记录 `txn` | claims 明文，需最小化 | Draft | `FULL TEXT` |
| AIMS-01 | PARTIAL：身份、OAuth 委托、事务 token、人工审批 | 强调 revocation/risk notification 后不得使用缓存 | 最小 scope，selective disclosure 未见具体机制 | Draft | `FULL TEXT` |
| AgentCap | YES：工具参数、预算、TTL、depth、session | remaining budget 依赖可信网关 | 隐藏 principal/链 NO | `FULL TEXT` | PIVOT-1.1 P2 |
| DelegateGuard | YES：purpose/labels/operations/sinks/depth | subtree revocation；consume 不是核心字段 | 本地标签流，不提供外部隐藏证明 | `FULL TEXT` | PIVOT-1.1 P1 |
| Macaroons/OCAP/SPKI | PARTIAL：caveat/delegation 链 | 依赖服务验证与撤销 | 公开授权字符串或目标服务视图 | `FULL TEXT` | PIVOT-1.1 P3–P5 |

---

## 3. 任务包强制问题逐项判断

### 3.1 action digest 能否完整绑定权限变更参数？

**判定：YES，在 ADR-0030 字段覆盖范围内。**

ActionBinding 包含：

```text
operation, agent_id, subject_id,
target.tool_name, target.tool_schema_version, target.resource,
parameters
```

对 \(\Delta\) 的映射：

```text
subject_id  -> p
resource    -> r
parameters/operation -> o 与 t_exp 的规范化表示
```

但 `t_exp` 是否作为独立字段进入 ADR-0030 的标准 binding，需要由 parameters 或策略层显式编码；ADR-0030 本身用 `expires_at` 表示审批请求有效期，不等同于被授予角色的 `t_exp`。因此：

```text
参数绑定 YES
审批有效期绑定 YES
被授予权限到期时间绑定 PARTIAL（需编码到 parameters/策略）
```

证据：`FULL TEXT + IMPLEMENTATION`，`INFERRED` 用于场景映射。

### 3.2 审批消费能否防止并发重复执行？

**判定：设计上 PARTIAL / YES，证据上 PARTIAL。**

- ADR-0030 明确要求 irreversible/externally visible actions 在同一 transaction/idempotency boundary 消费 approval。
- `InMemoryApprovalStore.consume()` 使用 `RLock`，单进程内顺序原子。
- 本阶段未发现真正并发测试。
- 可见 `ApprovalStore` 是 Protocol，生产 durable backend 未在所查源码中出现。

因此不能写成“已证明并发安全”；正确写法是：

```text
协议设计 YES；
参考内存实现单进程 YES；
真实持久化并发 NO_EVIDENCE / UNKNOWN。
```

### 3.3 policy version 和 chain version 能否防旧审批复用？

**判定：YES。**

`validate_for_execution()` 检查：

```text
current_action_digest == resolution.action_digest
current_policy_version == resolution.policy_version
current_chain_version == resolution.approval_chain_version
```

测试覆盖 `test_policy_version_mismatch_denies` 与 `test_chain_version_mismatch_denies`。

证据：`IMPLEMENTATION`。

### 3.4 撤销发生在审批之后、执行之前如何处理？

**判定：PARTIAL。**

ADR-0030 能处理：

- request cancelled；
- resolution denied/expired；
- 请求过期；
- 执行前重新决策（若 caller 重新走 policy）。

但 ADR-0030 的协议对象没有通用 `revocation_root` 字段。若 root delegation 或管理员策略被撤销，必须由外部策略/审批系统把状态映射为 cancel、deny 或新 policy version，并让执行前检查读到该状态。

Txn-Token 与 AIMS-01 提到短生命周期、revocation/risk notification 后不得继续用缓存授权；但没有给出跨生产 IAM 的原子撤销消费协议。

**结论**：A 能降低窗口，但不能在没有外部策略服务配合时保证“撤销后旧证明绝不被接受”。

### 3.5 后端返回成功是否足以证明生产权限已经生效？

**判定：NO。**

原因：

- ADR-0030 只证明审批被正确消费；
- Transaction Token 只传播授权上下文；
- SCITT Receipt 只证明声明注册与包含，不证明陈述为真；
- B.1.1 已给出合法密钥签自洽虚假回执的实验反例。

必须增加独立状态观察：例如 IAM 控制面状态根、策略求值结果查询、受限密钥的后端签名、可信 trace 或多节点一致性证据。

### 3.6 运行时方案的可信边界与部署成本

可信边界：

- 策略服务与审批链身份；
- PEP/gateway 的完整调解；
- 持久化审批状态；
- 生产 IAM 的状态真实性；
- 审计视图生成与导出。

部署成本：

- ADR-0030 要求 schema、storage、identity integration 和 execution latency；
- DelegateGuard 的 1–2 μs 只是 per-decision set-membership，不是端到端；
- 真实持久化后端、跨区域并发、恢复流程成本在本阶段 `UNKNOWN`。

不得把 UNKNOWN 写成劣势；只能列为后续测量项。

---

## 4. A 对本场景的覆盖矩阵

| 层级 | 覆盖度 | 理由 |
|---|---|---|
| D | YES / PARTIAL | 上游委托与审批链可由 ADR-0030/OAuth 管理；跨组织 root policy 真实性仍是外部根。 |
| A | YES | ADR-0030 对 action/policy/chain version 的绑定最直接。 |
| ST | PARTIAL | 策略版本和审批 consume 可防旧变更，但不证明 \(R_{old}\to R_{new}\)。 |
| E | PARTIAL | 后端响应与日志可提供运营证据，但不是独立生效证明。 |
| 外部审计隐藏 | NO / PARTIAL | 可通过 selective audit view 达成运营折中；不能给不信任网关的审计者提供隐藏关系证明。 |

---

## 5. 何时 A_SUFFICIENT 成立

以下条件同时成立时，本场景应采用 A，不应引入 ZKP：

```text
A1: 资源所有者、执行网关与外部审计者在同一信任域，或审计者接受网关导出的审计视图；
A2: p/r/o 不需要对审计者隐藏，或可用运营级 selective disclosure 满足；
A3: 生产 IAM 的状态观察在组织内可信，且不需要陌生人独立验证；
A4: 审批状态持久化与一次性消费由成熟后端保证；
A5: 不需要把旧状态到新状态转换作为对外密码学证明。
```

在这些条件下，B/C 增加的证明、状态管理和运维成本没有明确收益。

---

## 6. 何时 A 不足

若任一条件成立，A 单独不足：

```text
G1: 外部审计者不信任网关导出的审计视图；
G2: p/r/o 必须隐藏但仍要独立验证授权谓词；
G3: 需要对外证明 R_old -> R_new 的状态转换；
G4: 需要陌生人可验证，而非内部运营审计；
G5: 需要把审批、状态转换、执行证据放进单一接受关系以防拼接。
```

此时应继续比较 B/C，但不能直接跳到论文或实现。

---

## 7. 阶段判定

```text
RUNTIME_A_COVERAGE = YES for D/A under trusted runtime boundary
RUNTIME_A_COVERAGE = PARTIAL for ST/E
RUNTIME_A_COVERAGE = NO for hidden independent external verification
DEPLOYED = UNKNOWN
BENCHMARKED = UNKNOWN
DECISION_CONTRIBUTION = A_SUFFICIENT only under A1-A5
```

本阶段不把 A 写成“已完全解决”，也不把 A 写成“无效”。它是固定场景中最强、最低成本的现实基线。
