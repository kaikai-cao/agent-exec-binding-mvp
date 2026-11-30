# S5.1 — AIMS-01、ADR-0030 与事务令牌原文审查

**阶段**：S5.1 高影响 Agent 权限变更联合信任审查  
**审查原则**：规范、架构决策、源代码实现、测试通过、真实部署分别标注；不把 Internet-Draft 写成正式标准，不把 ADR 接受写成 DEPLOYED。

---

## 1. 证据标注说明

- `FULL TEXT`：本阶段读取了规范/ADR/源码/测试的相关原文。
- `IMPLEMENTATION`：本阶段读取了公开仓库源码与测试文件。
- `DEPLOYED`：仅在有公开真实部署证据时使用。
- `BENCHMARKED`：仅在有可核实性能测量时使用。
- `UNKNOWN`：材料不足，不写成“没有”。

---

## 2. IETF draft-ietf-wimse-aims-01

### 2.1 元数据

| 项 | 结果 | 证据 |
|---|---|---|
| 标题 | AI Identity Management System | `FULL TEXT` |
| 版本 | draft-ietf-wimse-aims-01 | `FULL TEXT` |
| 日期 | November 2026 | `FULL TEXT` |
| 状态 | Internet-Draft；Expires 6 May 2027；work in progress | `FULL TEXT` |
| 作者 | P. Kasselman, J. Lombardo | `FULL TEXT` |
| 是否 RFC | NO | `FULL TEXT` |
| 实现/部署/性能 | 未见具体产品实现、真实部署或性能测量 | `FULL TEXT` / `UNKNOWN` |

### 2.2 与 action-bound authorization 相关的原文要点

- §4：Agent 是 workload，需要 identifier 和 credentials；代表 User/System 行动时需要 delegation，并保留用户/系统上下文用于授权决策和审计。
- §5：AIMS 是 conceptual model，不是单一产品、协议或部署架构。
- §6：Agent 必须有唯一 WIMSE identifier，可由 SPIFFE ID 承担。
- §7：Agent credentials 提供与 identifier 的密码学绑定。
- §10.2–10.3：使用 OAuth 2.0 作为 delegated authorization framework；access token 表示授权，`client_id` 与 `sub` 承载 Agent/被代表主体信息。
- §10.4：access token 可作为 policy-based authorization system 的输入；可用 mTLS 或 DPoP 做 sender-constraining。
- §10.6：Transaction Token 由调用方 access token 交换而来，issuer 加入 caller context、transaction context、identity information 和 unique transaction identifier；产生 downscoped token，不能用于另一个 transaction 或修改细节后的同一 transaction；通常短生命周期。
- §10.6：每次 exchange 的 scope 不得超过输入 token；authorization server 或 TTS 做最终 issue 决策。
- §10.8：Human in the Loop 可用 CIBA 或交互确认；本地 UI confirmation 本身不构成授权，最终决定权在 authorization server。
- §10.8 note：CIBA 只覆盖 client initiation，不很好地映射 mid-execution user confirmation；额外规范/设计工作可能需要。
- §11：监控与可观测性要求重建 agent behavior 与 authorization context；收到 revocation/risk notification 后，缓存授权决策和 token 不得继续使用。
- §10.10：Agent 应只请求最小必要 scopes 和 authorization details；derived/down-scoped tokens 可减少 correlation 和 replay risk。

### 2.3 对本场景的判定

| 问题 | 判定 | 说明 |
|---|---|---|
| 是否提出统一 action-bound approval 协议 | **NO** | AIMS-01 是最佳实践框架，明确“rather than defining new protocols”。 |
| 是否覆盖事务参数绑定 | **PARTIAL / YES（概念层）** | §10.6 Transaction Tokens 明确 transaction context、unique transaction identifier、downscoped token。 |
| 是否覆盖人工审批 | **PARTIAL** | §10.8 覆盖确认机制，但明确 mid-execution confirmation 仍需额外设计。 |
| 是否覆盖审批不可重放与一次性消费 | **PARTIAL** | 提到 nonce/unique identifier、短生命周期；未定义完整 one-time approval consumption 协议。 |
| 是否覆盖生产状态更新 | **NO** | 文档目标是身份、授权、监控与治理框架，不证明生产 IAM 状态生效。 |
| 成熟度 | **SPECIFIED=YES / IMPLEMENTED=UNKNOWN / DEPLOYED=UNKNOWN / BENCHMARKED=NO** | 未见实现、部署或性能数字。 |

**结论**：AIMS-01 是强概念基线，但不能直接视为解决本场景 action-bound approval 的正式标准或实现。

---

## 3. Microsoft ADR-0030

### 3.1 元数据

| 项 | 结果 | 证据 |
|---|---|---|
| 标题 | ADR 0030: Use an action-bound, fail-closed approval protocol | `FULL TEXT` |
| 状态 | accepted | `FULL TEXT` |
| 日期 | 2026-06-11 | `FULL TEXT` |
| 定位 | Agent Governance Toolkit 的统一 action-bound approval contract | `FULL TEXT` |
| 实现位置 | `agent-governance-python/agent-mesh/` | `FULL TEXT` + `IMPLEMENTATION` |
| 源码版本 | 只读核查 main 快照 `3233be2338816257700a8dbdf531a21b9f359582` | `IMPLEMENTATION` |
| 真实部署证据 | 未见 | `UNKNOWN` |
| 性能基准 | 未见 | `UNKNOWN` |

### 3.2 ActionBinding 字段

ADR-0030 §2 与源码 `approval_protocol/binding.py`：

```text
schema_version
operation
agent_id
subject_id
target:
  tool_name
  tool_schema_version
  resource
parameters
```

`action_digest` 是上述对象 RFC 8785 JCS 序列化后的小写十六进制 SHA-256。

源码注释明确：

- change parameter、target、tool schema version、acting agent 或 represented subject 会改变 digest；
- full parameters 可不持久化，但执行边界必须能从即将执行的 action 重算 digest。

判定：`IMPLEMENTATION` + `FULL TEXT`，对 \(\Delta\) 的参数绑定为 **YES（在字段覆盖范围内）**。

### 3.3 协议对象

ADR-0030 分离四类对象：

1. Policy decision：`policy_decision_id`, `verdict`, `action_digest`, `policy_rule_id`, `policy_version`, `approval_chain_id`, `approval_chain_version`, `decided_at`。
2. Approval request：`approval_request_id`, `policy_decision_id`, `action_digest`, `agent_id`, `subject_id`, `operation`, `target_resource`, `approval_chain_version`, `expires_at`, `status`, `fail_closed_on_timeout`。
3. Approval chain entry：`chain_entry_id`, `stage_index`, `approver_kind`, `approver_identity`, `identity_assurance`, `decision`, `input_digest`, `previous_entry_digest`, `entry_digest`。
4. Approval resolution：`outcome`, `action_digest`, `policy_version`, `approval_chain_version`, `final_entry_digest`。

只有 `ApprovalResolution.outcome=allow` 可以释放执行；单个 allow vote 不是执行 token。

证据：`FULL TEXT`；源码 `models.py`/`coordinator.py` 的设计与上述一致（`IMPLEMENTATION`）。

### 3.4 执行前重校

ADR-0030 §6 与 `coordinator.py::validate_for_execution()` 原子检查：

1. resolution 存在且 terminal allow；
2. request 未过期、未取消、未 deny、未消费；
3. current action digest 等于 approved digest；
4. current policy version 等于 approved policy version；
5. configured chain version 等于 approved chain version；
6. chain entries 与 identities 有效；
7. 一次性消费未被使用。

失败返回 reason code，包括 `ACTION_DIGEST_MISMATCH`、`POLICY_VERSION_MISMATCH`、`CHAIN_VERSION_MISMATCH`、`CHAIN_TAMPERED`、`ALREADY_CONSUMED`、`EXPIRED` 等。

判定：`IMPLEMENTATION` + `FULL TEXT`。

### 3.5 源码与测试核查

本阶段读取的源码/测试：

- `src/agentmesh/governance/approval_protocol/binding.py`
- `src/agentmesh/governance/approval_protocol/coordinator.py`
- `src/agentmesh/governance/approval_protocol/store.py`
- `tests/test_approval_protocol.py`
- `tests/test_govern_approval_coordinator.py`
- PR #3100 页面

核查事实：

- `ActionBinding.digest()` 使用 `sha256_jcs(to_canonical())`。
- `ApprovalCoordinator.validate_for_execution()` 实现上述重校与 consume。
- `ReasonCode` 齐全，异常路径 fail closed 到 `INTERNAL_ERROR`。
- `ApprovalStore` 是 Protocol；明确称生产部署应实现真实后端。
- 仓库可见的具体实现是 `InMemoryApprovalStore`，使用 `threading.RLock`，进程内字典存储。
- `consume()` 在同一 RLock 内检查状态为 `ALLOWED` 后改为 `CONSUMED`；对单进程内存实现是一次性消费。
- `tests/test_approval_protocol.py` 发现 33 个测试函数，覆盖 digest 稳定/变化、policy/chain version、expiry、deny、tamper、advisory 不满足、顺序重复消费等。
- `tests/test_govern_approval_coordinator.py` 覆盖与 `govern()` 集成、approved/rejected、unpermitted identity、zero TTL、审计关联、参数变化导致不同 digest、legacy path。
- 未发现真正并发测试：没有 threading/asyncio/concurrent.futures/multiprocessing 并发调用 `validate_for_execution()` 或 `submit_entry()`。
- PR #3100 于 2026-06-18 合并，把 versioned webhook transport 接入 `govern()` 的 coordinator 路径；页面称相关套件 63 tests 通过，但本阶段没有本地运行，不把该数字写成我方复现。

成熟度判定：

```text
SPECIFIED   = YES
IMPLEMENTED = PARTIAL   （Python reference contract + in-memory store；生产持久化后端未在所查源码中出现）
DEPLOYED    = UNKNOWN
BENCHMARKED = UNKNOWN
```

### 3.6 对本场景的判定

| 问题 | 判定 | 说明 |
|---|---|---|
| action digest 能否绑定 \(\Delta\) | **YES** | 覆盖 subject、resource、operation、parameters、tool schema version。 |
| 审批消费能否防止并发重复执行 | **PARTIAL** | 设计与内存实现支持原子 consume，但未发现真正并发测试和真实持久化后端。 |
| policy/chain version 能否防旧审批 | **YES** | 执行前显式比较。 |
| 撤销发生在审批后、执行前如何处理 | **PARTIAL** | 过期、取消、deny 可处理；撤销状态本身不是 ADR-0030 协议字段，需外部策略系统提供并触发重新决策。 |
| 后端成功是否足以证明生产权限生效 | **NO** | ADR-0030 是审批协议，不观察 IAM 状态。 |
| 可信边界与成本 | **PARTIAL / UNKNOWN** | 增加 schema、durable storage、identity integration 和执行延迟；未给量化基准。 |

---

## 4. OAuth Transaction Tokens

### 4.1 元数据

| 项 | 结果 | 证据 |
|---|---|---|
| 标题 | Transaction Tokens | `FULL TEXT` |
| 版本 | draft-ietf-oauth-transaction-tokens-11 | `FULL TEXT` |
| 日期 | Published 30 July 2026 | `FULL TEXT` |
| 状态 | Internet-Draft；Standards Track intended；Expires 31 January 2027 | `FULL TEXT` |
| 是否 RFC | NO | `FULL TEXT` |
| 实现/部署/性能 | 未见可核实的生产部署或性能数字 | `UNKNOWN` |

### 4.2 claims 与绑定

§9.2：

- REQUIRED：`iat`, `aud`, `exp`, `txn`, `sub`, `scope`, `req_wl`；
- OPTIONAL：`iss`；
- RECOMMENDED：`tctx`, `rctx`。

§9.2.2：`rctx` 描述请求环境上下文，可包含 IP、认证方式、transport 等。  
§9.2.3：`tctx` 包含在 Call Chain 中保持不变的 authorization details，值由 TTS 决定，可来自请求参数或内部计算。示例含 `action`, `ticker`, `quantity`, `customer_type`。  
§6：Txn-Token 预期 short-lived，量级为 minutes or less；只用于调用预期持续时间。

### 4.3 replay 边界

§13.1 明确：

```text
A Txn-Token is not resistant to replay attacks.
```

§13.2：

- `txn` 是唯一交易标识，应在 Trust Domain 内唯一；
- workload 可在接受窗口内存储已见 `txn` 防多次使用；
- 严格执行 single-use check provides very strong protection，但可能不可行；
- 拒绝逻辑限定 same workload；多实例无共享状态时 single-use check 可能不可行。

**结论**：Txn-Token 提供事务上下文绑定和短生命周期，但不等价于全局一次性、跨服务原子消费，更不证明外部状态更新。

---

## 5. 横向结论

| 机制 | 规范/架构 | action-bound | 一次性/并发 | 状态更新 | 成熟度 |
|---|---|---|---|---|---|
| AIMS-01 | `FULL TEXT` | PARTIAL（概念） | PARTIAL（nonce/short-lived） | NO | Draft |
| ADR-0030 | `FULL TEXT` + `IMPLEMENTATION` | YES | PARTIAL（设计 YES，真正并发测试 UNKNOWN） | NO | accepted ADR + Python reference |
| OAuth Txn-Tokens | `FULL TEXT` | PARTIAL（rctx/tctx/txn） | PARTIAL（自身不抗 replay） | NO | Internet-Draft |
| SCITT RFC 9943 | `FULL TEXT` | NO（只绑定声明字节与日志） | NO | NO（不证明声明为真） | RFC |

**最终判断**：AIMS-01 与 ADR-0030 已覆盖本场景中“action-bound approval”的大部分运行时要求；但它们没有、也不声称覆盖生产 IAM 状态真实生效与外部审计者的隐藏独立验证。
