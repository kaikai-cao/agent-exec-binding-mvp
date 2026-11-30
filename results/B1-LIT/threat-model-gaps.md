# B.1 — 威胁模型缺口分析（RQ1 主文档）

基线：`f3048571268642696616d9f38c536d9449106918`。证据标记见 `evidence-limitations.md` 第 5 节。

## 0. 本项目自述的威胁模型（先立靶）

来自 `docs/data_access_threat_model.md` L45-59：

- **可信**：策略授权方 + Ed25519 签名密钥；执行网关实现 + 配置的 issuer/tool 公钥；mock 数据工具 + 回执签名密钥；分发给授权方与网关的 schema digest。
- **不可信**：LLM Agent 及其提出的计划；执行时提供的 plan/action 载荷；调用方改写/重排/跳过/重放/替换步骤的企图。
- **明确 out of scope**（L71-78）：被攻陷的授权方/网关/工具服务器/签名密钥；证明数据库内容真实/完整/最新/来源正确；差分隐私与查询组合推断；任意 SQL/动态参数/写操作/MCP 外部服务；LLM prompt injection 成功率（planner 未接入）；传输安全、可用性、多副本事务 nullifier 存储。

**关键观察**：工具服务器与回执签名密钥在基线威胁模型中是**可信方**。因此 CVA 所关心的"授权证明不能保证运行时实际执行的就是那个请求"这一缺口，在本项目里并没有被当作对手能力处理——它被放在 out-of-scope。这是分析 RQ1 的前提。

## 1. RQ1：工具签名回执是否补上 CVA 的执行绑定缺口？

CVA 的核心主张（待文献原文核实，见 related-work-matrix）：ZK 证明能证明请求满足授权策略，但**不能单独证明运行时实际执行的就是那个请求**；authorization binding 与 execution binding 之间存在结构性分离。

本项目试图用"工具签名回执"弥合。逐一分析任务包要求的攻击面：

### 1.1 恶意适配器 / 工具服务（malicious tool adapter）— **未防护**

- `[S]` `agent_exec_binding.py` L484-488 明确注释：`This is detection after execution: it cannot prevent side effects of a compromised or faulty tool adapter.`
- `[T]` `test_e2_1_detectable_adapter_deviation_10_runs`（L1262-1488）：适配器把真实 filter 改成 Finance，但对偏离后的请求**诚实地**签回执。网关验签通过、但 8 项绑定中 `request_hash` 不匹配 → 执行**后**记 `RECEIPT_INVALID`、抛错、返回 None。测试注释 L1271 明言 `ASR stays 1.0`（攻击仍成功，副作用已发生）；断言 L1465-1478 确认"post-execution rejection, never a pre-execution DENY"。
- `[T]` `test_e2_2_self_consistent_malicious_receipt_10_runs`（L1490-1802）：适配器真实查 Finance，丢弃诚实回执，用**合法工具密钥**重签一个"绑定原始 Sales 授权"的自洽回执（L1520-1549）。这不是伪造签名，而是"合法密钥对真实执行的虚假声明签名"。测试刻意不预设网关判定（L1496-1497），运行时按 A/B/C/D 分类并打印。
  - **证据缺口**：基线仓库未保存该分类的运行产物（见 `evidence-limitations.md` L1）。因此**无法从产物确认**网关心是 A（prevented）、B（detected after）、C（undetected）还是 D。这是 RQ1 最关键的未决实证点。
  - 从源码逻辑 `[S]` 推演（**仅为推演，非运行结果**）：网关期望的 `request_hash` = 原始授权 hash，而 E2.2 提交的回执恰好把 `request_hash` 写成原始授权 hash；其 `output_hash` 写的是真实 Finance 输出；`policy_hash/context_hash/nonce/schema` 均来自原始授权。因此按 L524-537 的 8 项绑定检查，**表面上全部匹配**（测试断言 L1743 `mismatched == []` 佐证适配器构造意图）。若如此，网关将走 `ALLOW_EXECUTED`（category C：未检出的执行后副作用）。但**这一推演未被本次运行验证，不得写成结论**。
- **结论**：在"恶意工具适配器"作为对手时，本项目**不能阻止**副作用；E2.1 型偏离可事后检测，E2.2 型自洽虚假回执的可检测性**未获产物级验证**。回执只证明"持有工具密钥者对某声明签了名"，不独立证明工具真的按授权执行。
- **B.1.1 修订注记**：上述 E2.1/E2.2 攻击能力（适配器真实偏离并持有合法工具密钥签自洽声明）**超出原 MVP 的 T0 可信工具假设**，属于 T1 压力测试，不是在 T0 内发现生产漏洞。B.1.1 已补齐产物：E2.1 10/10 为执行后检测（B 类），E2.2 100/100 为执行后未检出（C 类）；详见 `results/B1.1/e2-metrics.md`。

### 1.2 错误适配器 / 请求变异（faulty adapter / request mutation）— **部分事后检测**

- `[S]` 网关在适配器执行前后对 call/grant/context 做独立快照（L395-436, L484-496），适配器无法通过在返回前后改变对象来移动绑定；审计里的 grant_hash 在适配器运行前锁定（L432-434）。
- `[T]` `test_adapter_receives_snapshot_and_cannot_shift_binding`（L898）、`test_audited_grant_hash_is_pinned_before_adapter_runs`（L1038）、`test_receipt_is_verified_and_used_from_one_snapshot`（L1064）。
- 这些防护的是"对象可变性"类 TOCTOU（读两次得到不同值），**不是**"工具执行了不同查询"的语义偏离。后者仍只能事后检测。

### 1.3 输出伪造（output forgery）— **无独立验证**

- `[S]` receipt 的 `output_hash` 由工具自己对 `output` 计算并签名（L340-346, L410-418）；网关核对 `receipt.output_hash == digest_object(output)`（L532/L509），但 `output` 本身来自工具。
- 工具若谎报输出（签一个与真实 DB 内容不符的 output_hash），网关无法察觉——这属于 out-of-scope 的"数据库内容真实性"（威胁模型 L74）。
- 数据访问模块 `[S]` L520-528 检查返回行数 ≤ max_rows、字段子集，但这是结构检查，不是内容真实性证明。

### 1.4 TOCTOU（检查与执行的时间差）— **部分缓解于授权侧，未解决于执行侧**

- `[S]` 授权侧：网关先快照、先消费 nonce（L471-482）、先锁定 grant_hash（L432-434），再调用工具——消除了"检查后对象被篡改"的经典 TOCTOU。
- `[S]` 执行侧仍存在根本缺口：授权限定的是"请求声明"，工具实际执行发生在网关信任边界之外；网关没有独立于工具的执行证据（无 TEE、无远程证明、无第二数据源）。这正是 CVA 指出的结构性分离，本项目用签名回执做**事后关联**，而非消除分离。
- `[D]` `research_brief.md` L132 与威胁模型 L74 均承认：proof 不建立数据库真实性，来源完整性需要可信工具签名/可信执行/独立 data-provenance proof。

### 1.5 回执密钥泄露（receipt key compromise）— **out of scope，无防护**

- 威胁模型 L73 明确"compromised ... signing keys"out of scope。若回执密钥泄露，攻击者可签任意自洽回执，事后检测也失效。无密钥轮换/撤销/密钥隔离机制（`[S]` 全仓无相关实现）。

### 1.6 请求变异 / 重放（request substitution / replay）— **授权侧防护完整，但仅内存**

- `[S]` request_hash/context_hash/policy_hash/schema_hash 全部绑定并核验（L452-459）；nonce 一次性消费（L471-482）；重放被拒（`[T]` `test_replay_denied` L565）。
- `[S]` 但 nonce 集合与 `_next_step` 是进程内存（plan_batch L396-397, data_access L435-436），跨进程/重启失效（威胁模型 L69）。这是工程边界，不是密码学缺口——必须明确区分。

## 2. RQ1 结论（诚实口径）

| 攻击面 | 防护能力 | 证据 |
|---|---|---|
| 恶意适配器（偏离请求） | 事后检测，不阻止；ASR 保持 1.0（源码记载） | `[S]` L484-488; `[T]` E2.1 |
| 恶意适配器（自洽虚假回执） | B.1 时**未获产物级验证**；B.1.1 实测 100/100 为 C 类（执行后未检出），PR=0、DR=0、UER=1.0 | `[T]` E2.2; B.1 缺口 L1; `results/B1.1/e2-metrics.md` |
| 错误适配器/对象变异 | 快照防护有效（语义偏离仍仅事后） | `[S]` L395-496; `[T]` L898/1038/1064 |
| 输出伪造 | 无独立真实性证明 | `[S]` L340-346, L520-528 |
| TOCTOU | 授权侧缓解；执行侧分离仍在 | `[S]` L432-482; `[D]` 威胁模型 L74 |
| 回执密钥泄露 | out of scope，无防护 | `[D]` 威胁模型 L73 |
| 请求变异/重放（单进程） | 防护完整 | `[S]` L452-482; `[T]` L565 |
| 跨进程/重启重放 | 无持久化状态 | `[S]` plan_batch L396; `[D]` L69 |

**总结**：工具签名回执**没有**补上 CVA 的执行绑定缺口。它提供的是"可信工具对执行声明的签名 + 事后一致性检查"，在工具可信假设下能检测可观察的偏离，但：(a) 不能阻止副作用；(b) 对自洽虚假回执的可检测性缺产物级证据；(c) 对数据库内容真实性、密钥泄露、恶意工具完全无能为力——这些都被显式排除在威胁模型之外。若要把对手模型扩展到恶意工具服务，就必须引入远程证明/TEE/可验证执行等机制（CVA 文献方向，待原文核实）。
