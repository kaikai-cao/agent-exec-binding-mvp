# B.2 — Agent 数据库查询授权与可验证执行的差异化审查

**仓库**：`kaikai-cao/agent-exec-binding-mvp`
**分支**：`b2-agent-db-query-research-audit`
**父提交**：B.1.1 `031eb7bedf62af5f0afa44d8c2d31e088a160af8`
**检索截止**：2026-11-30
**阶段决策**：**NARROW**
**PAPER_GO**：**NO**

---

## 0. 一句话结论

“给 Agent 数据库查询加一个 ZK 证明”不是创新：ZKSQL、PoneglyphDB、TruthTable 等已经覆盖查询执行正确性，CVA、NiyamAI、AgentCap 与数据库 RLS/ABAC 已经覆盖授权或执行端强制。本次未发现完整覆盖“授权正确性 + 查询执行正确性 + 授权—执行—快照联合绑定”的工作；但该缺口只有在隐藏查询/策略属性、恶意工具代理/DB 代理、外部验证者不接受 TEE 单一信任根、且数据库快照 freshness 进入绑定时才成立。若查询公开或只需普通签名拼接，研究贡献不成立。因此结论是 `NARROW`，不是 GO。

---

## 1. 门禁与分支纪律

| 门禁项 | 结果 |
|---|---|
| 工作区 clean | PASS |
| HEAD = B.1.1 `031eb7b` | PASS |
| main = `f304857` | PASS |
| B.1.1 分支仍指向 `031eb7b` | PASS |
| R2.8 = `f115f960` | PASS |
| 目标分支不存在 | PASS |
| 从 B.1.1 创建 `b2-agent-db-query-research-audit` | PASS |

本阶段只新增研究报告与证据材料；未修改 Python/Rust/Halo2 生产代码、测试代码、原始威胁模型或历史阶段报告；未编写电路、未运行性能实验、未生成 proof。

---

## 2. 审查范围与方法

按要求覆盖六类工作：

1. **ZK 数据库查询证明**：ZKSQL、PoneglyphDB、TruthTable、zkQuery。
2. **可信硬件数据库**：VeriDB、EnclaveDB、Cipherbase、MtDB 及代表性 TEE 方案。
3. **传统可验证数据库与 ADS**：vSQL、CorrectDB、Goodrich ADS、GPADS。
4. **数据库访问控制与隐私查询授权**：PostgreSQL RLS/列权限、query modification、ABAC、purpose-based access control、审计与 provenance。
5. **Agent / Data Agent 安全**：Data Agents Under Attack、Authorization assurance review、CVA、AgentCap、Progent、MiniScope、ScopeGate、NiyamAI。
6. **2025–2026 新工作追踪**：V3DB、ZkChainDB、zkCLEAR、VET、Actions with Receipts、Governing Dynamic Capabilities、Proof-of-Guardrail、SecureMCP、RBAC Text-to-SQL benchmark、SeQLean、VeriPIE 等。

证据原则：
- 原文/官方页面优先；摘要级证据标 `ABSTRACT_ONLY`。
- 关键全文核查：ZKSQL、PoneglyphDB、CorrectDB、EnclaveDB、GPADS、ADS、Data Agents、Authorization assurance、CVA、AgentCap、ScopeGate、NiyamAI、VET、Governing Dynamic Capabilities 等。
- TruthTable 与 zkQuery 因官方 PDF 受 Cloudflare/IEEE 访问限制，仍为 `ABSTRACT_ONLY`；因此对其缺失能力不作强 NO 判断。
- 每个 YES/PARTIAL 在矩阵中附 W-ID 与章节/页码/定理/实现位置。

---

## 3. A/B/C 三命题的关键区分

- **A Authorization correctness**：Agent/主体是否有权执行查询。
- **B Query execution correctness**：结果是否是指定查询在承诺/认证数据库上的正确执行。
- **C Authorization–execution binding**：实际执行的查询是否就是被授权的那一个，并在同一上下文、策略版本、nonce 与快照下发生。

核心判断：`A ∧ B ⇏ C`。授权证明与查询证明若不共享同一 witness 或承诺，恶意代理可拼接“被授权查询的授权证明”和“另一个查询的正确执行证明”。

---

## 4. 相关工作结论

### 4.1 ZK 数据库查询证明

- **ZKSQL (W1，全文)**：查询与 DAG 公开，证明数据所有者对承诺库的正确执行；无 Agent/授权/恶意执行代理模型。
- **PoneglyphDB (W2，全文)**：客户端提交查询，host 是否回答由其控制；访问控制明确需外部组合；无 Agent/会话/能力绑定；更新仅 future work。
- **TruthTable (W3，摘要)**：摘要明确是 verifier 指定 SQL 在 prover 承诺库上的正确执行；17/22 TPC-H，55 s/32 ms/24 kB；全文未取得。
- **zkQuery (W4，摘要)**：公开验证任意查询 + ZK confidentiality；摘要未说明隐藏对象与绑定关系。

**判断**：B 线成熟；不证明 A/C。

### 4.2 TEE 与传统可验证 DB

- **CorrectDB (W7，全文)**：ADS + VO 保证正确/完整；签名绑定 `Cid‖Qc‖Nonce`；信任 SCPU；无 Agent 委托/策略版本。
- **EnclaveDB (W10，全文)**：远程证明 + measurement + 公钥白名单 + 预定义存储过程访问控制；有日志 freshness；侧信道/DoS 排除，动态授权为未来工作。
- **MtDB (W32)**：SGX 内策略改写查询并合并执行；是 TEE 结构绑定，不是对外密码学联合证明。
- **ADS (W8/W9)**：查询结果认证与查询自由变量–digest agreement，不含授权主体。

**判断**：执行端授权和查询认证已有成熟机制；TEE 绑定依赖硬件信任根，不等于对外可验证 A+B+C。

### 4.3 Agent 授权与数据库访问控制

- **CVA (W14，全文)**：principal/request/context/policy ZK 授权证明；runtime execution binding 明确 Open。
- **AgentCap (W15)/ScopeGate (W18)/NiyamAI (W19)**：能力令牌、参数级 PDP/PEP、策略证明后执行；均在工具/网关边界，不证明 DB 查询结果。
- **Data Agents Under Attack (W12，全文)**：共享 DB 账号导致 DB 看不到真实用户；组合披露是会话级属性。
- **PostgreSQL RLS (W40，全文)**：策略在 DB 内逐行强制，无策略默认拒绝；列级权限由 DBMS 执行。

**判断**：DB 执行端授权能力已存在；真实缺口是身份传播、策略版本/撤销传播与跨层证据链，而不是“DB 没有强制”。

### 4.4 2025–2026 新工作

- **V3DB (W21)**：承诺快照 + audit-on-demand，最接近新鲜度桥梁，但无 Agent 授权。
- **VET (W24)**：可验证执行轨迹与 AID，明确缺 freshness。
- **Governing Dynamic Capabilities (W25)**：G1/G2/G3 区分能力完整性、行为可验证与审计；SNARK 贡献隐私，TEE 贡献行为验证。
- **Actions with Receipts (W26)**：claim/source/prefix/version/access 收据绑定，但无策略证明和 DB 查询证明。
- **NiyamAI (W19)**：A + 执行前门控，是最接近 A/C 的 ZK 工作，但不证明 B。

**未发现完整 A+B+C 的原始研究**；结论限定于本次检索路径与可核验资料范围。

---

## 5. 比较矩阵与威胁模型

完整矩阵见：
- `results/B2/related-work-matrix.md`：七维方案矩阵，每个 YES/PARTIAL 附 W-ID 与证据定位。
- `results/B2/threat-model-matrix.md`：七类对手矩阵，明确各工作信任谁、保护谁、不抵御谁。

关键横向结论：
1. B 线成熟：W1/W2/W6/W7/W8/W9/W21 覆盖查询/结果认证。
2. A 线成熟：W14/W15/W19/W40 覆盖授权证明与执行端强制。
3. C 线分散：W7/W10/W24/W25/W26/W32 部分覆盖，但分别依赖 TEE、静态白名单、收据或轨迹，未形成对外可验证联合证明。
4. 恶意 DB 服务商与恶意工具适配器是不同对手；现有工作通常只覆盖其中一类。

---

## 6. 三个候选切口与证伪

| 候选 | 结果 | 理由 |
|---|---|---|
| C1 授权查询与实际执行查询绑定 | NARROW（单独不 GO） | 公开查询下退化为 policy hash + 签名；隐藏查询下才需要共享 witness |
| C2 隐私保护 Agent 数据库授权验证 | 单独 NO-GO | 与 CVA/NiyamAI 高度重叠，且不解决 B/C |
| C3 授权查询 + 认证快照/结果证明组合 | 主切口，但仍 NARROW | 只有加入隐藏 witness、快照 freshness 和恶意代理边界才非拼接 |

证伪分析见 `results/B2/falsification-analysis.md`。关键失败条件：
- 查询公开；
- 授权方可信；
- DB 快照 freshness 已可信；
- 只需 TEE；
- 只是 CVA + TruthTable/PoneglyphDB 的公开承诺拼接；
- 没有产生新的安全性质或可量化权衡。

---

## 7. ZKP 必要性

ZKP 不是普遍必要。

| 场景 | 结论 |
|---|---|
| 查询公开、验证者是查询指定者 | 签名 + 承诺 + 查询证明足够；ZKP 无实质增量 |
| 组织信任授权方 | commitment 足够；ZKP 增量消失 |
| DB 执行端已按真实用户强制且结果可验证 | 额外密码学绑定价值下降 |
| 必须依赖 TEE 证明外部副作用 | ZKP 只解决隐私/关系证明部分 |
| 隐藏查询/策略属性 + 不信授权方 + 外部验证者 + 快照绑定 | ZKP 可能不可替代 |

详见 `results/B2/zkp-necessity-analysis.md`。

---

## 8. 最终决策：NARROW

### 不是 GO
B 线、A 线已成熟；剩余问题可能只是组件拼接；TruthTable/zkQuery 全文未取得；未定义可验证方案与安全性质。

### 不是 PIVOT
存在明确但未完整覆盖的跨层断层：CVA 的 C Open，ZK 查询证明无 A/C，TEE/收据只部分覆盖且信任假设不同。

### 不是 NO-GO
未发现完整覆盖 A+B+C 且同时满足隐藏性、恶意代理、快照 freshness 与外部可验证的工作；不能把“未发现”写成“证明不存在”。

### 保留的窄问题

> 在不可信工具适配器或 DB 代理下，外部验证者不获知完整 SQL 查询、关键参数、Agent 身份或策略属性，但仍需验证：某隐藏查询实例既满足授权策略，又在指定数据库快照上被正确执行，且同一会话 nonce、策略版本与快照承诺未被替换或重放。

该问题只有在满足 `falsification-analysis.md` 第 4 节六项条件时才值得继续；否则降级为 NO-GO。

---

## 9. 结论边界

本阶段不得被写成：

- 已证明研究创新；
- PAPER_GO；
- 已发现完整空白；
- 已有方案完全覆盖；
- TruthTable/zkQuery 已全文核查；
- TEE 或 ZKP 已解决 Agent 数据库授权执行绑定；
- 当前项目具备端到端实现。

本阶段完成的是：把宽泛候选收缩为可证伪的窄问题，并明确在哪些条件下它不再成立。

---

## 10. 交付文件索引

- `reports/B2-agent-db-query-research-audit.md`（本文件）
- `results/B2/related-work-matrix.md`
- `results/B2/threat-model-matrix.md`
- `results/B2/authorization-execution-gap.md`
- `results/B2/three-research-candidates.md`
- `results/B2/zkp-necessity-analysis.md`
- `results/B2/falsification-analysis.md`
- `results/B2/research-decision.md`
- `results/B2/primary-source-index.md`
- `results/B2/sha256.txt`

---

## 11. 停止点

提交、推送并核验远端 SHA 后停止，等待用户独立审查；不自动启动任何实现阶段。
