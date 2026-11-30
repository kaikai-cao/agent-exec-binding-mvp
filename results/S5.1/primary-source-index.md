# S5.1 — 原始资料索引

**阶段**：S5.1 高影响 Agent 权限变更联合信任审查  
**基线**：`fc1d5cd2aef480156c105bf05d83fab9d87c413d`  
**分支**：`s5-1-high-impact-agent-policy-change-audit`  
**日期**：2026-11-30  
**纪律**：只读研究审查；未修改生产代码、测试、协议、电路或历史报告；未启动 proof；未做新性能实验。

---

## 0. 证据等级

- `FULL TEXT`：本阶段实际读取原文全文或相关完整章节，可定位章节、公式、字段、源码路径或测试名。
- `ABSTRACT`：仅官方摘要或元数据；不单独承担强结论。
- `IMPLEMENTATION`：读取公开仓库源代码与测试，或仓库既有原始实验产物。
- `DEPLOYED`：仅在有可核实真实部署证据时使用。
- `BENCHMARKED`：仅在有可核实性能测量时使用；必须说明测量对象与单位。
- `INFERRED`：本阶段基于事实推导，不能冒充文献事实。
- `UNKNOWN`：材料不足，按未知处理，不写成“论文没有”。

---

## S1 — IETF AIMS-01

- **标题**：AI Identity Management System
- **版本**：`draft-ietf-wimse-aims-01`
- **日期**：November 2026（用户任务包给出 2026-11-02；本次文档页显示到月份）
- **状态**：Internet-Draft；Expires 6 May 2027；work in progress；不是 RFC
- **URL**：https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-01
- **等级**：`FULL TEXT`
- **关键定位**：
  - §4 Agent 是 workload；代表用户/系统时需 delegation 并保留授权上下文；
  - §5 AIMS 是 conceptual model，不是单一产品/协议/部署架构；
  - §6–7 WIMSE identifier 与 credentials；
  - §10.2–10.4 OAuth 2.0 delegated authorization、access token、policy-based decision、sender-constraining；
  - §10.6 Transaction Tokens 的 caller context、transaction context、unique id、downscoped token、scope never exceed input、short-lived；
  - §10.8 Human in the Loop；CIBA；本地 UI confirmation 不构成授权；mid-execution confirmation 需额外设计；
  - §10.10 最小 scope 与 down-scoped tokens；
  - §11 监控、撤销后不得继续用缓存授权；
- **成熟度**：`SPECIFIED=YES / IMPLEMENTED=UNKNOWN / DEPLOYED=UNKNOWN / BENCHMARKED=NO`
- **用途**：概念与标准生态基线；不视为正式标准或实现证明。

---

## S2 — Microsoft ADR-0030

- **标题**：ADR 0030: Use an action-bound, fail-closed approval protocol
- **状态**：accepted
- **日期**：2026-06-11
- **URL**：https://microsoft.github.io/agent-governance-toolkit/adr/0030-action-bound-approval-protocol
- **等级**：`FULL TEXT` + `IMPLEMENTATION`
- **源码版本只读锁定**：`microsoft/agent-governance-toolkit` main snapshot `3233be2338816257700a8dbdf531a21b9f359582`
- **关键源码路径**：
  - `agent-governance-python/agent-mesh/src/agentmesh/governance/approval_protocol/binding.py`
  - `agent-governance-python/agent-mesh/src/agentmesh/governance/approval_protocol/coordinator.py`
  - `agent-governance-python/agent-mesh/src/agentmesh/governance/approval_protocol/store.py`
  - `agent-governance-python/agent-mesh/tests/test_approval_protocol.py`
  - `agent-governance-python/agent-mesh/tests/test_govern_approval_coordinator.py`
- **关键事实**：
  - `ActionBinding` 字段：schema_version、operation、agent_id、subject_id、target(tool_name/tool_schema_version/resource)、parameters；
  - `digest()` = `sha256_jcs(to_canonical())`；
  - `validate_for_execution()` 原子重校 terminal allow、expired/cancelled/consumed、action digest、policy version、chain version、chain integrity、one-time consume；
  - `ApprovalStore` 是 Protocol；可见具体实现为 `InMemoryApprovalStore`，使用 `threading.RLock`；
  - `test_approval_protocol.py` 33 个测试函数，覆盖 digest/version/expiry/deny/tamper/advisory/顺序 consume 等；
  - `test_govern_approval_coordinator.py` 覆盖 govern 集成、approved/rejected、unpermitted identity、zero TTL、审计关联、参数变化 digest、legacy path；
  - 未发现真正并发测试；生产 durable backend 未在所查源码中出现；
  - PR #3100 于 2026-06-18 合并，把 versioned webhook transport 接入 coordinator；页面称相关套件 63 tests，本阶段未本地复现。
- **成熟度**：`SPECIFIED=YES / IMPLEMENTED=PARTIAL / DEPLOYED=UNKNOWN / BENCHMARKED=UNKNOWN`
- **用途**：运行时 action-bound approval 最强可实现基线。

---

## S3 — OAuth Transaction Tokens

- **标题**：Transaction Tokens
- **版本**：`draft-ietf-oauth-transaction-tokens-11`
- **日期**：Published 30 July 2026；Expires 31 January 2027
- **状态**：Internet-Draft；Standards Track intended；不是 RFC
- **URL**：https://datatracker.ietf.org/doc/html/draft-ietf-oauth-transaction-tokens
- **等级**：`FULL TEXT`（相关章节）
- **关键定位**：
  - §6 lifetime：minutes or less；仅用于调用预期持续时间；
  - §9.2 claims：`iat/aud/exp/txn/sub/scope/req_wl` REQUIRED，`iss` OPTIONAL，`rctx/tctx` RECOMMENDED；
  - §9.2.2 `rctx` 请求环境上下文；
  - §9.2.3 `tctx` Call Chain 中不变的 authorization details；
  - §13.1 `A Txn-Token is not resistant to replay attacks.`；
  - §13.2 workload 可记录 `txn` 防多次使用；多实例无共享状态时可能不可行；拒绝逻辑限定 same workload。
- **成熟度**：`SPECIFIED=YES / IMPLEMENTED=UNKNOWN / DEPLOYED=UNKNOWN / BENCHMARKED=NO`
- **用途**：事务上下文和短生命周期基线；不视为天然一次性凭证。

---

## S4 — RFC 9943 SCITT

- **标题**：Security Consideration for Transparent Systems / SCITT
- **版本**：RFC 9943
- **URL**：https://www.rfc-editor.org/rfc/rfc9943.txt
- **等级**：`FULL TEXT`
- **关键定位**：
  - §3 Receipt：`signed proofs of VDS properties`；
  - §4 Receipt 证明 Signed Statement 已注册并包含在 TS 的 VDS；可离线验证；
  - §5.1.3 VDS append-only、non-equivocation、replayability；
  - §6.3 TS 必须先注册 Statement 再释放 Receipt；
  - §7.1 RP 必须信任至少一个 Receipt Issuer 的 verification key/certificate 及关联身份；
  - §9.2 Issuer 可有意/无意做 false Statement；注册只证明 Statement 由 Issuer 产生；
  - §9.3 Issuer 可不提交全部 Statement；RP 不应接受找不到可信 TS Receipt 的 Statement。
- **说明**：本次 RFC 9943 文本中相关 MUST 位于 §7.1；不沿用早前文件中对 §8.3 的定位。
- **用途**：执行证据对照；只证明日志注册/包含，不证明声明为真或生产副作用发生。

---

## S5 — DelegateGuard

- **标题**：DelegateGuard: Purpose-Bound Capabilities for Delegated LLM Agent Workflows
- **版本**：arXiv:2610.16005v1
- **等级**：`FULL TEXT`（承接 PIVOT-1.1）
- **关键定位**：
  - §3.2 grant `G=<h,p,L,O,S,d,r>`；
  - §3.4 Eq.(3) 授权谓词；
  - §3.5 Eq.(4) purpose/labels/operations/sinks/depth 五维衰减；
  - §3.6 subtree revocation；
  - §4.1–4.2 覆盖 tool calls、memory writes、inter-agent messages、delegation requests；
  - §5.6 Proposition 1：authorized 且 externally observable sink 上，内容/数量盲的能力监控器不能阻止泄露；
  - §5.8 per-decision 1–2 μs，median over 20,000 repetitions，set-membership，不是端到端。
- **用途**：运行时能力门控与内容治理边界。

---

## S6 — AgentCap

- **标题**：AgentCap: Capability-Based Runtime Authorization for Secure LLM Agent Execution
- **版本**：arXiv:2611.00729
- **等级**：`FULL TEXT`（承接 PIVOT-1.1）
- **关键定位**：session-bound parent-child 委托；Ed25519/JWT token；action/resource/budget/expiry/depth 约束；可信网关执行；不隐藏 principal/链；不证明外部副作用。
- **用途**：Agent 运行时能力第二基线。

---

## S7 — Macaroons / OCAP / SPKI

- Macaroons NDSS 2014：`FULL TEXT`（承接 PIVOT-1.1）；HMAC caveat 链，派只能增加约束。
- OCAP / Robust Composition：`FULL TEXT`；引用即权限与 attenuation，membrane 撤销。
- SPKI/SDSI RFC 2693、Proxy Certificate RFC 3820：`FULL TEXT`；公开主体与授权字符串链、有效期/CRL/revalidation。
- **用途**：传统能力与委托凭证基线。

---

## S8 — BCCKLS DAC 与近邻

- **BCCKLS DAC**：CRYPTO 2009，`FULL TEXT`（承接 PIVOT-1.1）；匿名 level-L 委托链、陌生人验证、unforgeability。
- **DAAC-CR / Bruse 2022 / Constant-Size DAC**：`ABSTRACT`；只作近邻补证，不单独承担强结论。
- **用途**：隐私委托凭证关系层基线；不夸大预算、语义偏序或执行能力。

---

## S9 — ZKM base 与 ZKM Non-Financial Profiles

- **ZKM base spec v0.1.0-draft**：`FULL TEXT`（承接 PIVOT-1.1）；Noir/UltraHonk(BN254)；隐藏 principal/cap/history；stranger verifiability；cap conservation；principal-only revocation；base issuance self-issued；custody threat model；无性能数字。
- **ZKM-NF v0.1.0-draft Revision 8**：`FULL TEXT`；所有 non-financial profiles `reserved`；filing/merging 不授权实现或部署；`fc-08` 低熵字段 blinding；mandate proof necessary but never sufficient；authority consumption not effects；无 arbitrary-effect exactly-once。
- **成熟度**：base `SPECIFIED=YES / IMPLEMENTED=PARTIAL / DEPLOYED=UNKNOWN/NO / BENCHMARKED=UNKNOWN/NO`；NF `SPECIFIED=YES / IMPLEMENTED=UNKNOWN / DEPLOYED=NO / BENCHMARKED=UNKNOWN`。
- **用途**：隐私关系和状态守恒设计基线；不视为部署系统。

---

## S10 — CVA

- **标题**：Cryptographically verifiable authorization for autonomous AI agents: a falsifiable hypothesis and proof of concept
- **版本**：Front. Comput. Sci. 8:1966725, 2026-09-24
- **等级**：`FULL TEXT`（承接 B.1 / PIVOT-1.1）
- **关键定位**：Eq.(8) 分离 identity/authorization/execution evidence；Eq.(3) delegate 不蕴含具体请求授权；Groth16/Circom/snarkjs/bn128 PoC；context binding 与 runtime execution binding Open；无 benchmark、无部署。
- **成熟度**：`SPECIFIED=YES / IMPLEMENTED=PARTIAL / DEPLOYED=UNKNOWN/NO / BENCHMARKED=NO`。
- **用途**：问题定义与证据分离基线。

---

## S11 — B.1.1 本地原始实验

- **路径**：`reports/B1.1-execution-trust-anchor-audit.md`、`results/B1.1/e2-results.csv`、`results/B1.1/e2-metrics.md`
- **等级**：`IMPLEMENTATION`
- **事实**：E2.2 100/100 合法密钥签出自洽虚假回执，网关 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0。
- **边界**：测试夹具与 T1 模型，不是生产漏洞；证明回执有效不等于执行真实。

---

## S12 — R6 B1/B2 既有工程资产

- **仓库**：`kaikai-cao/r6-halo2-global-policy`
- **等级**：`IMPLEMENTATION`（只读引用本仓库既有结论，不修改、不复制代码、不启动新实验）
- **用途**：状态转换证明设计比较；不等于 Agent 授权证明或生产 IAM 生效证明。
- **边界**：不把 R6 SMT/Halo2 电路直接外推为本场景完整信任链。

---

## 覆盖与限制

1. AIMS-01、ADR-0030、OAuth Txn-Tokens、SCITT 为本阶段新增一手核查重点。
2. ADR-0030 的源码事实来自公开 main 快照；未本地运行测试，未核查生产部署。
3. ZKM-NF 非金融 profile 仍 `reserved`，不能写成可部署系统。
4. CVA/ZKM/AIMS/Txn-Tokens 均无本场景 proof 或系统性能数字。
5. 本阶段没有新实验；所有数字来自一手资料或仓库既有原始产物。
