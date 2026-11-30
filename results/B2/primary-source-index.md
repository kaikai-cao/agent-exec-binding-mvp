# B.2 — 原始资料索引（检索截止 2026-11-30）

**用途**：为 `related-work-matrix.md`、`threat-model-matrix.md` 与主报告提供可追溯的 W-ID 与证据等级。
**证据等级**：
- `FULL_TEXT_VERIFIED`：取得官方/正式全文或可索引正文并核对具体章节；若只逐字核对部分章节，标注 `(LIMITED)`。
- `ABSTRACT_ONLY`：仅取得官方摘要/元数据/索引片段；不得冒充全文。
- `NOT_FOUND`：未取得可核验原文。

> 本文只记录原始论文/官方规范/官方文档；二手报道只作线索，不作为 YES/PARTIAL 的唯一依据。

---

## W1 — ZKSQL

- **标题**：ZKSQL: Verifiable and Efficient Query Evaluation with Zero-Knowledge Proofs
- **作者**：Xiling Li, Chenkai Weng, Yongxin Xu, Xiao Wang, Jennie Rogers
- **年份/状态**：2023，PVLDB 16(8):1804–1816，正式发表
- **标识**：DOI 10.14778/3594512.3594513
- **URL**：https://www.vldb.org/pvldb/vol16/p1804-li.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§1 p.1804；§3.1 p.1807；§4.1 Theorems 4.1–4.2 pp.1810–1811；§5.4 p.1814；Table 3 p.1813
- **关键事实**：查询与 DAG 为双方公开输入；证明数据所有者对承诺库的查询执行正确；无 Agent/授权/委托/恶意执行代理模型。

## W2 — PoneglyphDB

- **标题**：PoneglyphDB: Efficient Non-interactive Zero-Knowledge Proofs for Arbitrary SQL-Query Verification
- **作者**：Binbin Gu, Juncheng Fang, Faisal Nawab
- **年份/状态**：2025，SIGMOD / PACMMOD 3(1), Article 63，正式发表
- **标识**：DOI 10.1145/3709713；arXiv:2411.15031
- **URL**：https://arxiv.org/pdf/2411.15031 ；https://par.nsf.gov/servlets/purl/10611627
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§1 p.1；§3.1–3.3 pp.3–4；§3.4 p.5；§5.4 Table 4 p.13
- **关键事实**：证明者对承诺库执行查询；客户端验证结果；访问控制明确需外部组合；Merkle 更新仅为 future work；无 Agent/会话/能力绑定。

## W3 — TruthTable

- **标题**：TruthTable: A Verifiable Query Engine
- **作者**：Bharath Namboothiry, Alireza Shirzad, Spencer Solit, Ryan Marcus, Pratyush Mishra
- **年份/状态**：2026，IACR ePrint 2026/1260，preprint
- **URL**：https://eprint.iacr.org/2026/1260
- **等级**：`ABSTRACT_ONLY`
- **证据定位**：官方摘要；Stanford Security Seminar 摘要（https://crypto.stanford.edu/seclab/sem-25-26/namboothiry.html）仅作辅助
- **访问限制**：官方 PDF 多次请求返回 Cloudflare `Just a moment...`；备用 URL 亦失败。未取得正文，不得声称全文核查。
- **关键事实（摘要级）**：证明 verifier 指定 SQL 在 prover 承诺库上的正确执行；17/22 TPC-H；百万行平均 proving 55 s、verify 32 ms、proof 24 kB；未提及 Agent/授权/策略执行绑定。

## W4 — zkQuery

- **标题**：Verifiable Arbitrary Queries With Zero Knowledge Confidentiality in Decentralized Storage
- **作者**：Haodi Wang, Yu Guo, Rongfang Bie, Xiaohua Jia
- **年份/状态**：2024，IEEE TIFS 19:1071–1085，正式发表
- **标识**：DOI 10.1109/TIFS.2023.3330305
- **URL**：https://dl.acm.org/doi/abs/10.1109/TIFS.2023.3330305
- **等级**：`ABSTRACT_ONLY`
- **证据定位**：官方/机构摘要页
- **关键事实（摘要级）**：任意查询结果公开验证 + ZK confidentiality + 链上对数验证；摘要未说明查询隐藏对象、授权绑定或 Agent 角色。

## W5 — VeriDB

- **标题**：VeriDB: An SGX-based Verifiable Database
- **作者**：Wenchao Zhou, Yifan Cai, Yanqing Peng, Sheng Wang, Ke Ma, Feifei Li
- **年份/状态**：2021，SIGMOD 2021，pp.2182–2194
- **标识**：DOI 10.1145/3448016.3457308
- **URL**：https://users.cs.utah.edu/~lifeifei/papers/veridb-sigmod21.pdf
- **等级**：`FULL_TEXT_VERIFIED (LIMITED)`（逐字覆盖 §1–§2.2 开头；§3–§8 UNKNOWN）
- **证据定位**：§1 p.2182；§2.1 p.2183
- **关键事实**：查询引擎在 SGX enclave；离线内存完整性检查；远程证明为 SGX 通用能力；核查范围内未见客户端授权/Agent 绑定。

## W6 — vSQL

- **标题**：vSQL: Verifying Arbitrary SQL Queries over Dynamic Outsourced Databases
- **作者**：Yupeng Zhang, Daniel Genkin, Jonathan Katz, Dimitrios Papadopoulos, Charalampos Papamanthou
- **年份/状态**：2017，IEEE S&P 2017，pp.863–880
- **标识**：DOI 10.1109/SP.2017.43；IACR ePrint 2017/1145
- **URL**：https://eprint.iacr.org/2017/1145
- **等级**：`ABSTRACT_ONLY`
- **证据定位**：官方 ePrint 摘要；§I.A 索引片段 p.863
- **访问限制**：官方 PDF 被 Cloudflare 拦截；定理编号 UNKNOWN。
- **关键事实（摘要级）**：动态外包库任意 SQL 查询验证；更新返回更新后的 digest；无 Agent/授权证据。

## W7 — CorrectDB

- **标题**：CorrectDB: SQL Engine with Practical Query Authentication
- **作者**：Sumeet Bajaj, Radu Sion
- **年份/状态**：2013，PVLDB 6(7):529–540
- **标识**：DOI 10.14778/2536349.2536353
- **URL**：https://vldb.org/pvldb/vol6/p529-bajaj.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§2.2–2.3 p.529；§3 p.530；§4 p.532；§5.1–5.5 pp.533–534；§5.6 p.534；§5.7 p.535
- **关键事实**：MHT ADS + VO 保证正确性与完整性；SCPU 内可执行访问控制但未给具体策略；签名摘要绑定 `Cid || Qc || Nonce`，非 Agent 身份/策略版本。

## W8 — Goodrich et al. ADS

- **标题**：Authenticated Data Structures for Graph and Geometric Searching
- **作者**：Michael T. Goodrich, Roberto Tamassia, Nikos Triandopoulos, David Cohen
- **年份/状态**：2003，CT-RSA 2003，LNCS 2612，pp.295–313
- **标识**：DOI 10.1007/3-540-36563-x_20
- **URL**：https://cs.brown.edu/cgc/stms/papers/authDataStr.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：Abstract；§1.2；Theorems 12–14 pp.14–15
- **关键事实**：ADS 证明答案与数据所有者意图一致；无授权主体语义。

## W9 — GPADS

- **标题**：Authenticated Data Structures, Generically
- **作者**：Andrew Miller, Michael Hicks, Jonathan Katz, Elaine Shi
- **年份/状态**：2014，POPL 2014，pp.411–423
- **标识**：DOI 10.1145/2535838.2535851
- **URL**：https://www.cs.umd.edu/~mwh/papers/gpads.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：Abstract；§“Client and server agree”，Lemma 3/4，PDF p.7
- **关键事实**：形式化查询自由变量在客户端与服务端的一致性；证明查询语义与承诺数据对齐，不含授权。

## W10 — EnclaveDB

- **标题**：EnclaveDB: A Secure Database using SGX
- **作者**：Christian Priebe, Kapil Vaswani, Manuel Costa
- **年份/状态**：2018，IEEE S&P 2018，pp.264–278
- **标识**：DOI 10.1109/SP.2018.00025
- **URL**：https://www.microsoft.com/en-us/research/wp-content/uploads/2018/02/enclavedb.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§I p.1；§II.A p.2；§III p.3；§V；§VII p.11；§X p.14
- **关键事实**：quote/measurement + 安全通道 + 公钥白名单 + 预定义存储过程访问控制；日志提供 freshness；明确排除侧信道/DoS；动态授权变更为未来工作。

## W11 — Cipherbase

- **标题**：Transaction Processing on Confidential Data using Cipherbase
- **作者**：Arvind Arasu, Ken Eguro, Manas Joglekar, Raghav Kaushik, Donald Kossmann, Ravi Ramamurthy
- **年份/状态**：2015，IEEE ICDE 2015，pp.435–446
- **URL**：https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/cipherbase.pdf
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§I/§III/§IV
- **关键事实**：可信 FPGA module；威胁模型偏 honest-but-curious；远程证明/授权绑定 UNKNOWN；承认访问模式泄露。

## W12 — Data Agents Under Attack

- **标题**：Data Agents Under Attack: Vulnerabilities in LLM-Driven Analytical Systems
- **作者**：Kuncan Wang, Ziting Wang, Peizhuo Lv, Haoyang Li, Guoliang Li, Gao Cong, Wei Dong
- **年份/状态**：2026，arXiv preprint
- **标识**：arXiv:2606.08661
- **URL**：https://arxiv.org/abs/2606.08661 ；https://arxiv.org/html/2606.08661v1
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§3；§4.1–4.3；§5.2.1；§7；§8
- **关键事实**：共享 DB 账号导致 DB 看不到真实用户；策略遗忘、过度权限连接、组合泄漏；未验证参数化查询/预编译细节。

## W13 — Authorization assurance review

- **标题**：Authorization assurance for tool-using LLM agents: a structured review of enforcement semantics and effect-level security evidence
- **作者**：Mohamed Abbas Elmasry
- **年份/状态**：2026，International Journal of Information Security 25:186，正式发表
- **标识**：DOI 10.1007/s10207-026-01343-w
- **URL**：https://link.springer.com/article/10.1007/s10207-026-01343-w
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§1；§5；§7；§8
- **关键事实**：区分策略规定/决策正确/能力缩减/调用拦截/资源侧拒绝；最终状态检查未必编码主体、策略版本、操作序列；无可评估 revocation 主张。

## W14 — CVA

- **标题**：Cryptographically verifiable authorization for autonomous AI agents: a falsifiable hypothesis and proof of concept
- **作者**：M. Llambí-Morillas, D. Fernández-Fernández
- **年份/状态**：2026，Frontiers in Computer Science 8:1966725，正式发表
- **标识**：DOI 10.3389/fcomp.2026.1966725；arXiv:2607.21325
- **URL**：https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1966725/full
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：Abstract；§1 Eq.8；§4.5 Eq.43；§5.2；§6 Eq.56；§7；§8
- **关键事实**：形式化 principal/request/context/policy 授权证明；runtime execution binding 明确 Open；无 DB 查询执行证明。

## W15 — AgentCap

- **标题**：AgentCap: Capability-Based Runtime Authorization for Secure LLM Agent Execution
- **作者**：A. K. K. Suresh, P. Gao
- **年份/状态**：2026，NeurIPS 2026 Agents in the Wild Workshop（non-archival），arXiv
- **标识**：arXiv:2611.00729
- **URL**：https://arxiv.org/abs/2611.00729
- **等级**：`FULL_TEXT_VERIFIED`（Agent 侧能力复核）
- **证据定位**：§3 / Fig.1
- **关键事实**：短时、预算受限 capability token，参数来源检查，工具边界验证；无 DB 查询结果证明。

## W16 — Progent

- **标题**：Progent: Securing AI Agents with Privilege Control
- **年份/状态**：arXiv:2504.11703 v3（2026-05-14），正式状态 UNKNOWN
- **URL**：https://arxiv.org/abs/2504.11703
- **等级**：`FULL_TEXT_VERIFIED`（能力复核）
- **关键事实**：符号策略 + SMT 单调收窄；工具调用前 allow/block；无 DB 执行端绑定。

## W17 — MiniScope

- **标题**：MiniScope: Authorizing Agents with Least-Privilege Permissions
- **年份/状态**：arXiv:2512.11147 v2（2026-10-06），正式状态 UNKNOWN
- **URL**：https://arxiv.org/abs/2512.11147
- **等级**：`FULL_TEXT_VERIFIED (LIMITED)`
- **关键事实**：任务中心分层权限与运行时角色激活；服务/连接器边界，不是 DB 行/列执行端。

## W18 — ScopeGate

- **标题**：Capability Gates Are Not Authorization: Confused-Deputy Failures in LLM Agent Frameworks
- **年份/状态**：2026，arXiv:2606.28679
- **URL**：https://arxiv.org/abs/2606.28679
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§V / Fig.2–3
- **关键事实**：五阶段 PDP/PEP，副作用工具上游逐参数授权；未覆盖 SQL/DB 行列策略。

## W19 — NiyamAI

- **标题**：NiyamAI - An Intent-Bound AI Agent with Cryptographically Verifiable Guardrails using Zero-Knowledge Proofs
- **年份/状态**：2026，arXiv:2608.07167 v2，preprint
- **URL**：https://arxiv.org/abs/2608.07167
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：Abstract；§3.1
- **关键事实**：Intent Contract + SHA-256 commitment；zkSNARK 证明策略评估后才执行；证明 1.7 s / 验证 51 ms / 18.6 kB；无 DB 查询结果证明。

## W20 — Prezta

- **标题**：Prezta: Provable Remote Execution of Zero-Trust Authorization using SNARKs
- **年份/状态**：2026，arXiv:2607.11466 v2，preprint
- **URL**：https://arxiv.org/abs/2607.11466
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：zkVM 评估 XACML 策略并产生简洁授权证明；证明授权决策，不证明授权后数据操作。

## W21 — V3DB

- **标题**：V3DB: Audit-on-Demand Zero-Knowledge Proofs for Verifiable Vector Search over Committed Snapshots
- **年份/状态**：2026，PVLDB 19(10):2604–2616，正式发表
- **标识**：DOI 10.14778/3828612.3828618；arXiv:2603.03065
- **URL**：https://arxiv.org/abs/2603.03065
- **等级**：`FULL_TEXT_VERIFIED`
- **关键事实**：承诺快照上的按需审计、防 stale snapshot replay；面向向量检索，无 Agent 授权绑定。

## W22 — ZkChainDB

- **标题**：ZkChainDB: A Verifiable and Privacy-Preserving SQL Query Engine for Off-Chain Database Using zk-SNARKs and Blockchain
- **年份/状态**：2026，IEEE ICBC 2026，正式会议论文（closed access）
- **标识**：DOI 10.1109/ICBC67748.2026.11575456
- **URL**：https://dblp.org/rec/conf/icbc2/LiWHFW26
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：可验证、隐私保护的 SQL 执行与链上验证；摘要无 Agent/授权绑定。

## W23 — zkCLEAR

- **标题**：Privacy-preserving and Verifiable Causal Prescriptive Analytics
- **年份/状态**：2025/2026，PACMMOD 3(6), Art.350，SIGMOD 2026
- **标识**：DOI 10.1145/3769815
- **URL**：https://dl.acm.org/doi/10.1145/3769815
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：证明处方分析结果有效且不泄露源数据与因果模型；非 Agent 查询授权。

## W24 — VET

- **标题**：VET Your Agent: Towards Host-Independent Autonomy via Verifiable Execution Traces
- **年份/状态**：2025，arXiv:2512.15892，preprint
- **URL**：https://arxiv.org/abs/2512.15892
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：Abstract；§10
- **关键事实**：Agent Identity Document + 组合执行轨迹；明确缺 freshness，可选择披露输出；无 DB 查询证明。

## W25 — Governing Dynamic Capabilities

- **标题**：Governing Dynamic Capabilities: Cryptographic Binding and Reproducibility Verification for AI Agent Tool Use
- **年份/状态**：2026，arXiv:2603.14332 v2，preprint
- **URL**：https://arxiv.org/abs/2603.14332
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：Def.1；§4.1；§4.10
- **关键事实**：G1 能力完整性、G2 行为可验证、G3 交互审计；TEE 满足 G2 但不满足 G1/G3；DV-SNARK 贡献隐私；无 DB 查询执行正确性。

## W26 — Actions with Receipts

- **标题**：Actions with Receipts: Jointly Binding Claims, Evidence, and Execution for Replayable Tool-Agent Auditing
- **年份/状态**：2026，arXiv:2610.00327 v2，preprint
- **URL**：https://arxiv.org/abs/2610.00327
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：claim、source span、执行前缀、版本与访问状态共同绑定；无授权策略证明、无 DB 查询结果证明。

## W27 — Proof-of-Guardrail

- **标题**：Proof-of-Guardrail in AI Agents and What (Not) to Trust from It
- **年份/状态**：2026，arXiv:2603.05786 v2，AI4GOOD Workshop at ICML 2026
- **URL**：https://arxiv.org/abs/2603.05786
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：TEE 签名证明 guardrail 代码执行；警示恶意开发者可越狱 guardrail；非 DB 查询。

## W28 — SecureMCP

- **标题**：SecureMCP: A Policy-Enforced LLM Data Access Framework for AIoT Systems via Model Context Protocol
- **年份/状态**：2026，arXiv:2605.05260
- **URL**：https://arxiv.org/abs/2605.05260
- **等级**：`ABSTRACT_ONLY / 部分正文`
- **关键事实**：RBAC + SQL Interceptor + Risk Filter + DB Isolation；执行前外部策略强制；无可验证证明与查询结果证明。

## W29 — RBAC Text-to-SQL benchmark

- **标题**：Benchmarking Text-to-SQL under Role-Based Access Control
- **年份/状态**：2026，arXiv:2607.22115 v2，Accepted at SIGMOD 2027
- **URL**：https://arxiv.org/abs/2607.22115
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：区分 SQL utility 与 RBAC compliance；RBAC 约束导致性能下降；无密码学证明。

## W30 — ZK-ACE

- **标题**：ZK-ACE: Identity-Centric Zero-Knowledge Authorization for Post-Quantum Blockchain Systems
- **年份/状态**：2026，arXiv:2603.07974 v2
- **URL**：https://arxiv.org/abs/2603.07974
- **等级**：`FULL_TEXT_VERIFIED (LIMITED)`
- **关键事实**：身份绑定 ZK 授权，绑定交易而非 DB 查询；无执行绑定。

## W31 — Aegis Protocol

- **标题**：The Aegis Protocol: A Foundational Security Framework for Autonomous AI Agents
- **年份/状态**：2025，arXiv:2508.19267 v1
- **URL**：https://arxiv.org/pdf/2508.19267v1
- **等级**：`FULL_TEXT_VERIFIED (LIMITED)`
- **关键事实**：提出 Halo2 ZKP 执行策略但自承电路缺陷风险；无 DB 查询证明。

## W32 — MtDB

- **标题**：（IACR ePrint 2025/2034 / IEEE Blockchain 2025 的 SGX 策略数据库系统）
- **年份/状态**：2025
- **URL**：IACR ePrint 2025/2034
- **等级**：`FULL_TEXT_VERIFIED`
- **关键事实**：SGX 内 owner-defined access control + query rewriter，策略作为子查询改写并与查询合并执行；信任 TEE，非对外可验证联合证明；无 Agent 委托链。

## W33 — SeQLean

- **标题**：SeQLean: Verifying SQL queries using Lean
- **年份/状态**：2026，arXiv:2611.33181
- **URL**：https://arxiv.org/abs/2611.33181
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：证明翻译内部一致性，作者明确“cannot directly prove correctness”；面向 agentic framework 集成但不证明执行正确性或授权。

## W34 — VeriPIE

- **标题**：VeriPIE: Checkable Query Plans and Evidence-Guided Selection for Text-to-SQL
- **年份/状态**：2026，arXiv:2610.17493
- **URL**：https://arxiv.org/abs/2610.17493
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：检查 query plan 异常与隐藏分歧，作者明确不证明与用户意图一致。

## W35 — When Prompts Become Payloads

- **标题**：When Prompts Become Payloads: A Framework for Mitigating SQL Injection Attacks in Large Language Model-Driven Applications
- **年份/状态**：2026，ICAART 2026，pp.1380–1390
- **标识**：DOI 10.5220/0014300000004052；arXiv:2605.10176
- **URL**：https://arxiv.org/abs/2605.10176
- **等级**：`FULL_TEXT_VERIFIED`
- **关键事实**：输入安全层 + 威胁检测 + query signature；假设数据库与基础设施安全；无执行证明。

## W36 — SAFENLIDB

- **标题**：SAFENLIDB: A Privacy-Preserving Safety Alignment Framework for LLM-based Natural Language Database Interfaces
- **年份/状态**：2025/2026，AAAI 2026 Extended Version，arXiv:2511.06778 v2
- **URL**：https://arxiv.org/abs/2511.06778
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：安全对齐生成 security-aware SQL；无执行证明。

## W37 — Stonebraker & Wong 1974

- **标题**：Access control in a relational data base management system by query modification
- **作者**：M. Stonebraker, E. Wong
- **年份/状态**：1974，ACM Annual Conference，pp.180–186
- **标识**：DOI 10.1145/800182.810400
- **等级**：`ABSTRACT_ONLY`
- **证据**：摘要：“This modification takes place in a high level interaction language…”
- **关键事实**：查询改写把保护条件编译进查询，执行时无需再信任调用方。

## W38 — Byun & Li 2008

- **标题**：Purpose based access control for privacy protection in relational database systems
- **年份/状态**：2008，VLDB Journal 17(4):603–619
- **标识**：DOI 10.1007/s00778-006-0023-0
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：用 query modification 支持 purpose-aware 访问控制。

## W39 — NIST SP 800-162

- **标题**：Guide to Attribute Based Access Control (ABAC) Definition and Considerations
- **年份/状态**：2014，NIST Special Publication
- **标识**：DOI 10.6028/NIST.SP.800-162
- **URL**：https://csrc.nist.gov/pubs/sp/800/162/final
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：ABAC 属性、策略、PDP/PEP 框架标准参考。

## W40 — PostgreSQL Row Security Policies

- **标题**：PostgreSQL Documentation 19, §5.10 Row Security Policies
- **URL**：https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- **等级**：`FULL_TEXT_VERIFIED`
- **证据定位**：§5.10
- **关键事实**：RLS 策略在用户查询条件之前逐行求值；无策略默认拒绝；列级 `GRANT` 由 DBMS 执行；策略以运行查询的用户权限执行。

## W41 — pgAudit

- **标题**：pgAudit — PostgreSQL Audit Extension README
- **URL**：https://github.com/pgaudit/pgaudit/blob/master/README.md
- **等级**：`FULL_TEXT_VERIFIED`
- **关键事实**：记录数据库满足请求时发生的细节，可记录参数与关系。

## W42 — Data Provenance

- **标题**：Data Provenance
- **作者**：B. Glavic
- **年份/状态**：2021，Foundations and Trends in Databases 9(3–4):1–232
- **标识**：DOI 10.1561/1900000068
- **等级**：`ABSTRACT_ONLY`
- **关键事实**：§3.6 Security, Privacy, and Auditing；§4.3 Provenance Capture；作为结果来源追踪参考。

---

## 关键全文核查统计

- 关键 ZK 查询证明工作：**W1 ZKSQL**、**W2 PoneglyphDB** 全文核查；**W3 TruthTable**、**W4 zkQuery** 仅摘要（PDF 不可得）。
- 关键 TEE/传统验证 DB：**W7 CorrectDB**、**W8 ADS**、**W9 GPADS**、**W10 EnclaveDB**、**W11 Cipherbase** 全文核查；**W5 VeriDB** 有限全文；**W6 vSQL** 仅摘要。
- 关键 Agent/Data Agent：**W12**、**W13**、**W14**、**W15**、**W18**、**W19**、**W24**、**W25**、**W35** 全文核查；其余按等级标注。

**证据不足规则**：标 `ABSTRACT_ONLY` 的工作不得用于给出强 NO 判断；若矩阵中写 `UNKNOWN`，表示该工作摘要未声明该能力，正文可能包含但未核实。
