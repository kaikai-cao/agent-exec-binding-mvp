# B.1 — 相关工作对比矩阵（16 维）

基线：`f3048571268642696616d9f38c536d9449106918`。证据等级标记见 `evidence-limitations.md` 第 3 节。

## 0. 文献清单与证据等级（先立证据账）

| 编号 | 文献 | 标识核实 | 证据等级 | 一手来源 |
|---|---|---|---|---|
| W1 | CVA — *Cryptographically verifiable authorization for autonomous AI agents* | Llambí-Morillas & Fernández-Fernández, Front. Comput. Sci. 8:1966725, 2026-09-24, DOI 10.3389/fcomp.2026.1966725 | **FULL_TEXT_VERIFIED** | frontiersin.org 全文；本次审计亲自读取并逐字摘录 §1/§4.5/§5/§6/§7/§8 |
| W2 | AgentCap: Capability-Based Runtime Authorization for Secure LLM Agent Execution | arXiv:2611.00729，2026-10-31 提交，NeurIPS 2026 Agents in the Wild Workshop（non-archival） | **ABSTRACT_ONLY** | arxiv.org/abs/2611.00729 摘要（本次亲自读取） |
| W3 | Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud | Birgissdóttir et al., NDSS 2014 | **FULL_TEXT_VERIFIED**（子代理读 NDSS PDF） | 机制描述见 §3 caveat / 委托衰减 |
| W4 | RFC 9700 — Best Current Practice for OAuth 2.0 Security | IETF RFC 9700 | **FULL_TEXT_VERIFIED**（子代理） | 最小权限/令牌约束建议 |
| W5 | RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP) | IETF RFC 9449 | **FULL_TEXT_VERIFIED**（子代理） | §4.2 htm/htu/ath；§11.1 jti/nonce/iat |
| W6 | Progent: Securing AI Agents with Privilege Control（**标题纠正**：任务包写作 "Programmable Privilege Control"，实际标题不同） | arXiv:2504.11703v3，2026-05-14 | **ABSTRACT_ONLY** | arxiv.org/abs/2504.11703 摘要，本次亲自读取：符号规则策略 + SMT 判定单调收窄、最小权限、AgentDojo/ASB 评测、LangChain/OpenAI Agents SDK |
| W7 | MiniScope: Authorizing Agents with Least-Privilege Permissions（**标题纠正**：任务包写作 "A Least Privilege Framework for Authorizing Tool Calling Agents"） | arXiv:2512.11147v2，2026-10-06 | **ABSTRACT_ONLY** | arxiv.org/abs/2512.11147 摘要，本次亲自读取：任务中心分层权限、运行时上下文化最小权限、确认减少 43.4%–89.4% |
| W8 | Capability Gates Are Not Authorization: Confused-Deputy Failures in LLM Agent Frameworks | arXiv:2606.28679，2026-06-27，**ScopeGate 出自此文** | **ABSTRACT_ONLY** | arxiv.org/abs/2606.28679 摘要，本次亲自读取：审计 LangChain/LangGraph/LlamaIndex/Stripe 默认无逐调用 fail-closed 值授权；提出 ScopeGate 五阶段 PDP/PEP；0/48 静态绕过、0/29 未授权、0/10 良性误拒 |
| W9 | Towards Verifiably Safe Tool Use for LLM Agents | DOI 10.1145/3786582.3786839，ICSE 2026 | **ABSTRACT_ONLY** | ACM DL 落地页确认标题/venue；机制仅摘要级（工具使用可验证安全） |
| W10 | AgentDojo | NeurIPS 2024 | **ABSTRACT_ONLY** | 基准，攻击成功率评测 |
| W11 | InjecAgent | Findings of ACL 2024 | **ABSTRACT_ONLY** | 间接提示注入基准 |
| W12 | ScopeGate — **不是独立论文**：是 W8（arXiv:2606.28679）内提出的五阶段 PDP/PEP 系统 | 归属 W8；artifact: github.com/raceksd-source/scopegate-runtime | **ABSTRACT_ONLY（经 W8）** | 由 W8 摘要核实；任务包把它单列会误导，特此更正 |
| W17 | AER-1: A Portable Execution Receipt for AI Agent Tool Calls（IETF Internet-Draft draft-zambo-aer1-26） | 2026-10-22，作者 Brennan Zambo；research_brief.md L155 已引用 | **ABSTRACT_ONLY**（draft 摘要 + 官方仓库说明页） | datatracker.ietf.org/doc/draft-zambo-aer1/ 摘要 + GitHub zambodotdev/aer-1：可移植执行回执、输出 SHA-256 承诺、workflow receipt 用 Merkle 绑步骤序列、hash-chained timeline；**官方明确 "a receipt proves the saved bytes are unchanged. it does not prove the answer is right"** |
| W13 | zk-creds: Flexible Anonymous Credentials from zkSNARKs and Existing Identity Infrastructure | Rosenberg, White, Garman, Miers, IEEE S&P 2023, pp.790–808 | **META_FULL / MECHANISM_ABSTRACT** | 元数据经 WebSearch 交叉确认；机制为公开常识（已有身份基础设施 + zkSNARK 匿名凭证） |
| W14 | Privacy-preserving attribute-based access control using homomorphic encryption | Kerl et al., *Cybersecurity* 2025, DOI 10.1186/s42400-024-00323-8 | **FULL_TEXT_VERIFIED**（子代理全文核实并纠正 DOI） | 同态加密 + 隐私 ABAC |
| W15 | Zero-Knowledge Mandates (ZKM) Specification v0.1.0-draft | 2026-10-27，Noir/UltraHonk(BN254)，Poseidon2 | **FULL_TEXT_VERIFIED** | zkm.dev/spec 全文，本次亲自读取 |
| W16 | 本项目基线 | agent-exec-binding-mvp @ f304857 | **SOURCE_VERIFIED** | `source-implementation-matrix.md` |

> 说明：标注 `ABSTRACT_ONLY`/`标题待确认`/`NOT_FOUND` 的条目，其矩阵单元格一律不强填 YES；无摘要支撑的维度写 `UNKNOWN`。凡属"我推断"的内容明确加「推断」字样。W6–W12 的详细证据等第一份文献子代理汇总完成后补强；本矩阵不据二手综述杜撰性能数据。

## 1. 16 维对比矩阵（核心 8 方 + 本项目）

记号：✅ YES / ◐ PARTIAL / ❌ NO / ❓ UNKNOWN。单元格格式：`标记 — 证据（章节/行号）`。

| # | 维度 | CVA (W1) | AgentCap (W2) | Macaroons (W3) | RFC9700 (W4) | RFC9449/DPoP (W5) | Progent (W6) | MiniScope (W7) | ZKM (W15) | 本项目 (W16) |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Agent principal binding | ✅ §5.2 `id_i`+Poseidon(sk,ρ) | ✅ 摘要：session-bound capability | ❌ 无 agent 身份概念（caveat 是任意条件） | ❌ OAuth client，非 agent | ◐ sender-constrain 到客户端密钥 | ❓ | ❓ | ✅ 隐藏 principal（`Principal-hidden authorization`） | ◐ `agent_id` 进 grant，非电路 |
| 2 | Exact request binding | ◐ §5.2 `hplan=SHA256(plan)`，作者自称 partial | ✅ 摘要：intent+action/resource+参数来源 | ◐ caveats 限定 chunk/operation，非绑具体请求消息 | ◐ 最小权限建议，非密码学绑定 | ✅ §4.2 htm/htu/ath | ❓ | ◐ 摘要：具体参数授权 | ✅ spend 绑 mandate+context+policy_hash | ◐ request_hash/action_digest+SHA256 Merkle |
| 3 | Context binding | ❌ PoC Open（`No explicit context commitment`，§5.2/§7） | ◐ 摘要：session-bound | ◐ first-party caveat（source IP/ChannelID） | ❌ | ❌ | ❓ | ❓ | ✅ spend context 进证明 | ◐ context_hash 进签名；电路侧仅 fixture digest |
| 4 | Policy/version binding | ◐ §5.2 固定策略电路，无显式 `pid_j` 输入（partial） | ✅ 摘要：策略约束 + 声明式语言 | ◐ caveat 编码策略条件 | ◐ 建议 scope/最小权限 | ❌ | ✅ 摘要：可编程策略 | ✅ 摘要：策略授权 | ✅ `policy_hash` 承诺进证明 | ◐ policy_id/version/hash 进 grant；谓词不独立验证 |
| 5 | Tool schema binding | ❌ 非 PoC 范围 | ◐ 摘要：MCP 工具边界（schema 绑定未明说） | ❌ | ❌ | ❌ | ❓ | ◐ 摘要：工具调用授权 | ❌ value-transfer 固定 effect | ◐ schema_hash 取自可信适配器 |
| 6 | Freshness/nonce/replay | ◐ §5.2 nonce+外部网关（Implemented externally） | ✅ 摘要：short-lived token | ◐ 第三方 caveat 可加时间条件，非通用 nonce | ◐ 建议 | ✅ §11.1 jti+nonce+iat | ❓ | ❓ | ✅ nullifier + `now<expiry`，执行时检查 | ◐ nonce+TTL+内存 set（非持久） |
| 7 | Multi-step plan binding | ◐ §5.2 plan-level commitment（单计划，非逐步） | ❓ | ◐ caveat 链可表达多条件 | ❌ | ❌ | ❓ | ❓ | ◐ SPEND/SPLIT/RETIRE 状态转换（单点序列） | ◐ SHA256 Merkle+顺序+nullifier；Poseidon 树仅 host |
| 8 | Delegation attenuation | ❌ 单 agent；多 agent 为开放问题 §6 | ✅ 摘要：budget/lifetime 只能衰减，session-bound parent-child | ✅ NDSS§3：HMAC 链单向加 caveat 收窄 | ❌ | ❌ | ❓ | ❓ | ✅ mandate SPLIT/DELEGATE 守恒 | ❌ 无委托结构 |
| 9 | Hidden authorization attributes | ✅ §5.2 ZK witness + Groth16 | ❌ 摘要未提隐私 | ❌ bearer token 可见 | ❌ | ❌ | ❌ | ❌ | ✅ principal/cap/余额/历史/策略参数均隐藏 | ◐ grant 只露 policy_commitment；授权方知情 |
| 10 | Hidden aggregate quota | ❌ PoC 无聚合配额维度 | ◐ 摘要：budget-bounded（单 token 预算，非聚合隐藏证明） | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ 原始/剩余 cap 隐藏 + cap-consumption UTXO 守恒 | ◐ SHA256 承诺 B；Halo2 承诺 (B,L,r) 未接入 |
| 11 | Runtime execution evidence | ❌ **Open**（§4.5/§8，Table2 Open） | ◐ 摘要：工具边界验证（是否含执行证据未明） | ❌ | ❌ | ❌ | ❓ | ❌ | ◐ 执行时证明 cap/expiry/policy（在 spend 内，非外部执行） | ◐ 工具签 receipt + 事后检测 |
| 12 | Tool receipt authenticity | ❌ PoC 无 | ❓ | ❌ | ❌ | ◐ token 真实性（非执行回执） | ❌ | ❌ | ◐ mandate 状态证明（非工具回执） | ✅ 有限：Ed25519 验签 + 8 项绑定 |
| 13 | Protection vs malicious tool adapter | ❌ Open | ❌ 摘要未覆盖恶意工具 | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ 对手是 holder，非工具服务 | ❌ 源码自述只能事后检测；E2.2 落盘缺口 |
| 14 | Durable cross-process replay state | ◐ §5.1 网关 stateful replay control（实现细节未述） | ❓ | ❌ | ❌ | ◐ 服务端 nonce（实现依赖） | ❌ | ❌ | ✅ 结算层原子 nullifier 插入 | ❌ 内存 set，非持久/跨副本 |
| 15 | Formal security definitions | ◐ §4 初步形式模型，无完整归约（§7） | ❌ 摘要无 | ✅ 经典形式化安全（NDSS） | ✅ BCP 规范 | ✅ RFC 规范 | ❓ | ❓ | ◐ 规范含不变量，非形式化归约 | ❌ 无 |
| 16 | Experimental evaluation | ◐ PoC 实现，无 benchmark（§7 limitation 7） | ✅ AgentDojo+InjecAgent，ASR 数据 | ◐ NDSS 有原型评测 | N/A（规范） | N/A（规范） | ❓ | ❓ | ❌ draft 规范无评测 | ◐ 单元测试 + E2.1/E2.2；无端到端性能 |

## 2. 证据等级说明与关键澄清

1. **CVA（W1）**：本人全文核实。PoC 董事会自述 "not presented as a complete validation"（§5.1）；context binding / runtime execution binding 均为 Open（§5.2/§7/Table2）；三层分离 `Identity≢Authorization≢Runtime Execution`（§8 Eq56）。CVA 的作用是**把问题定义清楚**，不是已解决执行绑定。
2. **AgentCap（W2）**：摘要明确"授权决策从模型外置、MCP 边界验证、short-lived budget-bounded capability、session-bound 委托衰减、参数来源追踪、AgentDojo/InjecAgent 降低 ASR"。因此"工具边界授权 + 具体参数检查 + 能力衰减"**均不能作为本项目的创新点**。
3. **ScopeGate（W12）纠正**：任务包将 ScopeGate 与 AgentCap/Progent 并列为独立工作，但核实表明它**是 arXiv:2606.28679（W8）论文内提出的五阶段 PDP/PEP 系统**（scope / authorization / money ceiling / idempotency / default deny），并非独立论文。这一更正很重要：它说明"工具边界 fail-closed 值授权网关"已有明确实现与评测（0/48 静态绕过、0/29 未授权尝试、0/10 良性误拒），进一步压缩了本项目在该维度的创新空间。W8 标题本身（"Capability Gates Are Not Authorization"）直接指出"能力门控 ≠ 授权"，与 CVA 的 binding 分离论断呼应。
4. **AER-1（W17）**：执行回执标准化方向，与本项目"工具签回执"最直接相关。官方明确其证明力边界——"a receipt proves the saved bytes are unchanged. it does not prove the answer is right"，即回执证明"记录未被篡改"而非"执行真实/结果正确"。这从标准化侧面印证 RQ1：回执不等于执行绑定的密码学证明。本项目回执比 AER-1 多了"绑授权 grant/上下文/schema"的语义，但仍未超出"可信工具断言"的信任模型。
5. **Progent/MiniScope 标题纠正**：任务包给出的英文标题与 arXiv 实际标题不符（Progent 实际为 "Securing AI Agents with Privilege Control"；MiniScope 实际为 "Authorizing Agents with Least-Privilege Permissions"）。已在证据账中更正，避免以错误标题进入文献综述。
6. **ZKM（W15）**：本人全文核实。"隐藏主体/额度/余额/历史 + nullifier + cap-consumption 状态 + 执行时证明"已被规范化；当前只 deploy `value-transfer` effect，非金融 effect 属 companion framework（"no mandate ... acquires one by reinterpreting a field"）。因此**隐藏额度本身不是创新点**；非金融多步数据访问是一个"尚未规范化"的窄口，但是否构成贡献仍待问题定义。
7. **zk-creds（W13）/ HE-ABAC（W14）**：二者分别以 zkSNARK / 同态加密在 2023/2025 年实现了"隐藏属性条件下的隐私授权验证"。因此"用密码学隐藏属性做访问控制"是成熟方向，本项目若走 ZKP 隐私授权必须说明与它们的差异。
8. **W6–W11（摘要级）**：Progent/MiniScope/Capability Gates/Verifiably Safe Tool Use/AgentDojo/InjecAgent 仅按摘要填值，除明确写出的结论外均标 `UNKNOWN`。**本矩阵对摘要级条目的任何 YES/NO 都只是初步判断，不作为最终研究结论的唯一依据。**

## 3. 矩阵直接支持的三个判断

1. **路线 B 的宽泛命题已被覆盖**：工具边界授权（W2）、参数检查（W2）、能力衰减（W2/W3）、隐藏额度（W15）——本项目在这些维度上均不领先。
2. **真正留白集中在两格**：
   - 第 13 行「对抗恶意工具适配器」：所有相关工作几乎全为 ❌/Open（含 CVA §4.5 明确列为开放问题）；
   - 第 11 行「运行时执行证据」：CVA 明确 Open，本项目为"可信工具假设下的事后检测"。
   这两格正是 `threat-model-gaps.md` 与 `research-hypotheses.md` H2 的落点。
3. **ZKP 必要性的独占格**是第 9/10 行（隐藏属性 + 聚合配额）中的"独立验证隐藏谓词"能力（本项目 zkp-necessity §2）：ZKM/W1 已具备，但 W15 限于支付、W1 无聚合配额且网关部分可信——差异空间存在但很窄，必须靠精确问题定义与实测，不能靠口号。
