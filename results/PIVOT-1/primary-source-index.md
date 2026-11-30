# PIVOT-1 — 原始资料索引

**阶段**：PIVOT-1 多跳委托授权研究可行性审查  
**检索/核查日期**：2026-11-30  
**本阶段纪律**：只读论文、规范、仓库证据与历史审计报告；未修改生产代码、测试、协议实现或 Halo2 电路。

## 证据等级

- `FULL TEXT`：本阶段实际取得并阅读论文/规范全文，结论可定位到章节、页码或规范条款。
- `ABSTRACT`：仅核实官方摘要或元数据；不得单独用于强 NO 判断。
- `IMPLEMENTATION`：实际检查开源实现或仓库内原始实验产物；可与 `FULL TEXT` 并存。
- `UNKNOWN`：材料不足，按未知处理，不写成“论文没有”。

承接 B.1/B.1.1/B.2/B.2.1 已核查的全文来源时，仍标 `FULL TEXT`，但在备注中写明“承接既有核查”，不冒充本阶段重新独立全文阅读。

---

## S1 — AgentCap

- **标题**：AgentCap: Capability-Based Runtime Authorization for Secure LLM Agent Execution
- **作者**：A. K. K. Suresh, P. Gao
- **年份/状态**：2026，NeurIPS 2026 Agents in the Wild Workshop（non-archival），arXiv:2611.00729
- **URL**：https://arxiv.org/abs/2611.00729
- **全文**：https://arxiv.org/html/2611.00729v1
- **等级**：`FULL TEXT`
- **证据定位**：
  - §2 Threat Model：信任 policy engine、MCP wrapper、authorization gateway、cryptographic keys 与 transport；对手控制检索内容、工具输出和 agent 间消息。
  - §3.1 Capability Tokens：token 为 `τ=⟨j,u,a,r,i,s,θ,q,e,b,P,G,ρ⟩`，Ed25519 签名、编码为 JWT；网关检查 expiry、revocation、budget、presenting-agent identity 与请求一致性。
  - §3.1 委托关系：`τ′⊑τ` 要求 `a′=a`、`r′=r`、`b′≤b`、`e′≤e`、`d′<d`；关系传递，深度严格下降。
  - §3 Architecture：同一 session 内 parent-child 委托，lineage/session 绑定，网关把链验证回政策签发 token。
- **关键事实**：已经解决会话内多跳能力衰减和工具边界 fail-closed；没有隐藏 principal/委托图/属性，不提供面向陌生验证者的隐私多跳 ZK 证明；预算衰减是上限约束，仍需网关维护当前状态。
- **本阶段用途**：判定“多跳权限衰减本身”不是研究缺口。

---

## S2 — Macaroons

- **标题**：Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud
- **作者**：Arnar Birgisson, Joe Gibbs Politz, Úlfar Erlingsson, Ankur Taly, Michael Vrable, Mark Lentczner
- **年份/状态**：2014，NDSS 2014，DOI `10.14722/ndss.2014.23212`
- **URL**：https://www.ndss-symposium.org/wp-content/uploads/2017/09/04_3_1.pdf
- **镜像**：https://theory.stanford.edu/~ataly/Papers/macaroons.pdf
- **等级**：`FULL TEXT`
- **证据定位**：
  - §III-A / Fig.3–5：嵌套 HMAC 链；caveat 作为谓词；派生 macaroon 只能增加约束。
  - §III-A：third-party caveat 要求 holder-of-key proof，可由第三方服务 discharge。
  - §III-A 例 Fig.6 / §III-C：目标服务可在不知道用户 “bob” 的情况下验证来自第三方认证服务的证明，原文称 “thus protecting the user's privacy”。
  - §III-C Optimizations and Privacy：可省略嵌套 discharge 中的敏感断言；也承认攻击者可用 caveat 探测私有信息。
  - §IV 安全与操作：目标服务基于请求上下文检查 first-party caveats 与 discharge。
- **关键事实**：去中心化持有者凭证、逐跳衰减、上下文约束、第三方证据均已成熟；隐私是特定字段不暴露给目标服务，不是隐藏完整委托图或独立 ZK 关系证明。
- **本阶段用途**：判定“能力 caveat 链衰减”已被经典系统覆盖。

---

## S3 — 对象能力系统

- **标题**：Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control
- **作者**：Mark S. Miller
- **年份/状态**：2006，Johns Hopkins University 博士论文
- **URL**：https://worrydream.com/refs/Miller_2006_-_Robust_Composition.pdf
- **等级**：`FULL TEXT`
- **证据定位**：
  - §2.1–2.2（PDF 页 23–24）：引用即权限；通过插入 access abstraction 对 Bob 关于 Carol 的权限做 attenuation。
  - §9（PDF 页 86–89）：原文 “Capabilities do not directly provide for revocation”；Redell caretaker pattern 与 membrane pattern 通过可控转发器实现时间限制和撤销。
  - §9.4：权限拓扑分析看不到通过对象行为实现的间接访问；说明 OCAP 的保证依赖对象规则与行为。
- **关键事实**：多跳转发、最小权限包装、撤销转发器是对象能力文献中的基础模式；没有面向陌生验证者的密码学隐藏证明。
- **本阶段用途**：判定“父子能力委托/衰减”不能等同于“隐私保护独立多跳证明”。

---

## S4 — SPKI/SDSI

- **标题**：SPKI Certificate Theory（RFC 2693）
- **作者**：C. Ellison, B. Frantz, B. Lampson, R. Rivest, B. Thomas, T. Ylonen
- **年份/状态**：1999，IETF RFC 2693，Experimental
- **URL**：https://www.rfc-editor.org/rfc/rfc2693.txt
- **等级**：`FULL TEXT`
- **证据定位**：
  - Abstract：证书主要目的为 authorization rather than authentication。
  - §4.1：选择 boolean delegation control；若 delegation 为 TRUE，主体可行使权限，也可把该权限或其 subset 传递给他人。
  - §5：validity conditions 包括 not-before/not-after、CRL、re-validation、one-time online tests；§5.6 short-lived certificates。
  - §6.1：5-tuple = `(Issuer, Subject, Delegation, Authorization, Validity dates)`。
  - §6.3 / §6.3.1：证书链归约要求 `S1=I2`、`D1=TRUE`，授权经 `AIntersect` 相交；额外元素只能限制权限。
- **关键事实**：链式授权、子集衰减、有效期与在线撤销早已有标准化理论；授权字符串与主体公开，不提供隐藏委托主体或属性。
- **本阶段用途**：作为传统委托与撤销基线。

---

## S5 — CVA

- **标题**：Cryptographically verifiable authorization for autonomous AI agents: a falsifiable hypothesis and proof of concept
- **作者**：M. Llambí-Morillas, D. Fernández-Fernández
- **年份/状态**：2026，Frontiers in Computer Science 8:1966725，DOI `10.3389/fcomp.2026.1966725`
- **URL**：https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1966725/full
- **等级**：`FULL TEXT`（承接 B.1/B.1.1 核查；本阶段复核摘要与关键表述）
- **证据定位**：
  - Eq.8：`Identity Evidence ≢ Authorization Evidence ≢ Execution Evidence`。
  - Eq.3：`Delegate(U,Ai,κ) ⇏ AuthZ(qi)`。
  - §4.5：`VerifyAuth=1 ⇏ q_exec=q_auth`；runtime execution binding 为 Open。
  - §5.2/§7/Table 2：context binding 与 runtime execution binding 为 Open；PoC 是初步验证。
- **关键事实**：请求绑定、上下文绑定与私有授权属性的 ZK 证明已发表；多 Agent delegation chain 与运行时执行绑定未被该文解决。
- **本阶段用途**：区分“授权关系证明”和“实际执行绑定”。

---

## S6 — NiyamAI

- **标题**：NiyamAI - An Intent-Bound AI Agent with Cryptographically Verifiable Guardrails using Zero-Knowledge Proofs
- **年份/状态**：2026，arXiv:2608.07167 v2，preprint
- **URL**：https://arxiv.org/abs/2608.07167
- **等级**：`FULL TEXT`（承接 B.2 核查）
- **证据定位**：Abstract；§3.1。
- **关键事实**：Intent Contract + SHA-256 commitment + zkSNARK 策略评估后才放行；不是多跳委托证明，不证明执行端实际效果。
- **本阶段用途**：覆盖“Agent 身份/意图/策略门控”近邻。

---

## S7 — ScopeGate

- **标题**：Capability Gates Are Not Authorization: Confused-Deputy Failures in LLM Agent Frameworks
- **年份/状态**：2026，arXiv:2606.28679；ScopeGate 是文中系统，不是独立论文。
- **URL**：https://arxiv.org/abs/2606.28679
- **等级**：`FULL TEXT`（承接 B.2 核查）
- **证据定位**：§V / Fig.2–3。
- **关键事实**：五阶段 PDP/PEP，在副作用工具上游做逐参数 fail-closed 授权；无隐藏多跳证明。
- **本阶段用途**：覆盖 Agent 授权 PDP/PEP 与 confused-deputy 基线。

---

## S8 — Progent

- **标题**：Progent: Securing AI Agents with Privilege Control
- **年份/状态**：arXiv:2504.11703 v3（2026-05-14），正式状态 UNKNOWN
- **URL**：https://arxiv.org/abs/2504.11703
- **等级**：`FULL TEXT`（承接 B.2 核查）
- **关键事实**：符号策略 + SMT 判定单调收窄；工具调用前 allow/block；无 ZK 隐藏委托关系或属性。
- **本阶段用途**：覆盖 Agent 权限控制近邻。

---

## S9 — Delegatable Anonymous Credentials（DAC）

- **标题**：Randomizable Proofs and Delegatable Anonymous Credentials
- **作者**：Mira Belenkiy, Jan Camenisch, Melissa Chase, Markulf Kohlweiss, Anna Lysyanskaya, Hovav Shacham
- **年份/状态**：CRYPTO 2009，DOI `10.1007/978-3-642-03356-8_7`
- **URL**：https://cs.brown.edu/people/alysyans/papers/bcckls09.pdf
- **等级**：`FULL TEXT`
- **证据定位**：
  - §1：用户可匿名且不可链接地获取凭证、委托凭证，并证明持有距信任根 L 层的凭证；证明大小与时间 `O(Lk)`。
  - §3：level-1 为直接签发，level-2 为委托一次；`CredVerify` 验证某 pseudonym 持有来自 root 的 level-L 凭证。
  - §3.1 Anonymity：pseudonyms、credentials 和 proofs 与用户身份及 delegation chain 无关；对手甚至不能识别自己委托过的凭证。
  - §3.1 Unforgeability：委托链必须真实发生。
- **关键事实**：本阶段最关键反证。“隐藏完整身份和委托链，同时让独立验证者确认多跳链有效”在密码学凭证文献中已有正式安全定义与构造。
- **本阶段用途**：直接证伪“隐私多跳授权关系本身是缺口”。

---

## S10 — Delegatable Anonymous Credentials from Legacy Credentials

- **标题**：Delegatable Anonymous Credentials from Legacy Credentials using Recursive zk-SNARKs
- **作者**：Leandro Rometsch, Philipp-Florens Lehwalder, Sebastian Faust, Stefan Schulte
- **年份/状态**：2026，IACR ePrint 2026/1855，preprint
- **URL**：https://eprint.iacr.org/2026/1855
- **等级**：`ABSTRACT`
- **获取限制**：ePrint PDF 端点返回 403；本阶段只核实官方摘要与元数据，不冒充全文核查。
- **摘要声称**：无需修改发行基础设施；凭证大小与委托深度无关；链上完全不可链接；每层可选择披露属性；基于 ECDSA JWT 与 Plonky2 递归 zk-SNARK；64 属性下委托 1.2 s、验证 3.3 ms。
- **本阶段用途**：作为 S9 的现代工程化佐证，不单独承担强 NO 判断。

---

## S11 — DAAC-CR / FDAAC-CR

- **标题**：Practical Delegatable Attribute-Based Anonymous Credentials with Chainable Revocation / FDAAC-CR: Practical Delegatable Attribute-Based Anonymous Credentials With Fine-Grained Delegation Management and Chainable Revocation
- **作者**：Min Xie, Peichen Ju, Yanqi Zhao, Man Ho Au, Zoe L. Jiang, Junbin Fang, Yong Yu, Xuan Wang
- **年份/状态**：IACR ePrint 2024/610；最终版 IEEE TIFS 20:7572–7587 (2025)，DOI `10.1109/TIFS.2025.3587182`
- **URL**：https://eprint.iacr.org/2024/610
- **等级**：`ABSTRACT`
- **获取限制**：ePrint PDF 403；页面明确标注早期版本 withdrawn，最终版在 IEEE TIFS；本阶段未取得最终版全文。
- **摘要声称**：细粒度属性委托；限制后续委托深度与可委托属性集；链式中止/撤销，任一凭证撤销后所有下游凭证无效；凭证大小与委托链长和属性数无关；正式安全证明和性能基准。
- **本阶段用途**：佐证 S9 基础上“撤销 + 细化属性约束”并非开放空白；不单独用作强 NO 的唯一依据。

---

## S12 — ZKM 基础规范

- **标题**：Zero-Knowledge Mandates (ZKM) Protocol Specification v0.1.0-draft
- **年份/状态**：2026-10-27，Draft，Noir / UltraHonk (BN254)
- **URL**：https://zkm.dev/spec/index.html
- **等级**：`FULL TEXT`（承接 B.1 核查；本阶段复核关键章节）
- **证据定位**：
  - Abstract / Introduction：principal-hidden authorization、stranger verifiability、conservation of authority、principal-only revocation。
  - §1.1 Design Goals：验证者仅得知有效 mandate、未撤销、剩余额度内、未过期、策略满足；不得知 principal 身份、原始 cap 或历史。
  - §1.1：明确把 attenuated-capability 家族（ZCAP-LD、UCAN、Macaroons、Biscuit）描述为逐跳收窄但向验证者披露委托链；ZKM 是其零知识对应物。
  - Introduction / §3：base issuance 是 self-issued，仅证明知道 issuance material；不证明外部主体授权；“an agent may be its own principal”。
  - §9 / Custody threat model：holder 可不经 mandate 转移全部托管价值；cap/expiry/policy/revocation 只约束携带 ZKM 证据的支付，不是托管损失上限。
- **关键事实**：隐藏 principal、隐藏额度/余额/历史、执行时检查、陌生人可验证和撤销状态已形成规范；但基础规范只定义一个 effect：value transfer。
- **本阶段用途**：判定“隐藏额度 + ZKP + 执行时证明”不是创新点。

---

## S13 — ZKM 非金融 effect profile 框架

- **标题**：ZKM Non-Financial Effect Profiles — Framework, Versioning and Compatibility
- **年份/状态**：v0.1.0-draft，2026-10-27
- **URL**：https://github.com/pyramidal-io/ZKM/blob/main/docs/zkm_nonfinancial_profiles.md
- **等级**：`FULL TEXT`
- **证据定位**：
  - Introduction：不把 `asset_id` 重解释为资源、把 `remaining_cap` 重解释为 API 次数；这类重解释因域混同而不安全。
  - §1 Scope and Ownership Boundaries：ZKM 拥有 effect-profile 类型系统、in-circuit authorization、quota conservation、attenuation、depth、revocation；resource owner/backend 拥有访问决策与 effect 执行。
  - §1 Non-goals：没有 arbitrary-effect exactly-once 保证；没有 universal capability registry；没有公开委托谱系。
  - “What specify means”：所有非金融 profile 仍为 `reserved`，当前快照不能激活；有 pinned mechanics 和 conformance vectors，但不是可用部署。
  - §3 Shared Mandate Semantics：八个维度包括 hidden principal、holder scope、blinded resource/purpose scope、duration、monotone narrowing、depth、disclosure。
  - §3.1 Attenuation invariants：profile switch、artifact binding switch、lineage break、depth regression、duration extension、resource/purpose widening、unit increase、blinding reuse 全部禁止。
  - §3.2：mandate proof 对非金融访问是 necessary and never sufficient；backend 必须独立确认 principal 是否真有资源权限。
  - §7（正文片段）：resource/purpose 是低熵字段，必须 blinding，否则字典攻击和跨调用关联成立。
- **关键事实**：这正是 PIVOT-1 问题最接近的规范级方案。它把非金融资源范围、目的、预算/权限生命周期、单调衰减、撤销与隐藏关系纳入同一框架，并明确剩下的是 backend 执行与资源真实性，不是新的 ZK 关系。
- **本阶段用途**：作为 NO-GO 的最强近邻证据。

---

## S14 — 执行信任锚与 B.1.1 原始实验

- **标题/来源**：B.1.1 execution trust anchor audit 与仓库内 E2.1/E2.2 原始输出
- **URL/路径**：
  - `reports/B1.1-execution-trust-anchor-audit.md`
  - `results/B1.1/e2-results.csv`
  - `results/B1.1/e2-metrics.md`
  - `results/B1.1/hypothesis-reassessment.md`
- **等级**：`IMPLEMENTATION`（仓库原始实验产物）
- **关键事实**：
  - E2.1：10/10 为 B 类，适配器偏离被事后检测，副作用已发生。
  - E2.2：100/100 为 C 类，持有合法密钥的适配器签出自洽但虚假的回执，网关 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0。
  - AER-1 是 IETF Internet-Draft，不是正式标准；只证明记录字节/承诺一致，不证明外部副作用真实发生。
- **本阶段用途**：判定“最终动作实际执行绑定”不能靠授权链证明或回执本身解决。

---

## S15 — TEE / Execution Receipt 类机制

- **来源**：承接 B.1.1 定向文献审查，包括 TEE/Remote Attestation、Verifiable Execution、Execution Receipt、Transparency Log、TOCTOU/Context Binding。
- **URL/路径**：`reports/B1.1-execution-trust-anchor-audit.md`、`results/B1.1/` 证据矩阵。
- **等级**：`FULL TEXT`（承接既有核查）
- **关键事实**：
  - TEE/RA 证明代码、平台、TCB，不自动证明应用级语义。
  - Execution Receipt 单独只证明记录完整性；Transparency Log 单独只证明包含性和不可篡改。
  - 恶意工具持有合法回执密钥时，需要 TEE/可验证执行/后端观察点区分“声称执行”和“实际执行”。
- **本阶段用途**：防止把执行绑定缺口错误包装成新的 ZK 委托关系。

---

## S16 — 可委托匿名凭证家族补证

### S16a — Delegatable Anonymous Credentials（Bruse et al. 2022）

- **标题**：Delegatable Anonymous Credentials for Non-Monotonic Access Structures
- **作者**：Florian Bruse, Tobias Hoß, Ralf Küsters, Johannes Müller, Juan Ramón Troncoso
- **年份/状态**：2022，USENIX Security 2022 / ePrint 2022/670
- **URL**：https://eprint.iacr.org/2022/670
- **等级**：`ABSTRACT`
- **摘要声称**：凭证可匿名、不可链接地委托；委托者限制再委托权利与凭证有效期；凭证大小与委托次数无关；凭证可撤销且可公开验证撤销状态。
- **用途**：佐证“限制再委托 + 隐藏凭证 + 撤销”已有系统级研究。

### S16b — Constant-Size Decentralized Delegatable Anonymous Credentials（2024）

- **标题**：Constant-Size Decentralized Delegatable Anonymous Credentials without a Trusted Authority
- **年份/状态**：2024，IACR ePrint 2024/1684
- **URL**：https://eprint.iacr.org/2024/1684
- **等级**：`ABSTRACT`
- **摘要声称**：常数大小凭证、隐藏签发者/委托者身份、限制再委托深度/次数/时间、K-匿名撤销令牌。
- **用途**：佐证 S9/S11 的约束并非单点工作。

---

## S17 — zk-Guard-R

- **标题**：Zero-Knowledge Guard for Recursive Delegation
- **年份/状态**：2024，IACR ePrint 2024/1232
- **URL**：https://eprint.iacr.org/2024/1232
- **等级**：`ABSTRACT`
- **摘要声称**：Groth16 + ed25519-dalek 证明嵌套委托路径上的权限收窄、主体链和签发权威；公开输入只含 root/delegate commitments，ZK 隐藏路径；给出口令/参数向量授权示例。
- **用途**：与任务问题最接近的直接反证之一；因只取得官方摘要，不单独承担强 NO 判断。

---

## S18 — AER-1 执行收据规范

### S18a — Attestation Evidence Records（AER-1）

- **标题**：Attestation Evidence Records (AER-1)
- **版本/状态**：draft-zambo-aer1-24，2026-09-09，IETF Internet-Draft
- **URL**：https://www.ietf.org/archive/id/draft-zambo-aer1-24.txt
- **等级**：`FULL TEXT`
- **证据定位**：§2.A；§2.B；§4；§13.1–13.2。
- **关键事实**：AER 把证据项绑定为 Merkle 树，保存 workflow Merkle root；§13.1 明确只绑定“记录字节”，恶意或受损生成器可产生攻击者控制的证据；§13.2 明确签发者认证不在规范内。
- **用途**：判定执行收据不能直接证明真实执行或签发者身份。

### S18b — AER-1 Attribution Profile

- **标题**：AER-1 Attribution Profile
- **版本/状态**：draft-ward-srfi-attribution-profile-aer1-00，2026
- **URL**：https://www.ietf.org/archive/id/draft-ward-srfi-attribution-profile-aer1-00.txt
- **等级**：`FULL TEXT`
- **关键事实**：§4.1 把 workflow digest 放进 AI Agent Attestation Token；§13.1 明确签名证明密钥并声称 header identity，不证明工作发生、结果正确或密钥归属预期主体。
- **用途**：判定“签名回执 ≠ 工作发生/结果正确”。

### S18c — RFC 9943 SCITT Receipt

- **标题**：SCITT Receipts
- **年份/状态**：2026，IETF RFC 9943
- **URL**：https://www.rfc-editor.org/rfc/rfc9943.txt
- **等级**：`FULL TEXT`
- **关键事实**：Receipt 给出注册到透明日志的可离线验证证明；§8.3 要求 relying party 信任至少一个 Receipt Issuer 的密钥和真实身份；它不证明日志外副作用真实发生。
- **用途**：透明度日志基线。

---

## S19 — SentinelAgent 与 VET

### S19a — SentinelAgent

- **标题**：SentinelAgent: Deterministic Verification of Agent Execution Against Authorized Intent
- **年份/状态**：2026，arXiv:2606.23002v1
- **URL**：https://arxiv.org/abs/2606.23002
- **等级**：`FULL TEXT`
- **证据定位**：§3.1–3.3、§3.5–3.7、§4.2、Table 4。
- **关键事实**：hash 链 + DAS 签名 + `σ_{i+1}⊆σ_i`；意图保持通过签名结构检查，不是语义蕴含；三时点检查只能降低窗口；安全归约到可信 DAS；复杂改写 TPR 仅 13%。
- **用途**：作为“运行时执行保证 + 权限链”的最接近Agent系统基线。

### S19b — VET

- **标题**：Verifiable Execution Tokens for Autonomous Agents
- **年份/状态**：2026，arXiv:2607.19658v1
- **URL**：https://arxiv.org/abs/2607.19658
- **等级**：`FULL TEXT`
- **证据定位**：Abstract；§3.1–3.2；§5；§7。
- **关键事实**：VET 只绑定输出与 Agent Identity Document；明确不支持层级 Agent、缺少 freshness、依赖 honest-but-curious notary。
- **用途**：作为“执行 token 不等于多跳授权”基线。

---

## S20 — RFC 9334 / RATS 与 freshness 边界

- **标题**：Remote Attestation Procedures Architecture（RFC 9334）
- **年份/状态**：2023，IETF RFC 9334
- **URL**：https://www.rfc-editor.org/rfc/rfc9334.txt
- **等级**：`FULL TEXT`
- **证据定位**：§3、§8.1、§8.4、§10、§11。
- **关键事实**：标准化 Attester/Verifier/Relying Party 与 Evidence/Result/Claims；freshness 基于 reference time 与最大 age；Relying Party 必须信任 Verifier；§11 明确 TEE 时钟常在可信边界外。
- **用途**：判定 TEE/RA 不能消除应用语义与 freshness 信任根。

---

## S21 — RFC 8693 / RFC 7009 / RFC 3820

- **RFC 8693 OAuth 2.0 Token Exchange**：https://www.rfc-editor.org/rfc/rfc8693.txt ，`FULL TEXT`。§1、§2.1 定义 subject/actor/audience token exchange；§2.4 明确 impersonation 不表示 delegation；§6/§8 要求 audience 与 issuer 校验。
- **RFC 7009 OAuth 2.0 Token Revocation**：https://www.rfc-editor.org/rfc/rfc7009.txt ，`FULL TEXT`。§2.1 要求 authZ server 同时撤销从被撤销 token 派生的其他 token；§4 限制 bearer token 撤销不能阻止已获取资源副本的滥用。
- **RFC 3820 X.509 Proxy Certificate Profile**：https://www.rfc-editor.org/rfc/rfc3820.txt ，`FULL TEXT`。§3–§4 定义 proxy certificate、path length constraint、timed CRL/revalidation；§6 把 proxy policy language 语义交给使用方。
- **用途**：覆盖现代 token exchange、撤销与 X.509 代理链基线。

---

## 覆盖结论

1. 五类要求均已取得至少一项一手证据；没有把“没搜到相同论文”作为结论依据。
2. 对 NO-GO 起决定作用的 S9、S12、S13、S18–S21 为 `FULL TEXT`；S10/S11/S16/S17 只作佐证或近邻补证，不单独承担强判断。
3. S14/S15/S18/S19/S20 把“实际执行”从委托关系中分离出来；现有证据表明该缺口属于执行信任根/后端强制，不是新的多跳授权密码学关系。
4. 所有 `ABSTRACT` 条目均标注限制；不写成“论文没有”。
5. 补充调研没有发现能同时消除策略真实性、freshness 与外部执行信任根的密码学方案；最接近工作 SentinelAgent 也明确安全归约到可信 DAS，VET 明确不支持层级 Agent 且缺少 freshness。
