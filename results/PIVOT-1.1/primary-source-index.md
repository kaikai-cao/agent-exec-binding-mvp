# PIVOT-1.1 — 原始资料索引

**阶段**：场景化技术比较与贡献定位  
**基线**：`def72f18030a34ed00277062213065c70a7a91a8`（PIVOT-1）  
**分支**：`pivot-1-1-scenario-comparative-audit`  
**日期**：2026-11-30  
**纪律**：只读研究审查；未修改生产代码、测试、协议、电路或历史报告；未启动 proof；未做新性能实验。

---

## 0. 证据等级与记号

### 0.1 资料等级

- `FULL TEXT`：本阶段实际取得并阅读论文/规范全文，或承接 PIVOT-1/B.1/B.1.1/B.2/B.2.1 已完成的全文核查，并在本阶段复核关键条款；结论可定位到章节、公式、表格或仓库路径。
- `ABSTRACT`：仅核实官方摘要或元数据；不得单独承担强判断。
- `IMPLEMENTATION`：实际检查开源实现、仓库原始实验产物或本地测试结果；可与 `FULL TEXT` 并存。
- `UNKNOWN`：材料不足，按未知处理，不写成“论文没有”。

### 0.2 成熟度标签

- `SPECIFIED`：存在可定位的规范、模型或形式化陈述。
- `IMPLEMENTED`：存在可定位的原型/参考实现及其覆盖清单。
- `DEPLOYED`：有公开真实部署或生产采用的可核实证据。
- `BENCHMARKED`：有可核实的性能测量；必须说明测量对象、单位和实验条件。

矩阵格子统一使用 `YES / PARTIAL / NO / UNKNOWN`。推断性判断标 `INFERRED`，不能冒充文献事实。

---

## P1 — DelegateGuard

- **标题**：DelegateGuard: Purpose-Bound Capabilities for Delegated LLM Agent Workflows
- **作者**：Phat T. Tran-Truong, Ha Vo, Nhut Tran, Khang Vo, Thai-Minh Truong
- **版本**：arXiv:2610.16005v1，2026-10-12；SecAssure@ESORICS'26
- **URL**：https://arxiv.org/html/2610.16005
- **等级**：`FULL TEXT`
- **定位**：
  - §2.1–2.2：labels 由 workflow adapter 或 data connector 赋予，monitor 不从原始文本推断；攻击者可污染 tool output、shared memory、inter-agent message。
  - §3.2 Eq.(1)：grant `G=<h,p,L,O,S,d,r>`。
  - §3.4 Eq.(3)：holder、purpose、operation、labels、sink、activeLineage 合取授权。
  - §3.5 Eq.(4)：purpose/labels/operations/sinks/depth 五维衰减；父 inactive 或 depth zero 时拒绝委托；每跳至少收窄一维。
  - §3.6：`revoke(c)` 标记 c 与全部 descendants；任一祖先 revoked 则拒绝。
  - §3.7：trace-level safety invariant。
  - §4.1–4.2：monitor 操作 `MintRoot/Delegate/Revoke/Authorize`；覆盖 tool calls、memory writes、inter-agent messages、delegation requests。
  - §4.3：adapter 在 TCB；connector-owned labels、workflow schema、confirmed external sinks、signed grant log、default-deny。
  - §5.2：五个 enterprise workflows；45 attacked instances；517,401 Enron messages。
  - §5.4：Qwen2.5-7B 42/45、Llama-3.2-3B 44/45 提出攻击者目标动作，DelegateGuard 全部阻断。
  - §5.5：90 runs，泄漏率 0.844→0.20，45/45 benign completion。
  - §5.6 Table 1/2、Proposition 1：authorized 且 externally observable sink 上，内容/数量盲的能力监控器不能阻止泄露；DelegateGuard 3/26、9/93、36/84。
  - §5.7 / Appendix Table 3：least-privilege 0/45；单个 convenience external sink 放行 30/45；dropped labels + overgrant 也 30/45。
  - §5.8：五个 workflows、三种 topology、450 executions；per-decision check 约 `1–2 μs`，median over 20,000 repetitions，**不是端到端数字**。
  - §6：JSON envelope、结构化模板、trusted adapter、label propagation、mediation boundary、observable legitimate sinks 均为限制。
- **本阶段用途**：运行时优先方案的最强具体基线；用于 S1/S4/S5 和“合法可见 sink 的内容治理边界”。

---

## P2 — AgentCap

- **标题**：AgentCap: Capability-Based Runtime Authorization for Secure LLM Agent Execution
- **版本**：arXiv:2611.00729，NeurIPS 2026 Agents in the Wild Workshop（non-archival）
- **URL**：https://arxiv.org/html/2611.00729
- **等级**：`FULL TEXT`（承接 PIVOT-1；本阶段复核 §1–3.1）
- **定位**：
  - §2 Threat Model：信任 policy engine、MCP wrapper、authorization gateway、keys、transport；对手控制 retrieved content、tool outputs、inter-agent messages。
  - §3.1：token `τ=<j,u,a,r,i,s,θ,q,e,b,P,G,ρ>`，Ed25519/JWT；网关检查 expiry、revocation、remaining budget、presenting agent、请求一致性。
  - §3.1：`a'=a`、`r'=r`、`b'≤b`、`e'≤e`、`d'<d`；仅 session-bound parent-child 委托。
  - Abstract：AgentDojo/InjecAgent 每个模型—基准设置均降低 ASR；GPT-5.4 两个基准 ASR 0%；controlled scenarios ASR 0%。
- **关键边界**：无隐藏 principal/委托图/属性；budget 当前值依赖可信网关；不证明外部副作用真实发生。
- **本阶段用途**：Agent 运行时能力的第二基线，覆盖工具边界、参数 provenance 与 session 内衰减。

---

## P3 — Macaroons

- **标题**：Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud
- **版本**：NDSS 2014，DOI `10.14722/ndss.2014.23212`
- **URL**：https://www.ndss-symposium.org/wp-content/uploads/2017/09/04_3_1.pdf
- **等级**：`FULL TEXT`（承接 PIVOT-1）
- **定位**：§III-A/Fig.3–5 嵌套 HMAC caveat 链；派生只能增加约束；§III-C 第三方 caveat 与选择性披露；目标服务验证。
- **关键边界**：隐私是“目标服务不知道某些断言”，不是隐藏完整委托图；验证者是目标服务，不是任意陌生人。
- **本阶段用途**：传统 caveat 衰减基线。

---

## P4 — 对象能力系统

- **标题**：Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control
- **版本**：Miller, Johns Hopkins PhD thesis, 2006
- **URL**：https://worrydream.com/refs/Miller_2006_-_Robust_Composition.pdf
- **等级**：`FULL TEXT`（承接 PIVOT-1）
- **定位**：§2.1–2.2 引用即权限与 attenuation；§9 caretaker/membrane 撤销模式；§9.4 权限拓扑与对象行为。
- **关键边界**：无面向陌生验证者的隐藏密码学证明；保证依赖对象规则与完整调解。
- **本阶段用途**：传统能力基线。

---

## P5 — SPKI/SDSI 与 X.509 Proxy Certificate

- **RFC 2693**：https://www.rfc-editor.org/rfc/rfc2693.txt ，`FULL TEXT`。§4.1 delegation bit；§6.1 5-tuple；§6.3 `AIntersect` 链归约；§5 有效期/CRL/revalidation。
- **RFC 3820**：https://www.rfc-editor.org/rfc/rfc3820.txt ，`FULL TEXT`。§3–4 proxy certificate、path length、timed CRL/revalidation；§6 策略语言语义交给使用方。
- **本阶段用途**：公开主体、公开授权字符串的链式委托与撤销基线。

---

## P6 — BCCKLS DAC

- **标题**：Randomizable Proofs and Delegatable Anonymous Credentials
- **版本**：CRYPTO 2009，DOI `10.1007/978-3-642-03356-8_7`
- **URL**：https://cs.brown.edu/people/alysyans/papers/bcckls09.pdf
- **等级**：`FULL TEXT`（承接 PIVOT-1）
- **定位**：§1 匿名获取/委托/证明 level-L 链；§3 `CredVerify`；§3.1 anonymity 与 unforgeability 定义。
- **关键边界**：证明“来自 root 的 level-L 匿名链成立”，不自动证明任意语义偏序下的子权限、预算守恒或 Agent 工具调用执行。
- **本阶段用途**：隐私委托凭证基线，也是防止夸大 DAC 语义的主要反证。

---

## P7 — DAC 近邻补证

- **DAAC-CR / FDAAC-CR**：IACR ePrint 2024/610；最终版 IEEE TIFS 20:7572–7587 (2025)。`ABSTRACT`。摘要称细粒度属性委托、限制后续委托深度/属性集、任一凭证撤销后下游失效。ePrint PDF 403，未取得最终版全文，不单独承担强判断。
- **Bruse et al. 2022**：USENIX Security 2022 / ePrint 2022/670。`ABSTRACT`。摘要称非单调访问结构、限制再委托与有效期、公开可验证撤销。
- **Constant-Size Decentralized DAC**：ePrint 2024/1684。`ABSTRACT`。摘要称常数大小、隐藏签发者/委托者、深度/次数/时间限制。
- **本阶段用途**：佐证“限制再委托 + 隐藏凭证 + 撤销”不是单点空白。

---

## P8 — ZKM 基础规范

- **标题**：Zero-Knowledge Mandates (ZKM) Protocol Specification v0.1.0-draft
- **版本/日期**：v0.1.0-draft，2026-10-27；Noir / UltraHonk (BN254)
- **URL**：https://zkm.dev/spec/index.html
- **等级**：`FULL TEXT`
- **定位**：
  - 顶部元数据：Status Draft；Proving System Noir/UltraHonk (BN254)。
  - §1.1：verifier learns only `valid mandate · unrevoked · within remaining cap · unexpired · policy satisfied`；不学 principal identity、original cap、prior spend history；stranger verifiability、conservation of authority、principal-only revocation。
  - §3：base issuance self-issued；proof deliberately does NOT establish who the principal is or that principal differs from agent。
  - §4.3：`Σ remaining_cap(successors)+spent_amount+retired_amount=remaining_cap(input)`。
  - §4.6：observer 仍可见 asset_id、settlement context、时间接近性、transition kind 与 successor arity；活动是 unattributable，不是 invisible。
  - §1.3 Non-Goals：只定义一个 effect `zkm:effect:value-transfer:v1`；不定义 non-financial effects。
  - §1.3 Custody threat model：holder 可不经 mandate 用普通 ZKA transfer 移动托管价值；cap/expiry/policy/revocation 不施加 custody loss limit。
  - §5 Reference implementation status：`noir/zkm_issuance`、`noir/zkm_mandate_transition`、`noir/zkm_spend_conjoined` 等参考实现；target deployment adoption 是独立 gate；文本未给出 proof 性能数字。
- **成熟度**：`SPECIFIED=YES`；`IMPLEMENTED=PARTIAL`（参考实现存在，但不等同完整部署）；`DEPLOYED=UNKNOWN/NO`；`BENCHMARKED=UNKNOWN/NO`（无 proof 性能数字）。

---

## P9 — ZKM Non-Financial Effect Profiles

- **标题**：ZKM Non-Financial Effect Profiles — Framework, Versioning and Compatibility
- **版本/日期**：v0.1.0-draft，2026-10-27，Revision 8
- **URL**：https://github.com/pyramidal-io/ZKM/blob/main/docs/zkm_nonfinancial_profiles.md
- **等级**：`FULL TEXT`
- **定位**：
  - §1：“Filing or merging them authorizes no implementation and no deployment.” 所有 non-financial profiles 仍 `reserved`；有 pinned mechanics 和 conformance vectors，但“specified”不等于 deployable。
  - §1 Ownership：ZKM owns effect-profile type system、in-circuit authorization、quota conservation、attenuation、depth、revocation；resource owner/backend owns access enforcement、effect performance、assurance/recovery。
  - §3.2：mandate proof 对非金融访问 `necessary and never sufficient`；backend 必须独立确认 principal standing。
  - §3.2 `fc-08`：`resource_scope` 与 `purpose_scope` 低熵，必须 blinding，blinding term 非零。
  - §3.1 `att-01`–`att-10`：禁止 profile switch、binding switch、lineage break、depth regression、duration extension、resource/purpose widening、unit increase、blinding reuse；invariants 是 floor 不是 ceiling。
  - §1 Non-goals：无 arbitrary-effect exactly-once、无 universal capability registry、无 public delegation lineage、无 ZKA custody/exit revocation。
  - §4.4：ZKM serializes authority consumption, not effects；backend 可能执行 0 次、2 次或记录丢失。
  - §4.6 `ba-04`：authorization/reservation/consumption/dispatch 证据不是 delivery evidence。
- **成熟度**：`SPECIFIED=YES`；`IMPLEMENTED=UNKNOWN`（公开快照不含 registry/checker/vectors）；`DEPLOYED=NO`（reserved）；`BENCHMARKED=UNKNOWN`。

---

## P10 — CVA

- **标题**：Cryptographically verifiable authorization for autonomous AI agents: a falsifiable hypothesis and proof of concept
- **版本**：Front. Comput. Sci. 8:1966725, 2026-09-24，DOI `10.3389/fcomp.2026.1966725`
- **URL**：https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1966725/full
- **等级**：`FULL TEXT`（承接 B.1；本阶段复核 §1 与成熟度）
- **定位**：
  - Eq.(8)：`Identity Evidence ≢ Authorization Evidence ≢ Execution Evidence`。
  - Eq.(3)：`Delegate(U,Ai,κ) ⇏ AuthZ(qi)`。
  - §5.2/§7/Table 2：context binding 与 runtime execution binding 为 Open；PoC 是 “not presented as a complete validation”。
  - §5：Groth16/Circom/snarkjs/bn128 PoC 实例化选定模型元素；未给 benchmark；未部署。
- **成熟度**：`SPECIFIED=YES`；`IMPLEMENTED=PARTIAL`；`DEPLOYED=UNKNOWN/NO`；`BENCHMARKED=NO`。
- **本阶段用途**：不能把 CVA 写成“已完成 ZK 授权系统”；它是问题定义与部分 PoC。

---

## P11 — 执行信任锚

### P11a — AER-1

- `draft-zambo-aer1-24`：https://www.ietf.org/archive/id/draft-zambo-aer1-24.txt ，`FULL TEXT`。§13.1 只绑定记录字节；恶意生成器可产生攻击者控制证据；§13.2 签发者认证不在规范内。
- `draft-ward-srfi-attribution-profile-aer1-00`：https://www.ietf.org/archive/id/draft-ward-srfi-attribution-profile-aer1-00.txt ，`FULL TEXT`。§13.1 签名只证明密钥与 header identity，不证明工作发生、结果正确或密钥归属预期主体。
- **状态**：IETF Internet-Draft，不是正式 RFC。

### P11b — SCITT

- RFC 9943：https://www.rfc-editor.org/rfc/rfc9943.txt ，`FULL TEXT`。Receipt 证明日志注册与包含性；§8.3 relying party 必须信任 Receipt Issuer 密钥和真实身份；不证明日志外副作用真实发生。

### P11c — RATS

- RFC 9334：https://www.rfc-editor.org/rfc/rfc9334.txt ，`FULL TEXT`。§3、§8.1、§8.4、§10、§11；freshness 依赖 reference time 与最大 age；Relying Party 必须信任 Verifier；TEE 时钟常在可信边界外。

### P11d — SentinelAgent / VET

- SentinelAgent：arXiv:2606.23002v1，`FULL TEXT`（承接 PIVOT-1）。hash 链 + DAS 签名 + `σ_{i+1}⊆σ_i`；意图保持是结构检查；安全归约到可信 DAS；复杂改写 TPR 13%。
- VET：arXiv:2607.19658v1，`FULL TEXT`（承接 PIVOT-1）。只绑定输出与 Agent Identity Document；明确不支持层级 Agent、缺少 freshness、依赖 honest-but-curious notary。

---

## P12 — B.1.1 本地原始实验

- **路径**：`reports/B1.1-execution-trust-anchor-audit.md`、`results/B1.1/e2-results.csv`、`results/B1.1/e2-metrics.md`、`results/B1.1/hypothesis-reassessment.md`
- **等级**：`IMPLEMENTATION`
- **事实**：E2.1 10/10 执行后检测（B 类）；E2.2 100/100 合法密钥签出自洽虚假回执，被 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0（C 类）。
- **边界**：这是测试夹具与 T1 模型下的结果，不是生产漏洞；说明回执有效不等于执行真实。

---

## P13 — 其他 Agent 授权近邻

- Progent：arXiv:2504.11703v3，`FULL TEXT`（承接 B.2）；符号策略 + SMT 单调收窄；无 ZK 隐藏委托。
- MiniScope：arXiv:2512.11147v2，`FULL TEXT`（承接 B.2）；任务中心分层最小权限；无隐藏多跳证明。
- ScopeGate：arXiv:2606.28679 中的系统，不是独立论文，`FULL TEXT`（承接 B.2）；五阶段 PDP/PEP，逐参数 fail-closed。
- RTBAS：arXiv:2502.08966，`ABSTRACT`（经 DelegateGuard §7 引用）；label-flow IFC 代表。
- zk-creds：IEEE S&P 2023，`META_FULL / MECHANISM_ABSTRACT`（承接 B.1）；现有身份基础设施 + zkSNARK 匿名凭证。
- HE-ABAC：Cybersecurity 2025，DOI `10.1186/s42400-024-00323-8`，`FULL TEXT`（承接 B.1）；同态加密 + 隐私 ABAC。

---

## 覆盖与局限

1. 五组相关工作均至少有一项一手证据；本阶段新增全文核查重点是 DelegateGuard、ZKM base、ZKM non-financial profiles 与 AgentCap。
2. DAAC-CR、Bruse 2022、Constant-Size DAC 只按官方摘要使用；不把摘要写成全文结论。
3. DelegateGuard 的 1–2 μs 是 per-decision set-membership，不是端到端工作流开销；论文未给硬件配置。
4. ZKM 与 CVA 均未提供可比的 proof 性能数字；本阶段不得声称 ZKP 的普遍性能优势或成本劣势。
5. 本阶段没有新实验；所有实验数字均来自上述一手资料或仓库既有原始产物。
