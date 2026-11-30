# B.1 — ZKP 必要性分析（RQ2）

基线：`f3048571268642696616d9f38c536d9449106918`。证据标记见 `evidence-limitations.md`。

## 0. RQ2 任务定义

比较四类机制，回答"什么隐私需求使 ZKP 必要"：
1. Ed25519 request-bound grant（本项目基线）；
2. Macaroons（可委托、带 caveat 的凭证）；
3. DPoP / sender-constrained token（RFC 9449）；
4. ZK authorization proof（CVA 的 Groth16 PoC + 本项目 Halo2 配额子电路）。

**纪律**：如果普通签名授权已满足目标，不为用 Halo2 而强行引入 ZKP。文献事实以原文为准；凡全文未核实者标注等级。

## 1. 各机制实际提供的能力（先厘清"谁解决什么"）

| 能力 | Ed25519 grant（本项目 `[S]`） | Macaroons（NDSS'14 `[FULL]`） | DPoP（RFC 9449 `[FULL]`） | ZK auth proof（CVA `[FULL]`） |
|---|---|---|---|---|
| 请求精确绑定 | request_hash 进签名载荷（L242/452） | PARTIAL：caveat 限定 chunk/operation，非密码学绑具体请求消息（§3） | YES：htm/htu 绑定方法与 URI、ath 绑 token（§4.2） | plan-level SHA256 commitment `hplan`（§5.2 Eq52，partial） |
| 上下文绑定 | context_hash 进签名（L243/454） | PARTIAL：first-party caveat 可限 source IP/ChannelID（§3） | NO | **Open：无显式 context commitment**（§5.2/§7） |
| schema/版本绑定 | tool_schema_hash 取自可信适配器（L456-459） | NO | NO | 非 CVA PoC 范围 |
| 新鲜度/防重放 | nonce + TTL + 网关内存 set（L246/471） | PARTIAL：第三方时间/风险 caveat 近似，无通用 nonce | YES：jti + nonce + iat（§11.1） | 电路外网关执行（§5.2，Implemented externally） |
| 委托衰减 | 无 | **YES（核心）**：HMAC 链加 caveat 单向收窄（§3） | NO | 单 agent，多agent 委托链为开放问题（§6） |
| 隐藏授权属性 | grant 只暴露 policy_commitment（SHA-256），对 agent 隐藏细节；授权方仍知道全部 `[S]` data_access L239-242 | NO：bearer token 内容对持有者可见 | NO | **ZK witness 隐藏属性**（§5.2 Table2：Attribute privacy under Groth16） |
| 隐藏聚合配额 | SHA-256 承诺隐藏 B，网关信任授权方检查 `[S]` L307-308 | NO | NO | CVA PoC 无聚合配额维度（其 circuit 是固定策略算术关系） |
| 独立验证隐藏谓词 | **否**：网关信任授权方（威胁模型 L82） | NO | NO | **是**：验证者只信 proof，不需信授权方对属性的判断（这是 ZKP 的增量） |
| 执行绑定 | 工具签回执 + 事后检测，不阻止（L484-488） | NO | NO | **Open：明确不在 ZKP 层解决**（§4.5/§8，Eq41-43/56） |

> 本表 Macaroons/DPoP/CVA 三列已按原文全文核实（`[FULL]`）。zk-creds（S&P'2023，Rosenberg/White/Garman/Miers）与 HE-ABAC（Kerl 等，Cybersecurity 2025，DOI 10.1186/s42400-024-00323-8）均已全文核实：二者都在 2023/2025 年用 ZKP 隐藏属性并验证属性条件满足访问规则，证明"用 ZKP 做隐私授权验证"本身不新鲜；详见 `related-work-matrix.md`。

## 2. 关键点：ZKP 的增量到底在哪？

从源码与 CVA 原文交叉看，并且**仅在本阶段比较过的 Ed25519 grant / Macaroons / DPoP / CVA PoC 与 T0/T1/T2/T3 信任模型内**，ZKP 相对"Ed25519 grant + 可信授权方"的**实质增量**是：

> **验证者不需要信任授权方对私有属性的判断**。签名基线里，网关验签后仍须相信"授权方确实用真实的 B/L/allowlist 做了检查"——因为 grant 里只有 commitment，没有可独立验证的谓词证明（`data_access.py` L313-327 + 威胁模型 L82）。ZK proof 则让网关在不知道 B/L/allowlist 具体值的前提下，自行验证"承诺背后的值满足配额关系"。

这正是 CVA 强调 authorization evidence 的价值所在（§1：evidence that a concrete request satisfies a policy）。但必须同时承认 CVA 自己列出的边界：
- context binding 在 PoC 中**未实现**（§7 limitation 5）；
- runtime execution binding 是**开放问题**（§4.5/§8）；
- 授权网关仍是部分可信方（§7 limitation 9）；
- 无独立电路审计、无 benchmark、无多 agent 委托链（§7）。

## 3. 本项目的 ZKP 是否兑现了这个增量？— **尚未兑现**

- `[S]` 当前 Halo2 电路只证明固定三动作配额子关系（budget/limit/blinding → Poseidon 承诺；单步 ≤ L；sum ≤ B），公开实例只有 `instance[0]`（`quota_circuit.rs` L474-484）。
- `[S]` 它**不含** 8 项 statement、plan root、context/schema limb、可变 n、allowlist、Ed25519 envelope、receipt。
- `[D]` 规格 v0.2 明说这些是目标（L6-12, L352-367）；威胁模型 L103-106 明说 Rust 原型未接入 Python 网关。
- 因此：**"网关可独立验证隐藏配额谓词"这一 ZKP 增量，在当前基线里既没有电路支撑，也没有接入执行路径**。它仍停留在设计规格。

## 4. 对四类方案的诚实判定

1. **若目标是"对不可信 agent 隐藏配额/属性，同时让可信网关执行策略"** → Ed25519 grant + policy_commitment 已足够（本项目基线已实现，`data_access.py` L239-242/L313-327）。此处引入 ZKP **不必要**。
2. **若目标是"连网关/外部审计者都不信授权方的属性判断"** → 需要 ZKP 让验证者独立验证隐藏谓词。Macaroons/DPoP 都不提供此性质（它们约束持有者/发送方，不证明私有属性满足策略）。此处 ZKP **必要**——但本项目尚未实现到该程度。
3. **若目标是"证明实际执行就是授权的那个请求"（execution binding）** → **ZKP 本身不够**，CVA 原文明确（§4.5）。需要 TEE/远程证明/可验证执行回执等执行时信任锚。本项目的工具签名回执在此属于"可信工具假设下的事后检测"，不是 ZKP 提供的性质（见 threat-model-gaps.md）。
4. **若目标是"可委托、可衰减的授权链"** → Macaroons 是成熟方案；ZKP 不是必需，除非同时要求委托关系与属性隐藏（多 agent 委托 + ZK 是 CVA 的开放方向 §6，本项目无实现）。

## 5. ZKP 必要性结论

- **必要条件存在但范围有限**：在本阶段比较过的机制与 T0/T1/T2/T3 信任模型内，当验证者不能信任授权方对私有属性的判断、但又要保护这些属性时，ZK 授权证明具有不可替代增量（zk-creds / 隐私 ABAC / CVA 都建立在此前提）。该结论不扩展到未比较的 TEE/可验证执行组合；执行绑定本身不能靠 ZKP 解决。
- **本项目当前未跨过这个门槛**：基线执行路径是签名方案，ZK 电路是孤立原型且只覆盖配额承诺；因此现在还不能声称"本项目需要 ZKP"，只能说"若研究问题锁定在不可信授权方场景，ZKP 才有不可替代性"。
- **执行绑定不能靠 ZKP**：无论 CVA 还是本项目，authorization proof 与 runtime execution 之间的分离是结构性的，必须靠执行时信任锚弥合。这是路线选择的关键约束（见 next-stage-decision 与 research-hypotheses）。
