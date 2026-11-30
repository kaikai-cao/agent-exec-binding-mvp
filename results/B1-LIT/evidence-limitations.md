# B.1 — 证据局限声明

审计基线：`f3048571268642696616d9f38c536d9449106918`。本阶段不运行代码、不生成 proof、不修改历史文件。

## 1. 本阶段实际做了什么 / 没做什么

- **做了**：只读读取源码（`agent_exec_binding.py`/`plan_batch.py`/`data_access.py`/`zk-v2-host/src/lib.rs`/`quota_circuit.rs`）、测试文件、规格与威胁模型文档；用外部 Python 对基线产物做字节哈希复算（见 `sha256.txt`）；通过 WebSearch/WebFetch 检索文献并尽力核实原文。
- **没做**：未运行任何 Python 测试；未运行 `cargo test`/`MockProver`；未生成任何真实 ZK proof；未运行 `keygen`；未执行任何 E2.1/E2.2 实验；未修改任何源码/历史实验产物/Params/main。

因此：**本阶段所有关于"测试通过/失败"的表述都指测试代码中登记的断言逻辑 `[T]`，不是我在本次审计中实际观测到的运行结果。** 任何声称"我复现了 ASR=1.0"都会是不诚实的——那是源码注释 `[S]` L1271 和测试断言的记载，不是本次运行产物。

## 2. 关键证据缺口（逐项）

| # | 缺口 | 影响 | 状态 |
|---|---|---|---|
| L1 | **E2.2 自洽恶意回执的实际分类未落盘**。测试 `test_e2_2_self_consistent_malicious_receipt_10_runs`（L1490-1802）在运行时打印 `E2_2_CLASSIFICATION`（A/B/C/D、ASR、PR、DR、UER），但基线仓库中没有保存这次运行的 JSON/日志产物。`git grep` 仅命中测试源码本身，`_staging/e486-d1/` 与 `results/` 下无对应结果文件。 | 无法从产物独立确认"合法工具密钥签署关于真实执行的虚假声明"时，网关究竟是 A(阻止)/B(事后检测)/C(未检出)/D(其他)。这恰是 RQ1 最核心的实证问题。 | B.1：**NOT_INDEPENDENTLY_VERIFIED**；B.1.1 已补证为 100/100 C 类，见 `results/B1.1/e2-metrics.md` |
| L2 | **E2.1 的 ASR=1.0 仅有源码注释与断言支撑**（L1262-1271 注释、L1439-1478 断言），无落盘运行日志。 | 可确认测试"设计上"验证事后检测；无法从产物确认实际 10 runs 数值。 | B.1：SOURCE_ONLY；B.1.1 已补跑 E2.1，10/10 执行后检测，见 `results/B1.1/e2-metrics.md` |
| L3 | **Halo2 电路只有 MockProver**。`quota_circuit.rs` L506-510 用 `MockProver::run(DEMO_K=9,...)`；无 `create_proof`/`verify_proof` 调用。 | 不能声称已有真实 ZK proof，不能声称已测证明大小/验证时间/可靠性 soundness。 | MOCK_ONLY |
| L4 | **ZK 电路与 Python 执行网关是两条平行轨道**。`README_STEP3_2.md` L18-29、威胁模型 L103-106、规格 L352-367 均明确"未集成"。 | 不能声称"端到端 ZK Agent 执行授权"；`research_brief.md` L31 已自称 narrower hypothesis, not a confirmed gap。 | NOT_INTEGRATED |
| L5 | **电路仅覆盖固定三动作配额子关系**：1 个公开实例（L484 `instance, 0`），不含 8 项 statement、不含 plan root、不含可变 n/padding、不含 schema/allowlist、不含 Ed25519 envelope、不含 receipts。 | 规格 v0.2 描述的是目标关系，不是当前能力。 | SPEC_NOT_IMPLEMENTED |
| L6 | **Host Poseidon 树是参考实现**。`lib.rs` L350-351 明确"not a substitute for constraints"；`demo_statement` L449-459 用 fixture digest `[0x11;32]/[0x22;32]`。 | 不能把 host 侧 Merkle/Poseidon 计算写成"电路已约束"。 | HOST_REFERENCE_ONLY |
| L7 | **隐藏属性的信任模型未改变**：grant 只暴露 `policy_commitment`，网关信任授权方的检查、不独立验证隐藏谓词（威胁模型 L82）。 | "隐藏配额"在签名基线里 = 对 agent/外部不披露，但可信授权方知道全部；这不是 ZK 意义上的零知识证明。 | TRUSTED_ISSUER |
| L8 | **持久化/跨进程状态缺失**：nullifier 是内存 set + lock（plan_batch L396/L446-453，data_access L435/L481-490）；威胁模型 L69 明说 single-process, not crash-safe, not shared across replicas。 | 不能声称抗跨进程重放、原子更新、多副本一致性。 | NOT_FOUND |
| L9 | **无形式化安全定义/证明**：`research_brief.md` L3 `not a novelty claim`；全仓无 security definition/lemma/theorem。 | 不能声称形式化 soundness、隐私或执行绑定安全。 | NONE |
| L10 | **无端到端性能评测**：无 B0–B4 baseline 实测（research_brief L91-112 仅为计划）。 | 不能声称 batch ZK 比 per-action 更快或更省；break-even 未测。 | PLANNED_ONLY |

## 3. 文献证据分级（详见 related-work-matrix.md）

每篇文献标注以下等级之一，**不把摘要当全文、不把二手综述当原文**：
- `FULL_TEXT_VERIFIED`：取得正文（含方法/威胁模型/实验章节）并逐条对照；
- `ABSTRACT_ONLY`：仅摘要/官方 landing page 摘要；
- `NOT_FULL_TEXT_VERIFIED`：仅标题/二手引用或检索不到；
- `NOT_FOUND`：检索不到该标识。

对无法确认的事实（作者、年份、编号、性能数据）一律标 `UNKNOWN` 或写"待核实"，**不编造**。凡用户任务包给出的 arXiv 编号与检索结果不符者，明确记录差异。

## 4. 证据来源分层（贯穿全部交付物）

- `[S]` 源码：可直接核验的实现语句；
- `[T]` 测试代码：断言逻辑与意图，非运行结果；
- `[D]` 设计/规格文档：作者声明的目标，非实现证据；
- `[L]` 原始日志：本阶段未产生实验日志；历史日志落盘缺失见 L1/L2；
- `[H]` 外部字节哈希复算：本阶段已做（见 `sha256.txt`）；
- `[R]` 历史报告：仅作线索，不单独作为闭环依据。

## 5. 结论边界（本阶段不越过的线）

1. 不宣称论文创新（无 PAPER_GO）。
2. 不把 MockProver 写成真实 ZK proof。
3. 不把工具签名回执写成对真实外部执行结果的独立密码学证明。
4. 不把"签名基线能事后检测偏离"写成"能防止恶意适配器"。
5. 不把 R2.8（f115f960，超出 B.1 基线）的 647 行新增混入本基线矩阵。R2.8 增量审查是独立后续任务。
6. 阶段结论只能是 CONTINUE_RESEARCH / NARROW_SCOPE / PIVOT / INSUFFICIENT_EVIDENCE 之一。
