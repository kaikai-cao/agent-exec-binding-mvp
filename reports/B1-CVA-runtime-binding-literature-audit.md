# B.1 — CVA Runtime Binding 文献—源码差异审计报告

**仓库**：`kaikai-cao/agent-exec-binding-mvp`
**审查基线**：`f3048571268642696616d9f38c536d9449106918`（冻结 main）
**审计分支**：`b1-cva-runtime-binding-audit`（从基线检出，不合并 main）
**审计日期**：2026-11-30
**阶段结论**：**NARROW_SCOPE**（方向有价值，但必须缩小问题；非 PAPER_GO）

---

## 0. 本次审计的边界（先声明没做什么）

这是一次**纯只读的文献—源码差异审查**。本阶段：
- 未修改任何生产源码 / Cargo / 历史实验 / 报告；
- 未运行任何 Python 测试、未运行 `cargo`/MockProver、未生成任何 proof；
- 未把 MockProver 写成真实 ZK proof，未把工具签名回执写成对真实外部执行的独立密码学证明；
- 未把文献摘要或二手综述当作原始证据；
- 未把 R2.8 分支（`f115f960`，比基线多 647 行）的实现混入本基线矩阵。

所有关于"测试通过/失败"的引用都指**测试代码中登记的断言逻辑 `[T]`**，不是本次运行观测。详见 `results/B1-LIT/evidence-limitations.md`。

**门禁记录**：切换前 HEAD 为 `f115f960`（R2.8 分支），与任务包要求的 `f304857` 不符，已按纪律停止并报告；获用户授权后执行 `git checkout main`，确认 HEAD 精确为 `f304857`、工作区 clean、本地/远端 main 均为 `f304857`、R2.8 分支 tip 保持不变（`f115f960`），才创建独立 B.1 分支。

---

## 1. 一句话结论

**路线 B 仍值得做，但"Agent 工具调用需要独立授权"本身已被相关工作充分覆盖，不能作为贡献。** 现有原型比相关工作多出来的、且尚未被覆盖的东西，集中在两个很窄的格子：**（1）恶意/自洽工具适配器下的运行时执行绑定**（CVA 明确列为开放问题）；**（2）不可信授权方场景下的隐藏聚合配额可验证性**（但当前电路的孤立状态使其尚未兑现）。因此结论是 `NARROW_SCOPE`：把宽泛的"Agent 执行绑定"收缩为一个可证伪的具体安全定义 + 一个低成本就能先验证的实证缺口（E2.2 分类结果落盘），再决定是否投入。

---

## 2. 工程上：这个 MVP 实际做成了什么

基于 `results/B1-LIT/source-implementation-matrix.md`（逐文件带行号）：

- **三个 Python 模块都是 Ed25519 签名基线（非 ZK）**：
  - `agent_exec_binding.py`（642 行）：request/context/policy/schema/nonce 精确绑定，端到端 JSON 快照防 TOCTOU（L395-496），工具签名回执 + 8 项绑定，签名审计链。对可观察的适配器偏离能**事后检测**，源码明言"cannot prevent side effects"（L484-488）。
  - `plan_batch.py`（481 行）：计划级签名 grant + SHA-256 Merkle plan root + 逐步 inclusion + nullifier + 顺序约束；私有 aggregate budget 由可信授权方检查、不进 grant。
  - `data_access.py`（581 行）：非金融只读数据访问，隐藏聚合行配额的 SHA-256 承诺；网关信任授权方的谓词判断、不独立验证。
- **一个真实但孤立的 Halo2 电路**：`zk-v2-host/src/quota_circuit.rs`（593 行）只证明固定三动作配额子关系（budget/limit/blinding → Poseidon 承诺、单步 ≤ L、sum ≤ B），公开实例只有 `instance[0]`；测试全是 `MockProver`（K=9），无真实 proof。文件头明确 non-goals：不证明 plan root / statement commitment / 可变 n / schema 兼容 / receipt / Ed25519。
- **Host 参考实现 ≠ 电路约束**：`lib.rs` 的 Poseidon 16 叶树、statement commitment、8 项 public input 都是 host 侧计算，注释明确"not a substitute for constraints"（L350-351）；`demo_statement` 用 fixture digest `[0x11;32]/[0x22;32]`。
- **ZK 与执行网关未集成**：威胁模型 L103-106、规格 v0.2 L352-367、README_STEP3_2 L18-29 三处一致确认。规格描述的是目标关系，不是当前能力。

**工程判断**：这是一个覆盖面广、测试扎实的**签名原型 + 配额 ZK 子电路**，不是端到端 ZK Agent 执行授权。

---

## 3. 研究上：相关工作到底覆盖了什么（16 维矩阵摘要）

完整矩阵见 `results/B1-LIT/related-work-matrix.md`。证据等级：CVA 与 ZKM 本次亲自读全文；AgentCap/Progent/MiniScope/Capability Gates/AER-1 读 arxiv/IETF 原文摘要；Macaroons/RFC9700/RFC9449/zk-creds/HE-ABAC 由文献子代理核实；AER-1 摘要与官方仓库说明亲自核实。

### 3.1 已经不是空白的方向（不能当创新）
1. **工具边界授权 + 具体参数 fail-closed 检查**：AgentCap（MCP wrapper、short-lived budget-bounded capability、参数来源追踪）、ScopeGate（出自 arXiv:2606.28679，五阶段 PDP/PEP，0/48 静态绕过、0/29 未授权）、Progent（符号策略 + SMT 单调收窄）、MiniScope（分层最小权限）。**四家已覆盖。**
2. **能力委托与衰减**：AgentCap（session-bound parent-child，budget/lifetime 只减）、Macaroons（NDSS'14 的经典 caveat 链衰减）。**成熟方向。**
3. **隐藏属性/额度的密码学授权验证**：ZKM v0.1.0-draft（隐藏 principal/cap/余额/历史 + nullifier + cap-consumption UTXO + 执行时证明，Noir/UltraHonk）、zk-creds（S&P'2023）、HE-ABAC（Cybersecurity 2025）。**"隐藏额度 + ZKP"本身不是创新点。**
4. **请求绑定的 ZK 授权**：CVA（Groth16 + Circom + snarkjs + bn128，`hplan=SHA256(plan)`，principal 用 Poseidon，属性隐藏）。**"提出 Agent 请求绑定授权证明"已被正式发表。**
5. **执行回执规范草案**：AER-1（`draft-zambo-aer1-26`）是 IETF **Internet-Draft（individual，Informational 意向；非 RFC/正式标准）**，定义可移植执行回执 + workflow Merkle 聚合；官方明确其只证明"记录未被篡改/字节与承诺匹配"，不证明"答案正确"或外部副作用真实发生。

### 3.2 关键文献标识纠正（避免以讹传讹）
- **Progent** 实际标题是 *Securing AI Agents with Privilege Control*，非任务包所写 "Programmable Privilege Control for LLM Agents"。
- **MiniScope** 实际标题是 *Authorizing Agents with Least-Privilege Permissions*，非任务包所写长标题。
- **ScopeGate 不是独立论文**，是 arXiv:2606.28679 内提出的系统。
- **CVA 的 PoC 边界**：context binding 与 runtime execution binding 均为 Open（§5.2/§7/Table2）；PoC 自述"not a complete validation"（§5.1）；无 benchmark、无独立电路审计、网关部分可信（§7）。

### 3.3 真正留下的窄缺口（矩阵第 11/13 行）
- **Runtime execution evidence / malicious tool adapter**：几乎全部相关工作为 ❌ 或 Open。CVA 把它作为结构性开放问题（§4.5：`VerifyAuth=1 ⇏ q_exec=q_auth`；§8 Eq56 三层分离）。AER-1 从标准侧面确认回执≠执行真实性。
- **独立验证隐藏谓词**（ZKP 的独占增量）：ZKM/W1 有，但 W15 限于支付、W1 无聚合配额且网关部分可信；当前本项目电路尚未兑现此能力。

---

## 4. 四个研究问题的回答

### RQ1：CVA 授权—执行绑定，工具回执是否补上？
**没有。** 详见 `threat-model-gaps.md`。
- CVA 的缺口在"proof 证明请求满足策略，但不保证运行时执行同一请求"（§4.5）。
- 本项目工具回执是"可信工具对执行声明的签名 + 事后一致性检查"：E2.1 型偏离（适配器改 filter 但诚实签回执）可被事后检出，但源码明言不能阻止副作用（ASR 保持 1.0，源码 `[S]` L1271）；E2.2 型（合法密钥签自洽于原授权的虚假回执）——测试代码刻意不预设判定、运行时按 A/B/C/D 分类，**但基线仓库没有保存该分类的落盘产物**（`evidence-limitations.md` L1，`NOT_INDEPENDENTLY_VERIFIED`）。从源码逻辑推演，其 8 项绑定表面上会全部匹配（测试断言 L1743 `mismatched == []` 佐证适配器构造意图），可能落入 C（未检出的执行后副作用），但**此推演未被本次运行验证，不得写成结论**。
- 回执密钥泄露、数据库内容真实性、恶意工具服务均被本项目威胁模型明确排除（L73-75）。
- **B.1.1 修订注记**：E2.1/E2.2 中“适配器偏离真实查询，并在 T1 下用合法工具密钥签自洽虚假回执”的攻击能力**超出原 MVP 的 T0 可信工具假设**，属于信任边界压力测试，不是在 T0 内发现生产漏洞。B.1.1 已实际运行并落盘：E2.1 10/10 为执行后检测（B 类），E2.2 100/100 为执行后未检出（C 类）；因此 B.1 中该项不再是 `NOT_INDEPENDENTLY_VERIFIED`，但结论仍限定于测试夹具与 T1 模型。

### RQ2：ZKP 的必要性
详见 `zkp-necessity-analysis.md`。
- **条件化不可替代场景（限定于本阶段比较过的机制与 T0/T1/T2/T3 信任模型）**：在授权方可信度不足、验证者既要保护私有属性又要独立验证隐藏谓词时，ZKP 相对 Ed25519 grant / Macaroons / DPoP 具有独占增量；若组织信任授权方，则现有签名 + commitment 已够，ZKP 无必要。该判断不扩展到未比较的 TEE/可验证执行组合：执行绑定本身不能靠 ZKP 解决，若执行细节可公开或 TEE 可信根可接受，ZKP 也未必必要。
- **执行绑定不能靠 ZKP**：CVA 明确（§4.5），需 TEE/远程证明/可验证执行回执等执行时信任锚。
- **本项目当前未跨过门槛**：电路孤立、只证配额承诺、未接入网关。

### RQ3：多步隐私数据访问
- 签名基线完整实现了"计划根 + 逐步 inclusion + nullifier + 顺序 + 聚合行配额承诺 + 工具回执"（`data_access.py`）。
- 与完整流程的差距（规格 v0.2 + README_STEP3_2）：电路不含 16 叶 plan root、8 项 statement、可变 n/padding、schema 兼容、allowlist 成员证明、Ed25519 envelope、receipt；未接入执行网关。**当前三步 Halo2 子电路仅覆盖 `sum(max_rows)≤B` 与配额承诺。**

### RQ4：与最新工作比较
- AgentCap/ScopeGate/Progent/MiniScope 已覆盖"工具边界授权/参数检查/衰减/最小权限"；ZKM 覆盖"隐藏额度 + 执行时证明"；CVA 覆盖"请求绑定 ZK 授权 + 执行绑定缺口定义"；AER-1 覆盖"执行回执规范草案（Internet-Draft，非 RFC/正式标准）"。
- 不得将上述性质包装成创新。可能的具体增量只剩 RQ1 的执行绑定组合与 RQ2 的不可信授权方场景，且都很窄。

---

## 5. 三个候选研究假设（`research-hypotheses.md`）

- **H1 不可信授权方下的隐藏聚合配额可验证授权**：ZKP 独占增量，但 ZKM/CVA 已占先；需完整电路 + 集成 + 实测。
- **H2 授权—执行证据组合与执行时信任锚**（最贴近 CVA 开放问题，与本项目 E2.1/E2.2 基础契合）：必须先补 E2.2 落盘缺口；恶意工具需 TEE/远程证明。
- **H3 批量 ZK 授权与逐步执行的开销权衡**：无实测基础，CVA 也缺 benchmark；单独做易沦为工程量测。

每个假设含对手能力、信任假设、安全目标、已有工作、未解决部分、密码学/ZKP 必要性、证伪方式、最小实验、贡献与风险，见文件全文。

---

## 6. 下一阶段决策（完整比较见 `next-stage-decision.md`）

- 路线 A（状态安全/防回滚）：缺密码学不可替代性，偏离主线 → 不推荐。
- **路线 B（Agent 执行绑定）：问题最新、基础最贴合、直击 CVA 开放问题 → 推荐为优先调研方向（非最终选题）。**
- 路线 C（隐私查询）：缺泄露模型与组件，离当前原型远 → 备选。

**进入下一轮的两个前置条件**：(1) 取得 E2.2 自洽恶意回执的实际分类落盘产物；(2) 完成相关工作矩阵中摘要级条目的全文补强。若 E2.2 显示现有回执已足够（category A）或相关工作已完全覆盖，则按纪律 PIVOT。

---

## 7. 结论边界（不得越过的线）

即使本阶段为 `NARROW_SCOPE`，也不得声称：完成形式化 soundness 证明；证明不存在其他恶意输入；实现 anti-rollback/anti-fork/共识；证明 Genesis/工具来源真实性；实现递归 SNARK 或 proof aggregation；达到生产安全。本阶段**没有** PAPER_GO。

---

## 8. 交付文件索引

- 主报告：`reports/B1-CVA-runtime-binding-literature-audit.md`（本文件）
- `results/B1-LIT/source-implementation-matrix.md` — 源码实现矩阵（16 维「本项目」列 + 行号）
- `results/B1-LIT/related-work-matrix.md` — 16 维相关工作对比矩阵 + 证据等级 + 文献标识纠正
- `results/B1-LIT/threat-model-gaps.md` — RQ1 威胁模型缺口（A/B/C/D、TOCTOU、输出伪造、密钥泄露）
- `results/B1-LIT/zkp-necessity-analysis.md` — RQ2 ZKP 必要性
- `results/B1-LIT/research-hypotheses.md` — 三个候选假设（H1/H2/H3）
- `results/B1-LIT/next-stage-decision.md` — 路线 A/B/C 比较与推荐
- `results/B1-LIT/evidence-limitations.md` — 证据局限与 NOT_INDEPENDENTLY_VERIFIED 清单
- `results/B1-LIT/sha256.txt` — 外部 Python 生成的产物哈希清单（不含自身）
