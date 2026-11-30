# PIVOT-1.1 — 方案 A/B/C 定位

**原则**：不因“没有新密码学原语”而否定系统贡献；但也不把已有组件拼接包装成新性质。  
**结论先行**：A、B、C 均有明确适配位置；C 只有在满足“联合陈述 + 共享承诺 + 内容治理 + 执行锚”时才不是拼接。

---

## 1. 方案 A：运行时优先

### 组成

```text
trusted connector labels
+ purpose/label/operation/sink/depth capability
+ reference monitor / tool gateway
+ subtree revocation
+ network egress policy
+ content governance on observable sinks
```

代表：DelegateGuard（P1）、AgentCap（P2）、ScopeGate/Progent（P13）。

### 最佳适配

- **S1 企业内部 Agent**：YES。组织可控 connector/schema/grant，陌生人隐私不是需求。
- **S4 高频工具调用**：YES。DelegateGuard 的 1–2 μs per-decision 是直接证据。
- **S5 高影响操作**：PARTIAL。可作为执行点控制，但必须另加执行后端/审批锚。
- **S3 高合规工作流**：PARTIAL。审计与撤销有价值，但隐藏策略和陌生验证不足。
- **S2 跨组织协作**：NO/PARTIAL。没有面向陌生验证者的隐藏链证明。

### 优点的准确表述

A 的贡献不是“提出新的授权思想”，而是：

1. 把 holder、purpose、sink、depth、lineage 同时纳入运行时授权；
2. 给出 trace-level invariant，而非只做工具 allowlist；
3. 用 Proposition 1 划出能力监控的不可达区域；
4. 给出可运行的多 workflow 实验与微秒级 per-decision 证据。

这些是系统/实证/边界定位贡献，不能因底层机制 classical 就写成“没价值”。

### 不足

- adapter/label/schema 是 TCB；overgrant 会忠实执行（P1 §5.7）。
- 只控制被调解事件；直连 socket 或外部插件可绕过（P1 §6）。
- 不隐藏身份/委托图/属性，不适合作跨组织陌生验证。

---

## 2. 方案 B：密码学隐私优先

### 组成

```text
DAC/ZKM 隐藏链与属性
+ stranger-verifiable authorization proof
+ revocation/accumulator root
+ cap/nullifier conservation
```

代表：BCCKLS DAC（P6）、ZKM base（P8）、ZKM-NF（P9）、CVA 关系定义（P10）。

### 最佳适配

- **S2 跨组织协作**：YES（关系层）。隐藏 principal/chain/attributes 且陌生验证者可直接验证。
- **S3 高合规工作流**：PARTIAL。ZKM-NF 规范最接近，但所有非金融 profile 仍 reserved。
- **S5 高影响操作**：PARTIAL。可覆盖 authority conservation，但不能覆盖 effect exactly-once。
- **S1/S4**：NO/LOW。隐藏性与陌生验证不是硬需求，成本与复杂度无对应收益。

### 优点的准确表述

B 的不可替代增量只在特定信任条件下成立：

```text
验证者不能信任授权方/策略引擎的全部内部状态
且
验证者需要独立确认隐藏谓词成立
```

在这些条件下，签名、Macaroons、普通 ACL 不能替代 ZKP/匿名凭证；这与 B.1 的 zkp-necessity 结论一致。

### 不足

- ZKM base self-issued，不证明外部主体授权；holder 可绕过 mandate 走普通 transfer。
- ZKM-NF 非金融 profiles reserved，公开快照不可激活。
- CVA context binding 与 runtime execution binding 仍 Open。
- 所有方案的真实外部执行仍需 backend/TEE/ledger。

---

## 3. 方案 C：混合方案

### 组成

```text
A 的运行时执行点
+ B 的隐藏关系/隐藏属性证明
+ P1 的内容治理
+ P9 的 backend/resource owner 执行证据
+ 共享承诺与单一联合验证关系
```

### 最佳适配

- **S3 高合规工作流**：CANDIDATE_TRADEOFF。若外部审阅者必须验证隐藏谓词，同时业务执行点仍需强制控制，C 比单独 A 或 B 更贴合。
- **S5 高影响操作**：CANDIDATE_TRADEOFF / REQUIRES_MORE_EVIDENCE。需要 authority conservation + 执行锚，但 ZKM 明确不保证 effect exactly-once。
- **S1/S4**：NO。成本与信任根叠加没有对应收益。
- **S2**：PARTIAL。若只看关系层，B 已够；只有同时要求严格运行时执行证据时才需要 C。

### C 何时只是拼接

以下情况都属于“DelegateGuard + DAC/CVA 拼接”，不能当作新方案：

1. 分别运行 monitor 和凭证 verifier，两个结果独立 accept；
2. terminal credential commitment、action commitment、context hash、nonce、policy version 未共享或未绑定；
3. 撤销根/时间新鲜性只在一条链路里检查；
4. observable sink 没有内容治理；
5. 执行真实性只靠工具签名回执；
6. 把 `VerifyDAC ∧ VerifyCVA` 直接称为新安全性质。

PIVOT-1 已写出标准联合关系：

```text
VerifyJoint =
  VerifyDelegation(...)
∧ VerifyAction(...)
∧ SameCommitment(Com(D_n))
∧ SameContext(ctx_hash)
∧ SameNonce(nonce)
∧ SamePolicyVersion(V_n)
```

这仍是标准 NIZK 合取 + 共享承诺，不是新密码学原语。

### C 何时不是单纯拼接

只有当 C 提供一个**单一验证者接受关系**，并同时满足：

1. 同一隐藏承诺绑定委托链末端、当前动作、上下文与 nonce；
2. 同一撤销根与 max-staleness 同时约束凭证验证和执行点；
3. observable sink 上显式执行 declassification/content governance；
4. backend/TEE/ledger 提供独立执行证据，且不把 authority consumption 写成 effect exactly-once；
5. 安全证明明确区分 D（链合法）、A（请求授权）、E（外部执行）三层非蕴含；
6. 共享承诺域和命令域的防拼接有规范或实现证据。

才可以说 C 提供了“更合适的取舍”，而不是两个系统各验各的。

### 当前证据状态

- 作为**架构取舍**：C 对 S3/S5 是 `CANDIDATE_TRADEOFF`。
- 作为**研究成果**：缺少联合实现、共享承诺规范、成本测量和端到端安全论证，因此 `REQUIRES_MORE_EVIDENCE`。
- 本阶段不批准进入实现，不做 PAPER_GO。

---

## 4. 三方案定位总表

| 维度 | A 运行时优先 | B 密码学隐私优先 | C 混合 |
|---|---|---|---|
| 核心增量 | 执行点强制、撤销、可审计 trace | 隐藏关系/属性、陌生验证、状态守恒 | 条件性的安全—隐私联合取舍 |
| 最好场景 | S1、S4 | S2 | S3、S5（条件） |
| 最差场景 | S2（隐私/陌生验证） | S1/S4（成本无收益） | S1/S4（信任根叠加） |
| 主要信任根 | adapter/label/gateway/egress | issuer/registry/revocation/backend | A∪B∪内容治理∪执行锚 |
| 性能证据 | DelegateGuard 1–2 μs per-decision | CVA/ZKM 无 proof benchmark | 无端到端证据 |
| 成熟度 | 原型 + workflow 实验 | 形式化/规范/PoC；ZKM-NF reserved | 设计层候选，未实现 |
| 本阶段判定 | `BEST_FIT_SCENARIOS` | `BEST_FIT_SCENARIOS`（关系层） | `CANDIDATE_TRADEOFF` + `REQUIRES_MORE_EVIDENCE` |

---

## 5. 本阶段最终定位

主决策采用 `BEST_FIT_SCENARIOS`：现有技术已经能给出清晰场景分工，不应再以“没有新原语”制造泛化 NO-GO。

同时保留一个严格限定：

```text
S3/S5 的 C 方案 = CANDIDATE_TRADEOFF，但不是已验证研究成果。
```

这不是 PAPER_GO，也不是实现批准；它只说明下一轮若要继续，必须先证明 C 的非拼接性与成本收益，而不是直接写电路或把现有组件改名。
