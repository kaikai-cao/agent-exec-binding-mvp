# S5.1 — 安全与成本比较

**纪律**：本阶段不跑新实验。表中 `UNKNOWN` 表示本阶段没有可核实测量，不能自动解释为劣势；架构上可行也不能写成已测得性能优势。

---

## 1. 方案定义

```text
A = 运行时优先：AIMS-01 风格授权 + ADR-0030 action-bound approval
    + Transaction Tokens + AgentCap/DelegateGuard/Macaroons/OCAP

B = 密码学隐私优先：DAC + ZKM/ZKM-NF + CVA 关系证明

C = A + B + 独立状态与执行证据，且必须有单一 VerifyJoint
```

---

## 2. 任务包要求的成本表

| 指标 | A | B | C | 证据/说明 |
|---|---|---|---|---|
| 单次授权延迟 | 已有证据 / UNKNOWN | UNKNOWN | UNKNOWN | DelegateGuard 1–2 μs 是 per-decision set-membership，不是端到端；ADR-0030 无 benchmark。 |
| 证明生成成本 | 不适用 / UNKNOWN | UNKNOWN | UNKNOWN | CVA/ZKM 无本场景 proof time；不把理论复杂度当测量。 |
| 验证延迟 | 运行时验证 | ZK 验证 | 联合验证 | 类型判断为 `INFERRED`；无数值。 |
| 通信和存储开销 | 审批记录与日志 | 证明与状态承诺 | 两者叠加 | 结构性判断；无大小测量。 |
| 撤销传播时间 | UNKNOWN | UNKNOWN | UNKNOWN | ADR-0030 有撤销/cancel/deny 处理，但撤销根不在协议字段；ZKM 有 principal-only revocation，但无本场景传播时间。 |
| 并发更新能力 | UNKNOWN / PARTIAL | UNKNOWN / NO | UNKNOWN / PARTIAL | ADR-0030 设计有原子 consume，未发现真实并发测试；ZKP 不提供状态串行化。 |
| 故障恢复能力 | UNKNOWN / PARTIAL | UNKNOWN | UNKNOWN / PARTIAL | 需幂等键、状态查询、事务边界；无本场景实验。 |
| 信任根数量及运维成本 | 中等：策略、审批、网关、IAM | 增加：VK/CRS、issuer、承诺域、状态根 | 高：A+B+状态观察+内容治理 | `INFERRED`，不是量化结论。 |

---

## 3. 安全保证对比

| 维度 | A | B | C | 证据等级 |
|---|---|---|---|---|
| D：合法委托链 | YES / PARTIAL | YES / PARTIAL | YES | ADR-0030/DAC/ZKM `FULL TEXT` |
| A：action-bound 授权 | YES | YES（关系层） | YES | ADR-0030 `IMPLEMENTATION`; CVA/ZKM `FULL TEXT` |
| ST：合法状态转换 | PARTIAL | PARTIAL | PARTIAL / YES* | *仅在状态根来源与 Apply 关系明确时；`INFERRED` |
| E：生产变更生效 | PARTIAL | NO | PARTIAL / YES* | *仅在独立观察点可信时；SCITT/B.1.1 边界 |
| 隐藏主体/资源/操作 | NO / PARTIAL | YES / PARTIAL | YES / PARTIAL | ZKM-NF `fc-08` `FULL TEXT` |
| 陌生人可验证 | NO / PARTIAL | YES / PARTIAL | YES / PARTIAL | DAC/ZKM `FULL TEXT` |
| 在线撤销 | PARTIAL | PARTIAL | PARTIAL | 均需外部撤销根新鲜度；`INFERRED` |
| 内容泄露治理 | PARTIAL | NO | PARTIAL | DelegateGuard Proposition 1 `FULL TEXT` |
| 防拼接 | PARTIAL | PARTIAL | 条件 YES | 需单一 VerifyJoint；`INFERRED` |
| 真实部署 | UNKNOWN | UNKNOWN/NO | NO | ADR `UNKNOWN`; ZKM-NF `reserved`; C 未实现 |

---

## 4. 成熟度对比

| 方案/组件 | SPECIFIED | IMPLEMENTED | DEPLOYED | BENCHMARKED |
|---|---|---|---|---|
| AIMS-01 | YES | UNKNOWN | UNKNOWN | NO |
| ADR-0030 | YES | PARTIAL | UNKNOWN | UNKNOWN |
| OAuth Transaction Tokens draft-11 | YES | UNKNOWN | UNKNOWN | NO |
| DelegateGuard | YES | PARTIAL | UNKNOWN | PARTIAL（per-decision 1–2 μs） |
| AgentCap | YES | PARTIAL | UNKNOWN | PARTIAL（ASR results, not latency） |
| DAC | YES | 理论构造 | NO | UNKNOWN |
| CVA | YES | PARTIAL | UNKNOWN/NO | NO |
| ZKM base | YES | PARTIAL | UNKNOWN/NO | UNKNOWN/NO |
| ZKM-NF | YES | UNKNOWN | NO (reserved) | UNKNOWN |
| C | 设计假设 | NO | NO | NO |

---

## 5. 场景取舍

| 部署条件 | 推荐 | 理由 |
|---|---|---|
| 审计者信任网关视图 | A | 隐藏关系证明的收益不足；ADR-0030 已覆盖 action/policy/chain 绑定。 |
| 审计者不信任网关视图，但 \(p/r/o\) 可公开 | A + 审计日志 | 可用透明日志与独立签名解决，不必引入 ZKP。 |
| 审计者不信任网关视图，且 \(p/r/o\) 必须隐藏 | B/C | B 在隐私关系层有明确价值；若还需 ST/E，则需 C。 |
| 需要跨组织陌生人验证 | B/C | DAC/ZKM 的 stranger verifiability 是运行时方案不天然提供的。 |
| 只需要内部 fail-closed 执行 | A | 运行时 monitor 与审批消费更直接。 |
| 高影响权限变更且必须验证生产 IAM 生效 | A/C + 独立状态观察 | B 单独不够；ZKP 不证明 effect。 |
| 需要合法可见 sink 上的内容治理 | A/C + 内容监控/受控解密 | 能力监控器本身不够。 |

---

## 6. 后续可执行测量设计（不执行）

若未来有独立阶段批准实验，至少应测量：

### 6.1 A 基线

```text
A-L1: 从 Agent 发起 require_approval 到 terminal resolution 的端到端 p50/p95/p99
A-L2: validate_for_execution() 的 p50/p95/p99
A-L3: 持久化审批 consume 在 N 并发 worker 下的成功/拒绝分布
A-L4: 策略版本/chain 版本变化时的拒绝率与误拒绝率
A-L5: 撤销通知到执行点读到最新状态的传播时间
```

### 6.2 B 基线

```text
B-P1: proof generation time / memory / proof size
B-V1: verification time
B-S1: 承诺与 witness 存储大小
B-R1: revocation root 更新后旧 proof 被拒绝的正确率
B-L1: 低熵 r/o 字段在不同 blinding 下的枚举抗性
```

### 6.3 C 基线

```text
C-J1: VerifyJoint proof generation/verification
C-J2: 共享承诺域导致的状态/日志/后端额外存储
C-E1: Receipt_E 与 IAM 状态观察的端到端延迟
C-F1: 重放/并发/TOCTOU/撤销/回滚/分叉/故障恢复/虚假回执八类测试的检出率
C-B1: 与 A 同条件下的总延迟与运维组件数对比
```

不设定“ZKP 必须更快”或“ZKP 必然更慢”的预期；测量目标是判断额外隐私与联合验证收益是否值得成本。

---

## 7. 判定

```text
A 是默认基线：成本低、边界清晰、action-bound 证据强。
B 只在隐藏关系与陌生人验证必要时有明确价值。
C 只在隐藏关系 + 独立 ST/E 证据同时必要时成为候选。
所有性能优势声明：UNKNOWN / NOT_MEASURED。
```

本阶段不因 UNKNOWN 判 B/C 劣势，也不因架构合理判其优势。
