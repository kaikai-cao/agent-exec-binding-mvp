# PIVOT-1 — 相关工作矩阵

**阶段**：多跳委托授权研究可行性审查  
**判定口径**：`YES` 表示该工作明确提供；`PARTIAL` 表示提供部分或依赖外部组件；`NO` 表示原文明确不做或机制上不覆盖；`UNKNOWN` 表示材料不足，不得据此下结论。

核心比较维度：

1. **MULTI-HOP**：多跳委托链。
2. **MONO**：权限单调衰减/不可扩大。
3. **BUDGET**：预算、额度或可消耗状态的守恒。
4. **HIDE**：隐藏主体、委托关系、资源/策略属性。
5. **STRANGER**：陌生独立验证者可验证，而非只由目标服务/网关内部检查。
6. **REVOKE**：撤销、过期、策略版本/链式中止。
7. **ACTION**：绑定到具体工具调用/effect artifact。
8. **EXEC**：绑定到真实外部执行，而不仅是抽象动作描述。

---

## 主矩阵

| 工作 | 等级 | MULTI-HOP | MONO | BUDGET | HIDE | STRANGER | REVOKE | ACTION | EXEC | 证据要点 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **S1 AgentCap** | FULL TEXT | YES | YES | PARTIAL | NO | PARTIAL | PARTIAL | PARTIAL | PARTIAL | session-bound parent-child；`a'=a,r'=r,b'≤b,e'≤e,d'<d`；Ed25519 JWT；工具边界由可信网关验证；预算当前值依赖网关状态；不隐藏 principal/委托图 |
| **S2 Macaroons** | FULL TEXT | YES | YES | UNKNOWN | PARTIAL | NO | PARTIAL | PARTIAL | NO | 嵌套 HMAC caveat；可递归 discharge；上下文约束；特定字段可不对目标服务披露；验证在目标服务，非陌生隐私证明 |
| **S3 OCAP / Miller 2006** | FULL TEXT | YES | YES | UNKNOWN | NO | NO | YES | PARTIAL | NO | 引用即权限；access abstraction/caretaker/membrane 做衰减与撤销；保证依赖对象行为与本地规则 |
| **S4 SPKI/SDSI RFC 2693** | FULL TEXT | YES | PARTIAL | NO | NO | YES | YES | PARTIAL | NO | boolean delegation；`AIntersect` 子集交；5-tuple validity；CRL/revalidation/one-time；授权字符串与主体公开 |
| **S5 CVA** | FULL TEXT | NO/PARTIAL | UNKNOWN | UNKNOWN | YES | YES | PARTIAL | YES | NO | 请求绑定 ZK 授权；`Identity ≢ Authorization ≢ Execution`；runtime execution binding 明确 Open；多跳链不是其 PoC 关系 |
| **S6 NiyamAI** | FULL TEXT | NO | NO | NO | PARTIAL | PARTIAL | UNKNOWN | PARTIAL | PARTIAL | Intent Contract + zkSNARK 策略评估门控；证明后才执行，但不证明多跳链或真实效果 |
| **S7 ScopeGate** | FULL TEXT | NO | PARTIAL | NO | NO | NO | UNKNOWN | YES | PARTIAL | 五阶段 PDP/PEP、逐参数 fail-closed；防 confused deputy；内部强制，不是隐私证明 |
| **S8 Progent** | FULL TEXT | NO | YES | NO | NO | NO | UNKNOWN | PARTIAL | PARTIAL | 符号策略 + SMT 单调收窄；工具调用前 allow/block；无隐藏关系证明 |
| **S9 DAC / BCCKLS 2009** | FULL TEXT | YES | PARTIAL | NO | YES | YES | NO | NO | NO | level-L 链、匿名不可链接显示、正式 anonymity/unforgeability；证明链长度与 root；不是执行绑定或预算守恒 |
| **S10 DAC from legacy credentials 2026** | ABSTRACT | YES | PARTIAL | NO | YES | YES | UNKNOWN | NO | NO | 摘要声称递归 zk-SNARK、恒定凭证大小、全链不可链接、每层属性选择披露；不单独承担强判断 |
| **S11 DAAC-CR / FDAAC-CR** | ABSTRACT | YES | YES | UNKNOWN | YES | YES | YES | NO | NO | 摘要声称细粒度属性委托、深度/可委托属性集限制、chainable revocation、常量凭证大小；最终 TIFS 全文未取得 |
| **S12 ZKM 基础规范** | FULL TEXT | YES | YES | YES | YES | YES | YES | PARTIAL | PARTIAL | hidden principal/cap/balance/history；cap consumption；nullifier；revocation accumulator；stranger verifiability；仅 value-transfer effect |
| **S13 ZKM 非金融 profile 框架** | FULL TEXT | YES | YES | YES | YES | YES | YES | YES | NO | effect profile Committed type；blinded resource/purpose；attenuation invariants；proof necessary never sufficient；backend 执行 effect；profiles 仍 reserved |
| **S14 B.1.1 E2.1/E2.2 原始实验** | IMPLEMENTATION | NO | NO | NO | NO | NO | NO | PARTIAL | NO | 合法密钥签虚假自洽回执可 100/100 未检出；执行回执不等于真实执行 |
| **S15 TEE / Execution Receipt** | FULL TEXT | PARTIAL | PARTIAL | UNKNOWN | PARTIAL | PARTIAL | PARTIAL | PARTIAL | PARTIAL | RA 证明平台/代码/TCB；receipt/log 证明记录完整性；需 TEE/后端观察点才能接近真实执行 |

---

## 补充矩阵（执行证据、匿名委托补证与传统规范）

| 工作 | 等级 | MULTI-HOP | MONO | BUDGET | HIDE | STRANGER | REVOKE | ACTION | EXEC | 证据要点 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **S16a DAC 2022** | ABSTRACT | YES | PARTIAL | UNKNOWN | YES | YES | YES | NO | NO | 限制再委托、隐藏凭证、可撤销、常数大小 |
| **S16b DAC 2024** | ABSTRACT | YES | YES | UNKNOWN | YES | YES | PARTIAL | NO | NO | 隐藏签发者/委托者、限制深度/次数/时间、K-匿名撤销 |
| **S17 zk-Guard-R** | ABSTRACT | YES | YES | NO | YES | YES | UNKNOWN | YES | NO | Groth16 证明路径权限收窄、主体链、签发权威；公开仅 root/delegate commitments |
| **S18a AER-1** | FULL TEXT | PARTIAL | NO | NO | NO | PARTIAL | NO | PARTIAL | NO | workflow Merkle root 绑定证据字节；§13.1 明确攻击者可控制证据；签发者认证外置 |
| **S18b AER-1 Attribution** | FULL TEXT | NO | NO | NO | PARTIAL | PARTIAL | NO | PARTIAL | NO | 签名证明密钥，不证明工作发生/结果正确/预期主体 |
| **S18c RFC 9943 SCITT** | FULL TEXT | NO | NO | NO | NO | YES | NO | NO | NO | 证明注册到日志；依赖至少一个 Receipt Issuer 密钥与身份 |
| **S19a SentinelAgent** | FULL TEXT | YES | YES | NO | PARTIAL | YES | PARTIAL | YES | PARTIAL | hash 链 + DAS 签名 + 子权限；三时点检查；安全依赖可信 DAS；复杂改写 TPR 13% |
| **S19b VET** | FULL TEXT | NO | NO | NO | NO | PARTIAL | NO | PARTIAL | PARTIAL | 绑定输出与 Agent ID；不支持层级 Agent、无 freshness、依赖 notary |
| **S20 RFC 9334 RATS** | FULL TEXT | NO | NO | NO | PARTIAL | YES | PARTIAL | PARTIAL | PARTIAL | 标准化 Attester/Verifier/RP；freshness 只缩小窗口；TEE 时钟常在边界外 |
| **S21 RFC 8693/7009/3820** | FULL TEXT | YES | PARTIAL | NO | NO | YES | YES | PARTIAL | NO | token exchange、impersonation≠delegation、派生 token 撤销、X.509 proxy path constraint |

---

## 关键差异判读

### 1. 多跳权限衰减已被两层覆盖

- **执行/工程层**：AgentCap、Macaroons、SPKI、OCAP 已经给出可部署或标准化的 parent-child 衰减、caveat/授权交、撤销与有效期。
- **密码学隐私层**：DAC（S9 全文）已经形式化并构造“匿名、不可链接、多跳、陌生可验证”的凭证链；DAAC-CR（S11 摘要）进一步声称细粒度属性和链式撤销。

因此，不能把“多跳能力委托”或“隐私多跳凭证链”本身写成缺口。

### 2. 预算守恒是 ZKM 的明确贡献，不是普通 `≤` 约束

AgentCap 的单步写 `b'≤b` 是上限约束；若父能力仍保留完整预算且子能力也获得同样上限，网关必须维护当前剩余预算状态才能避免重复消费。ZKM 把 cap 建成 consumable state，并以 nullifier/原子消费保证跨 split/delegate/spend 的守恒。该性质在本问题范围内已有规范级处理。

### 3. 真正剩下的“实际执行”不是 ZK 关系层缺口

S5/S13/S14/S15 一致表明：

```text
VerifyDelegation = 1 ∧ VerifyActionBinding = 1
  ⇏ external side effect really happened as authorized
```

执行回执只证明记录与承诺一致；TEE/RA 证明代码与平台；后端才是 effect 的决策与执行点。ZKM 非金融框架明确写为“necessary and never sufficient”。

### 4. 候选联合方案没有独立新性质

若把 S9/S11 的隐藏多跳链、S12/S13 的隐藏 cap/profile 状态、S5 的请求绑定和 S15 的执行锚合取，得到的是：

```text
VerifyDAC
∧ VerifyZKMProfile
∧ VerifyActionArtifact
∧ VerifyExecutionAnchor
```

共享承诺和上下文可以防拼接，但这是标准 NIZK 合取 + 共享 witness + 外部执行信任根，不是一个现有工作无法表达的新关系。

---

## 补充判读：为什么“最终外部动作 + 完整链”的缺口仍不是新密码学问题

补充矩阵中最接近任务问题的是 SentinelAgent、zk-Guard-R、ZKM-NF 与 AER-1/RATS。它们分别覆盖：

- 多跳权限链与运行时步骤链（SentinelAgent、zk-Guard-R）；
- 隐藏预算/策略与 effect profile（ZKM-NF）；
- 证据记录与可离线验证（AER-1、SCITT）；
- 平台/代码证明与 freshness 边界（RATS）。

仍被观察到的残余缺口是：没有单一规范把“完整授权链 + 策略版本 + 上下文快照 + 最终外部副作用”统一成一个可公开验证对象。但这个缺口的性质是：

1. 根策略真实性与资源权利需要外部权威；
2. 执行事实需要 backend/TEE/观察点；
3. freshness 需要状态服务；
4. 把这些证据合取是标准承诺绑定与签名/证明组合。

因此它支持“系统集成仍需工作”，不支持“存在新的密码学原语或不可组合安全性质”。详见 `falsification.md` Q8–Q10。

---

## 结论

| 候选缺口表述 | 是否仍然成立 |
|---|---|
| “多跳权限衰减没人解决” | 否，S1–S4 已覆盖 |
| “隐藏身份/委托关系的多跳证明没人解决” | 否，S9 全文已覆盖，S10/S11 佐证 |
| “隐藏额度/策略并执行时验证没人解决” | 否，S12 全文已覆盖；S13 扩展到非金融 effect profile |
| “最终调用绑定到具体动作没人解决” | 否，S5/S13 有请求/artifact 绑定；真实执行仍属外部信任根 |
| “ZKP 能新增实质安全性质” | 仅在隐藏谓词陌生人可验证方面成立，且已被 S5/S9/S12 展示 |
| “值得进入实现” | 否；没有找到非工程拼接的可验证贡献 |
