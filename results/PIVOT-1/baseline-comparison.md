# PIVOT-1 — 基线比较

**阶段**：多跳委托授权研究可行性审查  
**比较原则**：公平比较“关系层能证明什么”和“仍然依赖什么信任根”，不把工程可用性等同于密码学新性质。

---

## 1. 基线定义

| 基线 | 组成 | 说明 |
|---|---|---|
| **B0 签名授权** | Ed25519/JWT + nonce + expiry + policy version | 当前 Agent MVP 类基线；逐请求授权，无隐藏属性 |
| **B1 能力/权限门控** | AgentCap / ScopeGate / Progent / OCAP | 工具边界 fail-closed、最小权限、单调收窄；主要信任执行门控 |
| **B2 MAC caveat 链** | Macaroons | 持有者凭证、嵌套 HMAC caveat、第三方 caveat；目标服务验证 |
| **B3 传统委托证书** | SPKI/SDSI + RFC 3820 | 授权证书链、`AIntersect`、有效期、CRL/revalidation |
| **B4 可委托匿名凭证** | DAC（BCCKLS 2009）/ DAAC-CR | 隐藏身份和委托链，陌生验证，细粒度属性与链撤销（DAAC-CR 摘要） |
| **B5 ZKM 授权证明** | ZKM 基础规范 | 隐藏 principal/cap/history，stranger-verifiable，预算守恒，撤销 |
| **B6 ZKM 非金融 profile + backend** | ZKM Non-Financial Effect Profiles | 资源/目的 scope 隐藏、profile 绑定、单调衰减；backend 执行与合法性决策 |
| **B7 候选联合关系** | B4 + B5/B6 + CVA action binding + TEE/backend | 本阶段假设的“隐私多跳链 + 具体动作 + 执行锚”组合 |

---

## 2. 能力矩阵

| 维度 | B0 签名 | B1 能力门控 | B2 Macaroons | B3 SPKI | B4 DAC | B5 ZKM | B6 ZKM-NF+backend | B7 候选 |
|---|---|---|---|---|---|---|---|---|
| 多跳委托 | NO | YES | YES | YES | YES | YES | YES | YES |
| 单调衰减 | NO | PARTIAL（定量为主） | YES | PARTIAL | PARTIAL | YES | YES | YES |
| 预算守恒 | NO | PARTIAL（依赖状态） | UNKNOWN | NO | NO | YES | YES | YES |
| 隐藏主体 | NO | NO | PARTIAL | NO | YES | YES | YES | YES |
| 隐藏委托图 | NO | NO | PARTIAL | NO | YES | YES | YES | YES |
| 隐藏属性/策略 | NO | NO | PARTIAL | NO | YES | YES | YES | YES |
| 陌生可验证 | PARTIAL | PARTIAL | NO | YES | YES | YES | YES | YES |
| 撤销/过期 | PARTIAL | PARTIAL | PARTIAL | YES | PARTIAL（DAC 原文无；DAAC-CR 摘要有） | YES | YES | YES |
| 具体动作绑定 | PARTIAL | YES | PARTIAL | PARTIAL | NO | PARTIAL | YES | YES |
| 真实执行绑定 | NO | PARTIAL | NO | NO | NO | PARTIAL（支付） | NO（backend 负责） | PARTIAL（外部锚） |
| 主要信任根 | issuer/nonce | policy engine/gateway | 目标服务 root key | issuer/CRL/online test | root issuer/anonymous credential | self-issuance/registry/accumulator | backend/resource owner | 全部叠加 |

---

## 3. 逐基线判读

### B0 签名授权

可验证 issuer 对请求的签名与 nonce；若属性公开或有隐藏承诺，只能验证公开字段。多跳链需要自定义证书结构和状态，且没有隐私。不是候选缺口。

### B1 能力/权限门控

AgentCap 已给出短时、预算受限、session-bound parent-child token；ScopeGate/Progent/OCAP 覆盖参数授权、单调收窄和撤销转发器。局限：

- AgentCap 的 action/resource 必须相等，不能表达任意定性收窄；
- 预算当前值依赖可信网关；
- 不隐藏 principal/委托图/属性。

这些是信任模型差异，不是未解决的“隐私多跳证明”。

### B2 Macaroons

最大的贡献是持有者可自行派生更窄 macaroon，并用第三方 caveat 要求外部证据；但验证者是目标服务，不提供陌生隐私证明。低熵 caveat 探测风险在原文已承认。

### B3 SPKI/SDSI

已经把授权链、布尔委托、子集交集、有效期和在线撤销形式化。它解决的是公开主体和公开授权字符串的链归约，不解决隐私。

### B4 DAC

对任务问题最关键：

```text
匿名获取 → 匿名委托 → 匿名证明 level-L 链
```

BCCKLS 2009 给出正确性和 anonymity/unforgeability 定义，并证明对手无法区分真实凭证与仅给定 root、链长、pseudonym 的模拟证明。DAAC-CR 摘要进一步覆盖细粒度属性和链式撤销。该基线已经满足“验证者不公开完整身份/委托关系/属性”。

### B5 ZKM

ZKM 把 cap、剩余额度、策略参数、历史做成隐藏承诺状态，并允许拆分、委托、消费而守恒；验证者是陌生人；撤销 kills subtree。它比普通 DAC 多了预算状态与执行时谓词评估。局限：

- base issuance self-issued，不证明外部主体授权；
- 基础 effect 是 value transfer；
- holder 可以绕过 mandate 走普通有效 transfer。

### B6 ZKM 非金融 profile + backend

这是最接近 PIVOT-1 的方案：

- effect profile 绑定，禁止 profile/binding switch；
- resource/purpose scope 盲化；
- 单调衰减、depth、duration、unit conservation 全部 in-circuit；
- principal-only revocation；
- 但 backend 必须独立确认 principal 的资源权限，且 proof necessary never sufficient；
- 所有非金融 profile 当前仍 `reserved`，未激活。

这说明“非金融 effect 的隐藏多跳授权关系”已有规范级设计；剩余是部署激活、backend 集成与资源真实性，不是新密码学关系。

### B7 候选联合关系

把 B4/B5/B6 与 CVA action binding、TEE/backend 联合，可以覆盖任务要求的大部分性质。但该联合是：

```text
VerifyDAC ∧ VerifyZKMProfile ∧ VerifyActionArtifact ∧ VerifyExecutionAnchor
```

共享承诺可防拼接，但没有新原语、新安全定义或不可由现有组件表达的性质。

---

## 4. 为什么不是 NARROW

可设想的窄化版本：

> “在非金融、多跳、隐藏 identity/relation/attributes 的同时，把公共 ZKM 式 cap 守恒与 CVA 请求绑定组合，并给出最小安全证明。”

但 B6 已经给出 profile/attribute/scope/depth/revocation 的完整语义，B4 给出隐藏链证明，CVA 给出请求绑定。剩下的工作是把它们的 public inputs/commitment domains 对齐并做实现/评测，属于工程协议设计与标准化，不是新研究问题。

---

## 5. 为什么不是 PIVOT

最接近的邻近问题是 backend 执行真实性、资源权利真实性与 TEE 应用语义绑定。这些在 B.1.1/B.2.1 已被系统审查，并未发现适合当前研究线的独立密码学切口；继续扩展会重复既有 NO-GO 结论。

---

## 6. 最终比较结论

| 问题 | 结论 |
|---|---|
| 是否存在未被覆盖的多跳授权关系？ | 否 |
| 是否存在未被覆盖的隐藏属性证明？ | 否 |
| 是否存在未被覆盖的预算守恒证明？ | 否 |
| 是否存在未被覆盖的执行绑定？ | 否；剩余是外部信任根/backend |
| 增加 ZKP 的增量是否已被展示？ | 是，由 CVA/DAC/ZKM 展示 |
| 是否值得进入实现？ | 否 |
