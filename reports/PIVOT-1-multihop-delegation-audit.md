# PIVOT-1 — 多跳委托授权研究可行性审查

**仓库**：`kaikai-cao/agent-exec-binding-mvp`  
**分支**：`pivot-1-multihop-delegation-audit`  
**父提交**：B.2.1 `e0d142fea9d10efc01232510afe173b252150a98`  
**检索/核查日期**：2026-11-30  
**阶段决策**：**NO-GO**  
**PAPER_GO**：**NO**

---

## 0. 一句话结论

“多 Agent 委托链中逐跳权限衰减、隐藏身份/委托关系/属性、预算守恒与陌生人可验证授权”已被 DAC、ZKM、CVA 等全文级工作覆盖；剩余“实际操作是否真实发生”问题是 B.1.1/B.2.1 已确认的外部执行信任根问题，不是新的密码学原语或不可组合安全性质。因此 PIVOT-1 判定 `NO-GO`，不进入形式化设计与实现。

---

## 1. 门禁、范围与纪律

| 门禁项 | 结果 |
|---|---|
| 仓库正确 | PASS |
| HEAD = B.2.1 `e0d142f` | PASS |
| 工作区 clean | PASS |
| main = `f304857` | PASS |
| B.1.1 = `031eb7b` | PASS |
| R2.8 = `f115f960` | PASS |
| B.2 = `40d47d0` | PASS |
| B.2.1 = `e0d142f` | PASS |
| 五个冻结分支本地与远端一致 | PASS |
| 目标分支不存在 | PASS |
| 从 B.2.1 创建 `pivot-1-multihop-delegation-audit` | PASS |

本阶段只新增研究报告与证据文件；未修改生产代码、测试、协议实现、Halo2 电路或冻结分支；未生成新 proof；未运行新的性能实验。

---

## 2. 核心研究问题与分层

任务问题：

> Agent A 把任务委托给 B，B 又委托给 C 时，能否在不公开完整身份、委托关系或敏感策略属性的情况下，让独立验证者确认 C 的实际操作没有超出整条委托链授予的权限？

本阶段把它分成三层：

| 层 | 命题 | 现有能力 |
|---|---|---|
| D 委托链 | 存在从可信根出发、逐跳不扩权的链 | DAC / SPKI / Macaroons / AgentCap / ZKM |
| A 授权绑定 | 当前抽象动作属于末跳权限且绑定上下文/nonce/版本 | CVA 请求绑定、ZKM effect-profile artifact binding |
| E 外部执行 | 工具/数据库/环境真的产生该动作的外部副作用 | TEE/RA、backend 观察、可信 trace；纯 ZK 不足 |

必须保持非蕴含：

```text
D = 1  ⇏  A = 1
D = 1 ∧ A = 1  ⇏  E = 1
receipt valid  ⇏  D = 1
receipt valid  ⇏  E = 1
```

---

## 3. 相关工作深审摘要

### 3.1 多跳衰减与能力系统

- **AgentCap**：session-bound parent-child 能力链；`a'=a, r'=r, b'≤b, e'≤e, d'<d`；Ed25519 JWT；可信网关执行。解决工程衰减，但不隐藏主体/关系/属性。
- **Macaroons**：嵌套 HMAC caveat、third-party caveat、上下文约束；成熟持有者凭证方案，但验证者是目标服务。
- **OCAP / Miller 2006**：access abstraction、caretaker、membrane 实现衰减和撤销；依赖对象行为规则。
- **SPKI/SDSI RFC 2693**：授权证书、boolean delegation、`AIntersect`、有效期与 CRL/revalidation；公开主体与授权字符串。

结论：多跳权限衰减本身不是研究缺口；且 AgentCap 的 action/resource 必须相等，预算上限仍需状态网关维护。

### 3.2 隐私多跳授权的直接反证

- **BCCKLS DAC（CRYPTO 2009，全文）**：`CredVerify` 允许验证者确认某 pseudonym 持有来自 root 的 level-L 凭证；anonymity 定义要求凭证和证明与用户身份和委托链无关；对手甚至不能识别自己委托过的凭证。
- **DAC 2022/2024 系列（摘要）**：限制再委托、常数大小凭证、隐藏签发者/委托者、撤销令牌。
- **DAAC-CR / FDAAC-CR（摘要）**：细粒度属性委托、深度/可委托属性集控制、chainable revocation、常量凭证大小。

结论：“隐藏完整身份和委托关系的多跳证明”已有正式安全定义与构造，不能作为新贡献。

### 3.3 ZKM 与隐藏预算/策略

- **ZKM 基础规范（全文）**：principal-hidden authorization、stranger verifiability、conservation of authority、principal-only revocation；隐藏 principal、cap、余额和历史；cap consumption + nullifier；但 base issuance 是 self-issued，不能证明外部主体授权。
- **ZKM 非金融 profile 框架（全文）**：effect profile 绑定、blinded resource/purpose scope、单调衰减、depth/duration/unit 约束、禁止 profile/binding switch、blinding reuse；但所有非金融 profile 仍 `reserved`，且 backend 必须把证明视为 necessary and never sufficient。

结论：隐藏额度、隐藏策略参数、预算守恒与执行时策略评估已有规范级设计；非金融 effect 的剩余问题是激活、backend 与资源权利真实性。

### 3.4 请求绑定与执行证据

- **CVA（全文）**：请求绑定 ZK 授权，私有属性保密；明确 `Identity ≢ Authorization ≢ Execution`，runtime execution binding 为 Open。
- **AER-1 draft-24（全文）**：workflow Merkle root 绑定有序步骤；§13 明确承诺只绑定“记录的字节”，攻击者控制的输入会产生“可验证的 attacker-controlled 收据”；签发者认证不在规范内。
- **AER-1 Attribution Profile（全文）**：签名只证明密钥，不证明工作发生、结果正确或密钥归属预期主体。
- **RFC 9943 SCITT Receipt（全文）**：证明已注册到透明度日志，可离线普遍验证；但 relying party 必须信任至少一个 Receipt Issuer 的密钥和身份。
- **SentinelAgent（全文）**：hash 链 + DAS 签名 + `σ_{i+1}⊆σ_i` + 三时点检查；安全归约到可信 DAS，意图保持是概率性质，复杂改写下 TPR 仅 13%。
- **VET（全文）**：只绑定输出与 Agent Identity Document；明确不支持层级 Agent、缺少 freshness、依赖 honest-but-curious notary。
- **RFC 9334 RATS（全文）**：标准化 Attester/Verifier/RP；明确 freshness 只能缩小最近性窗口，TEE 时钟常在外部，不可信。

结论：执行收据、TEE、步骤链和 notary 都不能消除执行层外部信任根。

---

## 4. 形式化安全关系

节点定义：

```text
D_i = (P_i, R_i, O_i, B_i, T_i, V_i)
```

逐跳约束应至少修正为：

```text
R_{i+1} ⊆ R_i
O_{i+1} ⊆ O_i
B_{i+1} ≤ B_i - consumed_i
expiry_{i+1} ≤ expiry_i
not_before_{i+1} ≥ not_before_i
depth_{i+1} < depth_i
nonce fresh
ctx bound
profile/binding not switched
```

关键修正：任务包中的 `B_{i+1}≤B_i` 只是上限，不是守恒；父节点保留预算且子节点获得同样上限会导致重复消费。ZKM 的 consumable state 与 nullifier 解决该问题。

最小委托验证：

```text
VerifyDelegation =
  RootAnchor(D_0)
∧ ∀i : δ_{i+1} ≼ δ_i
∧ ChainLink(δ_i, δ_{i+1})
∧ RevocationStatus(...) = 0
∧ PolicyRegistryAccepts(...) = 1
```

联合关系：

```text
VerifyJoint =
  VerifyDelegation
∧ VerifyAction
∧ SameCommitment(Com(D_n))
∧ SameContext(ctx_hash)
∧ SameNonce(nonce)
```

这是标准 NIZK 合取与共享承诺，不是新原语。见 `results/PIVOT-1/delegation-security-model.md`。

---

## 5. 隐私需求

泄露函数公开：statement/profile id、VK、root id、末端承诺、action/resource/purpose 的隐藏承诺、ctx_hash、时间/epoch、撤销根、策略注册根、nullifier。

应隐藏：`P_0..P_n` 真名、完整委托图、明文 `R_i/O_i/B_i`、私密策略属性、预算与历史。

DAC 已给出匿名与不可链接定义；ZKM 已把 principal/cap/history/delegation graph 隐藏作为设计目标；ZKM 非金融框架明确低熵 resource/purpose 必须盲化，否则确定性哈希可被字典攻击并成为稳定 lineage correlator。见 `results/PIVOT-1/privacy-requirements.md`。

---

## 6. 执行绑定与信任根

B.1.1 原始实验：

- E2.1：10/10 B 类，适配器偏离被事后检测，副作用已发生。
- E2.2：100/100 C 类，合法密钥签出自洽虚假回执，网关 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0。

结合 CVA、AER-1、SCITT、VET、SentinelAgent：

```text
receipt binds bytes / registration / key possession
  ⇏ external effect happened
  ⇏ delegation chain valid
  ⇏ policy authority legitimate
```

ZKP 能隐藏关系并证明谓词；不能建立根策略真实性、撤销新鲜性和外部执行真实性。见 `results/PIVOT-1/execution-binding-analysis.md`、`trust-root-and-revocation.md`。

---

## 7. 八基线比较

| 基线 | 关系层覆盖 | 主要缺口 |
|---|---|---|
| 签名授权 | issuer/nonce/version | 无多跳、无隐私 |
| 能力门控 | AgentCap/ScopeGate/OCAP 衰减 | 信任网关、无隐藏证明 |
| Macaroons | caveat 链、第三方 discharge | 目标服务验证、caveat 明文 |
| SPKI | 授权链、交集、有效期、撤销 | 公开主体与权限 |
| DAC | 隐藏多跳链、陌生验证 | 不绑定执行、预算/撤销有限 |
| ZKM | 隐藏 cap/策略、守恒、撤销 | self-issuance、支付 effect、执行仍外部 |
| ZKM-NF+backend | 非金融 profile、盲化 scope、衰减 | profile 未激活、backend 必要非充分 |
| 候选联合 | 全部关系层可表达 | 仍是标准合取 + 外部信任根 |

完整矩阵见 `results/PIVOT-1/baseline-comparison.md`。

---

## 8. 十条证伪概览

| # | 结论 |
|---|---|
| 1 | 多跳衰减已被能力系统基本解决 |
| 2 | 独立多跳链验证已由 DAC/ZKM 提供 |
| 3 | 隐藏主体/属性 + 逐跳 ZK 已有全文反证 |
| 4 | 只看最终权限不够，但中间撤销/过期已有机制 |
| 5 | ZKP 不能解决策略真实性 |
| 6 | 递归压缩已有 DAC/ZKM 工作 |
| 7 | 重放/撤销/版本属状态与工程问题 |
| 8 | 请求/artifact 绑定已有，真实执行仍外部 |
| 9 | ZKP 增量已被 CVA/DAC/ZKM 展示 |
| 10 | 未找到可量化且非工程拼接的贡献 |

逐条证据见 `results/PIVOT-1/falsification.md`。

---

## 9. 最终决策：NO-GO

### 不是 GO

核心密码学关系已有全文级覆盖；没有证明“现有组件不能组合得到”的新性质。

### 不是 NARROW

窄化到“非金融 effect profile + 隐藏多跳链 + 请求绑定”仍落在 ZKM-NF、DAC、CVA 的交集；工作会变成对齐 public inputs/commitment domains 与 backend 集成，不是新研究问题。

### 不是 PIVOT

相邻执行真实性、策略真实性、freshness 已在 B.1.1/B.2.1 与本阶段 AER-1/VET/RATS 证据中确认属于外部信任根；继续包装会重复既有 NO-GO。

### 决策含义

- 不进入形式化设计；
- 不写电路；
- 不启动实现；
- 不修改 Agent MVP、R6 或其他冻结分支；
- 不声称相关工作不存在；
- 不把 NO-GO 写成历史投入无效。

---

## 10. 结论边界

本阶段不得被写成：

- 已证明不存在任何相关工作；
- DAAC-CR、DAC-from-legacy 2026 已全文核查；
- ZKM 非金融 profile 已激活或已部署；
- TEE 或 ZKP 已解决所有执行绑定；
- 当前 MVP 已具备多跳隐私授权；
- 该 NO-GO 否定 R6 或 B.1/B.2 历史结论。

本阶段完成的是：用全文级近邻、规范级设计、执行证据标准和仓库内原始实验证据，判定该交叉方向不值得进入实现。

---

## 11. 最大证据缺口

1. DAAC-CR 最终 IEEE TIFS 全文未取得；ePrint 版本 withdrawn，只按 `ABSTRACT` 使用。
2. DAC from legacy credentials 2026 PDF 被 403 拦截，只按官方摘要使用。
3. ZKM 非金融 profile 仍为 reserved；评价的是规范级覆盖，不是已部署系统。
4. 未做 proof size/verify time benchmark；由于结论是 NO-GO，无需为包装贡献补做工程实验。

---

## 12. 交付文件索引

- `reports/PIVOT-1-multihop-delegation-audit.md`（本文件）
- `results/PIVOT-1/related-work-matrix.md`
- `results/PIVOT-1/delegation-security-model.md`
- `results/PIVOT-1/privacy-requirements.md`
- `results/PIVOT-1/execution-binding-analysis.md`
- `results/PIVOT-1/trust-root-and-revocation.md`
- `results/PIVOT-1/baseline-comparison.md`
- `results/PIVOT-1/falsification.md`
- `results/PIVOT-1/research-decision.md`
- `results/PIVOT-1/primary-source-index.md`
- `results/PIVOT-1/sha256.txt`

---

## 13. 停止点

提交、推送并核验远端 SHA 后停止，等待用户独立审查；不启动形式化设计，不写电路，不修改生产代码或冻结分支。
