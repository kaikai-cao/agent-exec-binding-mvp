# PIVOT-1.1 — 场景化技术比较与贡献定位审计报告

**仓库**：`kaikai-cao/agent-exec-binding-mvp`  
**基线**：`def72f18030a34ed00277062213065c70a7a91a8`（PIVOT-1）  
**分支**：`pivot-1-1-scenario-comparative-audit`  
**日期**：2026-11-30  
**阶段性质**：只读研究审查  
**主决策**：`BEST_FIT_SCENARIOS`  
**限定决策**：S3/S5 混合方案 `CANDIDATE_TRADEOFF`；新颖性与成本收益 `REQUIRES_MORE_EVIDENCE`  
**PAPER_GO**：**NO**  
**IMPLEMENTATION_GO**：**NO**

---

## 0. 本阶段没有做什么

- 未修改生产代码、测试、协议实现、Halo2 电路或任何历史报告。
- 未创建新的证明系统、电路、签名方案或委托协议。
- 未启动 proof，未做新性能实验。
- 未把论文设计写成部署事实，未把摘要级证据写成全文核查结论。
- 未把“没有新原语”作为否定所有系统贡献的理由。
- 未重开 PIVOT-1 已判 NO-GO 的“通用隐私多跳授权关系”命题。

本阶段要建立的是**按场景判断技术适配与信任根的能力**，不是再制造一个泛化 NO-GO。

---

## 1. 一句话结论

现有技术已经能形成清晰的场景分工：

```text
S1/S4：运行时优先（DelegateGuard / AgentCap）
S2：密码学隐私优先（DAC / ZKM 关系层）
S3/S5：混合方案是条件性候选，但必须满足联合陈述、
        共享承诺、内容治理与独立执行锚，否则只是拼接。
```

因此主决策是 `BEST_FIT_SCENARIOS`，而不是 `NO_CURRENT_CANDIDATE`。CVA/ZKM/CVA+DelegateGuard 的性能、部署和非拼接安全性仍缺证据，所以不做 PAPER_GO，也不批准实现。

---

## 2. 五组相关工作深审结果

### 2.1 Agent 运行时能力

DelegateGuard 和 AgentCap 都把模型提议与运行时放行分开。DelegateGuard 明确建模 `purpose/labels/operations/sinks/depth`，父 inactive/depth zero 拒绝委托，子 grant 只能衰减；`revoke(c)` 使整棵子树失效；监控器覆盖工具调用、消息、共享内存和委托请求。AgentCap 的 token 绑定 agent/session/action/resource/intent/expiry/budget，并在 MCP 网关验证。

但两者都不提供面向陌生验证者的隐藏身份/委托图证明，也都依赖 adapter/label/schema/gateway 等执行时信任根。

### 2.2 传统能力与委托凭证

Macaroons 的 caveat 链、OCAP 的 attenuation/membrane、SPKI/SDSI 的授权交集与在线撤销都已成熟。它们说明“多跳衰减 + 服务方验证 + 撤销”不是新空白；但它们主要验证于服务方或对象规则内，不提供隐藏链与陌生验证。

### 2.3 隐私委托凭证

BCCKLS DAC 在形式层面解决匿名获取、匿名委托、匿名证明 level-L 链，且有 anonymity/unforgeability 定义。这是 S2 的强关系层基线。但它不能单独证明任意语义偏序下的子权限、可消费预算守恒、当前 Agent 工具调用或外部执行。DAAC-CR 等近邻摘要只能作为补证。

### 2.4 ZK 授权与隐藏状态

CVA 的贡献是形式化 `Identity ≢ Authorization ≢ Execution`，并指出 runtime execution binding 开放；PoC 为 Groth16/Circom/snarkjs/bn128，context binding 与 runtime binding 未完整实现，无 benchmark。ZKM base 隐藏 principal/cap/history，支持 stranger verifiability、cap conservation、principal-only revocation，但只定义 value transfer，且 holder 可绕过 mandate 走普通 ZKA transfer。ZKM-NF 把 resource/purpose scope、depth、duration、单调收窄和 blinding 纳入规范，但所有非金融 profile 仍 reserved，backend 必须独立判断资源权利。

### 2.5 执行可信与审计

TEE/RA、AER-1、SCITT、SentinelAgent、VET 和 B.1.1 E2.2 共同说明：记录完整性、日志包含性、平台证明和签名回执都不能单独证明应用级外部副作用。B.1.1 中 100/100 合法密钥签出的自洽虚假回执被接受，是最直接的反例。

---

## 3. DelegateGuard 的重点核对结论

六项要求均可定位到一手证据：

1. **五维衰减**：Eq.(3)/(4) 明确 holder、purpose、operation、label、sink、activeLineage 与五维单调衰减；父 inactive/depth zero 禁止委托。
2. **父节点撤销**：`revoke(c)` 标记 c 与所有 descendants；祖先 revoked 时，即使 child 本身未 revoked 也拒绝。
3. **监控覆盖**：明确覆盖 tool calls、memory writes、inter-agent messages、delegation requests；但部署要求所有外部 API/socket/插件都经过 monitor。
4. **标签来源与污染**：labels 由 connector/adapter 赋予，monitor 不从原文推断；若 adapter overgrant，monitor 忠实执行坏策略（30/45 attacks）。
5. **合法可见 sink**：Proposition 1 证明内容/数量盲监控器无法阻止 secret 经 authorized + externally observable sink 泄露；必须组合 declassification/content monitoring。
6. **开销与实验**：1–2 μs 是 per-decision set-membership（20,000 repetitions median），不是端到端；五 workflows、三 topologies、450 executions；517,401 Enron messages 是 scale/plumbing check。

DelegateGuard 的价值应被准确写成：一个强运行时执行边界 + 一张覆盖地图 + 一个不可达性命题，而不是新密码学原语或完整隐私执行证明。

---

## 4. DAC 与 ZKM 的边界校正

### 4.1 DAC 四项不可夸大

| 命题 | 判定 |
|---|---|
| 属性来自合法委托链 | YES（BCCKLS 形式模型内） |
| 语义偏序下子权限未扩大 | PARTIAL / NO（需额外 lattice/证明） |
| 预算消费与资源范围收窄 | NO（BCCKLS 本身；预算由 ZKM 处理） |
| Agent 工具调用强制执行 | NO（需 PEP/gateway/reference monitor） |

### 4.2 成熟度不可混淆

| 系统 | SPECIFIED | IMPLEMENTED | DEPLOYED | BENCHMARKED |
|---|---|---|---|---|
| CVA | YES | PARTIAL | UNKNOWN/NO | NO |
| ZKM base | YES | PARTIAL | UNKNOWN/NO | UNKNOWN/NO |
| ZKM-NF | YES | UNKNOWN | NO（reserved） | UNKNOWN |

这些系统有强设计价值，但不能写成已部署、已 benchmark 或已解决真实执行。

---

## 5. 五种场景结论

| 场景 | 主要需求 | 最佳位置 | ZKP 增益 | 关键缺口 |
|---|---|---|---|---|
| S1 企业内部 Agent | 执行点强制、撤销、低摩擦 | A：DelegateGuard/AgentCap | NO/LOW | adapter 与 mediation boundary |
| S2 跨组织协作 | 隐藏链/身份、陌生验证 | B：DAC/ZKM 关系层 | YES（关系层） | 外部主体真实性、撤销新鲜性 |
| S3 高合规工作流 | 隐藏策略、审计、内容治理 | C（条件） | PARTIAL | ZKM-NF reserved、backend 执行 |
| S4 高频工具调用 | 低延迟、fail-closed、预算 | A | NO | 端到端成本未测 |
| S5 高影响操作 | 执行真实性、守恒、可追责 | C（条件） | PARTIAL | effect exactly-once 不可由 ZKM 保证 |

---

## 6. 统一矩阵摘要

`security-guarantee-matrix.md` 按十维比较了 DelegateGuard、AgentCap、传统能力/委托凭证、DAC、ZKM base、ZKM-NF、CVA 与执行证据类方案。最重要的结果不是谁“总分最高”，而是：

1. **执行可信列没有 YES**：所有方案都仍需后端、TEE/RA、日志或可信观察点；
2. **隐私列与运行时列不同维度**：DelegateGuard 的 NO 不是缺点，ZKM 的 YES 不是执行能力；
3. **ZKM-NF 多为 SPECIFIED-level YES**：不能写成 DEPLOYED；
4. **性能列大量 UNKNOWN**：这是证据诚实，不是性能差；
5. **低成本部署证据稀缺**：不能声称 ZKP 有普遍成本优势或劣势。

---

## 7. 方案 A/B/C 定位

### 7.1 A 运行时优先

最适合 S1/S4；对 S5 是必要但不充分组件；对 S2 不满足陌生验证和隐藏关系。其贡献是执行点强制、trace invariant、撤销与覆盖地图，不应因机制 classical 而被否定。

### 7.2 B 密码学隐私优先

最适合 S2；S3 只有规范级候选；S1/S4 缺少收益。其不可替代性只在“验证者不能信任授权方全部内部状态 + 需要独立验证隐藏谓词”时成立。

### 7.3 C 混合

C 对 S3/S5 是更合适的架构取舍，但只有在满足以下条件时才不是拼接：

```text
单一联合接受关系
+ 共享 terminal commitment / context / nonce / policy version
+ 同一 revocation root 与 freshness
+ observable sink 的内容治理
+ backend/TEE/ledger 的独立执行证据
+ D/A/E 三层非蕴含写进安全定义
```

当前没有任何一组现有工作已经给出完整联合实现与成本测量，因此 C 是 `CANDIDATE_TRADEOFF + REQUIRES_MORE_EVIDENCE`。

---

## 8. 证伪结果

十条证伪全部完成，结论为：

- “多跳衰减/工具边界授权仍是空白”：否。
- “DelegateGuard 解决合法可见 sink 泄露”：否。
- “DelegateGuard 提供陌生隐藏证明”：否。
- “DAC 证明语义偏序/预算/执行”：否或仅部分。
- “ZKP 解决真实执行”：否。
- “ZKM-NF 已可部署”：否。
- “CVA 是完整 ZK 授权系统”：否。
- “TEE/回执单独证明应用语义”：否。
- “C 不是拼接”：当前条件下否；只有严格联合关系下才可能成立。

详见 `results/PIVOT-1.1/falsification-and-decision.md`。

---

## 9. 最终决策与边界

```text
PRIMARY_DECISION = BEST_FIT_SCENARIOS
SECONDARY_DECISION_S3_S5 = CANDIDATE_TRADEOFF
NOVELTY_AND_COST = REQUIRES_MORE_EVIDENCE
PAPER_GO = NO
IMPLEMENTATION_GO = NO
```

本阶段不采用 `NO_CURRENT_CANDIDATE`，因为 A 与 B 都有明确最佳适配场景。本阶段也不推进 C 的实现，因为非拼接性、ZKM-NF 可用性、内容治理与执行锚尚未形成可验证的最小方案。

若下一轮继续，必须先选 S3 或 S5 中的一个，写出单一联合接受关系与共享承诺域，给出拼接反例和防拼接约束，再设计最小成本测量。完成这些之前不得写电路、不得启动 proof、不得声称新原语或研究贡献成立。

---

## 10. 交付文件索引

- 主报告：`reports/PIVOT-1.1-scenario-comparative-audit.md`（本文件）
- `results/PIVOT-1.1/related-work-deep-review.md`
- `results/PIVOT-1.1/delegateguard-analysis.md`
- `results/PIVOT-1.1/dac-semantics-analysis.md`
- `results/PIVOT-1.1/zkm-maturity-and-boundary.md`
- `results/PIVOT-1.1/scenario-requirements.md`
- `results/PIVOT-1.1/security-guarantee-matrix.md`
- `results/PIVOT-1.1/trust-and-cost-matrix.md`
- `results/PIVOT-1.1/candidate-positioning.md`
- `results/PIVOT-1.1/falsification-and-decision.md`
- `results/PIVOT-1.1/primary-source-index.md`
- `results/PIVOT-1.1/sha256.txt`
