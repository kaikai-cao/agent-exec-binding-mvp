# PIVOT-1.1 — 信任根与成本矩阵

**原则**：不把“效率未知”说成“效率差”，也不把“无需信任某组件”说成“无需信任根”。  
**证据等级**：`F/A/M/I/U` 同 `security-guarantee-matrix.md`。`I` 为基于一手架构的推论。

---

## 1. 信任模型

| 模型 | 描述 | 来源 |
|---|---|---|
| T0 | 工具、执行环境、回执密钥可信；授权网关主要做签名绑定 | 承接 B.1/B.1.1 |
| T1 | 工具恶意，普通软件环境，合法密钥可签任意声明 | B.1.1 E2.2，P12 `M` |
| T2 | 工具恶意，但存在 TEE/远程证明，回执密钥受证明机制约束 | B.1.1 诊断方向，P11c `F` |
| T3 | 工具恶意，但存在可验证执行环境，回执密钥由验证机制确定 | B.1.1 诊断方向；本阶段未发现完整实现 |

---

## 2. 各方案在不同信任模型下的状态

| 方案 | T0 | T1 | T2 | T3 | 关键原因 |
|---|---|---|---|---|---|
| 签名 grant / 回执（本项目基线） | **PARTIAL(M/P12)**：可事后检测偏离 | **NO(M/P12)**：E2.2 100/100 C 类 | **UNKNOWN(U)**：未接 TEE | **UNKNOWN(U)** | 签名证明的是声明一致性，不是工作发生 |
| DelegateGuard / AgentCap | **YES(F/P1 §3.7; P2 §3)** | **PARTIAL(F/P1 §2.2)**：可挡被调解的越权；不能挡绕过 monitor 或 adapter overgrant | **PARTIAL(I/P11c)**：RA 可增强执行端，但应用语义仍需绑定 | **UNKNOWN(U)** | monitor 权威，但 adapter/label/mediation boundary 是信任根 |
| DAC | **PARTIAL(F/P6)**：链不可伪造 | **PARTIAL(F/P6)**：凭证伪造被阻止 | **PARTIAL(I)**：与执行环境无关 | **UNKNOWN(U)** | 解决链证明，不解决运行环境 |
| ZKM base | **PARTIAL(F/P8 §1.1/§1.3)**：holder 可绕过 mandate 走普通 transfer | **PARTIAL(F/P8)**：对手 holder 模型下守恒有效，但 custody 不受限 | **UNKNOWN(U)** | **UNKNOWN(U)** | payment authorization evidence ≠ custody loss limit |
| ZKM-NF + backend | **PARTIAL(F/P9 §3.2)**：owner 独立接受资源权利 | **PARTIAL(F/P9)**：proof necessary never sufficient | **PARTIAL(I/P11c)**：TEE 可能增强 owner 观察，但未部署 | **UNKNOWN(U)** | backend owns enforcement/effect/assurance |
| CVA | **PARTIAL(F/P10)**：授权证明可验 | **NO(F/P10 §4.5)**：runtime execution binding Open | **UNKNOWN(U)** | **UNKNOWN(U)** | PoC 未实现 context/runtime binding |
| AER-1/SCITT/Sentinel/VET | **PARTIAL(F/P11)**：记录/包含性/结构检查 | **NO/PARTIAL(F/P11)**：签名不证明工作发生；Sentinel 依赖可信 DAS；VET notary honest-but-curious | **PARTIAL(I/P11c)** | **UNKNOWN(U)** | 各有不同信任根，不能替代应用级执行证明 |

---

## 3. 成本证据账

| 项目 | 有证据的数字/结论 | 证据等级 | 不能外推 |
|---|---|---|---|
| DelegateGuard per-decision check | 约 `1–2 μs`，median over 20,000 repetitions；set-membership test | `F/P1 §5.8` | 不是端到端工作流延迟；无硬件信息 |
| DelegateGuard workflow 实验 | 五 workflows、三 topologies、450 executions；leak 0.73→0.20；benign completion 1.00 | `F/P1 §5.8/Table 4` | JSON envelope、结构化模板、非开放长时程任务 |
| DelegateGuard scale check | 517,401 Enron emails；零 false blocks | `F/P1 §5.3` | scale/plumbing check，不是语义安全结果 |
| AgentCap 实验 | AgentDojo/InjecAgent 各设置 ASR 下降；GPT-5.4 两基准 0%；受控场景 0% | `F/P2 Abstract` | 无本轮可比的 per-call 延迟或 proof 成本 |
| CVA | PoC 存在；无 benchmark；context/runtime binding Open | `F/P10 §5.2/§7` | 不能给 prover/verifier 成本 |
| ZKM base | 参考 Noir 实现存在；规范无 proof performance 数字 | `F/P8 §5` | 不能声称低成本或高性能 |
| ZKM-NF | profiles reserved；公开快照不含 registry/checker/vectors | `F/P9 §1` | 不能给部署成本或 proof 成本 |
| 本项目 Halo2 配额电路 | 仅有孤立 MockProver 子电路，未接执行网关（承接 B.1） | `M/B.1` | 不能写成端到端 ZK Agent 系统成本 |

---

## 4. 场景—方案成本适配

判定对象是“是否有足够证据认为成本可接受”，不是绝对成本。

| 场景 | A 运行时优先 | B 密码学隐私优先 | C 混合 | 判定依据 |
|---|---|---|---|---|
| S1 | **YES(F/P1 §5.8; I)** | **NO(I)** | **PARTIAL(I)** | 同信任域内 monitor 直接；ZKP 隐藏性不是需求 |
| S2 | **NO(I)** | **PARTIAL(F/P6/P8; U 成本)** | **PARTIAL(I)** | 关系层增益明确，但 proof/部署成本未量化 |
| S3 | **PARTIAL(F/P1 Proposition 1)** | **PARTIAL(F/P9; reserved)** | **PARTIAL/I** | 必须加内容治理与 backend；联合关系成本未知 |
| S4 | **YES(F/P1 §5.8)** | **NO(I)** | **NO/PARTIAL(I)** | 1–2 μs 是直接证据；每调用 proof 无需求与成本证据 |
| S5 | **PARTIAL(F/P1)** | **PARTIAL(F/P8 §4.3)** | **PARTIAL/I** | 执行锚不可省；三种组件成本均需实测 |

---

## 5. 方案 C 的成本与信任叠加

混合方案并不是“取各家优点”这么简单，它同时继承：

```text
adapter/label/schema 正确性（A）
+ root issuance / credential / revocation 状态新鲜性（B）
+ content governance 对 observable sink 的判断（P1 Proposition 1）
+ backend/resource owner 的执行与恢复（P9）
+ 共享承诺与上下文的一致性（防止拼接）
```

因此 C 的信任根数量严格多于 A 或 B。只有当场景确实同时要求陌生人可验证的隐藏关系与真实执行证据时，这些成本才可能被正当化；S1/S4 不成立。

---

## 6. 结论

- 当前唯一有明确 per-decision 性能数字的是 DelegateGuard，但它是集合检查，不是证明系统基准。
- CVA 与 ZKM 都缺少可比的端到端成本证据；不能声称 ZKP 有普遍性能优势或劣势。
- 方案选择应由场景的硬需求决定：S1/S4 选 A；S2 选 B 的关系层；S3/S5 只有在隐藏关系与执行锚同时必要时才考虑 C。
