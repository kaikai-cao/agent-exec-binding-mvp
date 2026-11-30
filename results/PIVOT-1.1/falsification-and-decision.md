# PIVOT-1.1 — 证伪与阶段决策

**允许决策**：`BEST_FIT_SCENARIOS / CANDIDATE_TRADEOFF / NO_CURRENT_CANDIDATE / REQUIRES_MORE_EVIDENCE`  
**本阶段决策**：**`BEST_FIT_SCENARIOS`**（主）  
**附加限定**：S3/S5 的混合方案为 `CANDIDATE_TRADEOFF`，其研究新颖性与成本收益为 `REQUIRES_MORE_EVIDENCE`。  
**PAPER_GO**：**NO**。

---

## 1. 十条证伪

### F1 — “Agent 运行时能力衰减仍是空白”

**证伪成立：不是空白。**  
DelegateGuard 给出五维衰减、subtree revocation、trace invariant 与四类表面调解（P1 §3–4）；AgentCap 给出 session-bound parent-child、budget/TTL/depth 衰减与工具边界执行（P2 §3.1）；Macaroons/SPKI/OCAP 提供更早的能力与委托基础。  
**结论**：不能把“多跳权限衰减”或“工具边界 fail-closed”当贡献。

### F2 — “DelegateGuard 已经解决合法 sink 上的内容泄露”

**证伪成立：没有解决。**  
Proposition 1（P1 §5.6）证明，只要谓词不看 payload content/volume，任何 authorized 且 externally observable sink 都存在秘密内容被允许送出的执行。实验中 code review 的 public review comment 是代表实例；三个额外 observable-sink workflows 复现该边界。  
**结论**：能力层必须与 declassification/content monitoring 组合。

### F3 — “DelegateGuard 提供跨组织陌生验证者的隐藏证明”

**证伪成立：没有。**  
DelegateGuard 保证的是本地 monitor 调解下的 trace 性质（P1 §3.7/§4.1），不隐藏 principal/委托图/属性，也不定义面向陌生验证者的 NIZK 关系。  
**结论**：它适合 S1/S4，不是 S2 的答案。

### F4 — “DAC 能证明子权限在语义偏序下没有扩大”

**证伪成立：基础 DAC 不能直接证明。**  
BCCKLS（P6）证明的是真实 level-L 匿名委托链与不可伪造性；`level-L` 不是任意资源/操作语义偏序。要证明 `R_child⊆R_parent`、`O_child⊆O_parent`，必须额外定义 lattice 并编码/证明收窄关系，或采用 ZKM-NF `att-06/att-07` 这类规范。  
**结论**：DAC 可做关系层基线的 D1，不能越权承担 D2。

### F5 — “DAC 能证明预算消费与资源范围收窄”

**证伪成立：基础 DAC 不能。**  
BCCKLS 无可消费状态、nullifier 或 cap conservation；近邻摘要虽有深度/属性/撤销限制，但本阶段未取得能承担预算守恒结论的全文证据。预算需要 `B_{i+1}≤B_i-consumed_i` 或 consumable-state transfer；ZKM 给出这一层。资源/目的低熵字段还需 blinding（P9 §3.2）。  
**结论**：预算与资源隐藏应归到 ZKM/ZKM-NF，不归到 DAC。

### F6 — “ZKP 已经解决真实执行绑定”

**证伪成立：没有。**  
CVA §4.5/Table 2 明确 runtime execution binding Open（P10）；ZKM-NF §3.2 说 mandate proof necessary and never sufficient，§4.4 说 authority consumption 不等于 effect exactly-once（P9）；B.1.1 E2.2 100/100 给出合法密钥签自洽虚假回执的反例（P12）。  
**结论**：ZKP 解决关系层，不解决执行层。

### F7 — “ZKM 非金融 profile 已经可部署”

**证伪成立：没有。**  
P9 §1 明确所有 non-financial profiles 仍 `reserved`，公开快照不能激活；filing/merging 不授权实现或部署。registry/checker/conformance vectors 在公开快照之外。  
**结论**：ZKM-NF 是规范级候选，不是部署候选。

### F8 — “CVA 是已完成的 ZK 授权系统”

**证伪成立：不是。**  
CVA（P10）是 hypothesis + PoC：Groth16/Circom/snarkjs/bn128 只实例化选定元素；context binding 与 runtime execution binding Open；无 benchmark、无部署证据。  
**结论**：CVA 的价值是问题定义和证据分类，不是完整系统。

### F9 — “TEE/远程证明/回执单独能证明应用级语义”

**证伪成立：不能。**  
RFC 9334（P11c）要求 RP 信任 Verifier，freshness 依赖 reference time/max age，TEE 时钟可能在边界外；AER-1（P11a）只绑定记录字节；SCITT（P11b）只证明日志注册/包含；attribution profile 明确签名不证明工作发生或结果正确；SentinelAgent 安全归约到可信 DAS，VET 明确不支持层级 Agent 且缺少 freshness。  
**结论**：执行锚仍需应用语义绑定，不能把平台证明当成业务证明。

### F10 — “方案 C 只是 DelegateGuard + DAC/CVA 拼接”

**部分成立，且有条件。**  
若只是分别验证 monitor 决策和凭证 proof，没有共享 terminal commitment、context、nonce、policy version、revocation root，也没有内容治理和独立执行锚，那么 C 就是拼接（P1/§4、P6/§3、P10/§4.5）。  
若 C 提供单一联合接受关系，并把 D/A/E 三层非蕴含写进安全定义，且共享承诺域防止替换，则它是一个架构级候选取舍；但 PIVOT-1 的 `VerifyJoint` 仍是标准 NIZK 合取 + 共享承诺，不是新原语。  
**结论**：当前证据下 C = `CANDIDATE_TRADEOFF`；新颖性/成本收益 = `REQUIRES_MORE_EVIDENCE`。

---

## 2. 决策矩阵

| 候选决策 | 是否采用 | 理由 |
|---|---|---|
| `NO_CURRENT_CANDIDATE` | **不采用** | A 在 S1/S4 有明确当前候选，B 在 S2 关系层有明确候选；用 NO-GO 会丢失场景信息。 |
| `BEST_FIT_SCENARIOS` | **采用（主）** | 五组工作与五种场景已形成清晰分工，技术比较能力已建立。 |
| `CANDIDATE_TRADEOFF` | **采用（限定）** | S3/S5 的 C 方案在隐藏关系 + 执行锚同时必要时更贴合，但尚未实现/测量。 |
| `REQUIRES_MORE_EVIDENCE` | **采用（限定）** | CVA/ZKM proof 成本、ZKM-NF 激活与实现、C 的非拼接联合证明均缺证据。 |

---

## 3. 最终决策

```text
PRIMARY_DECISION = BEST_FIT_SCENARIOS
SECONDARY_DECISION_S3_S5 = CANDIDATE_TRADEOFF
NOVELTY_AND_COST = REQUIRES_MORE_EVIDENCE
PAPER_GO = NO
IMPLEMENTATION_GO = NO
```

### 3.1 场景结论

| 场景 | 结论 |
|---|---|
| S1 企业内部 Agent | A 是最佳当前位置。 |
| S2 跨组织协作 | B 是关系层最佳当前位置；执行仍需后端。 |
| S3 高合规工作流 | C 是条件性最佳取舍；缺 ZKM-NF 激活、内容治理与联合证明。 |
| S4 高频工具调用 | A 是最佳当前位置；不要把每调用 ZKP 当默认方案。 |
| S5 高影响操作 | C 是条件候选；执行锚不可省，且不能声称 effect exactly-once。 |

### 3.2 与 PIVOT-1 的关系

PIVOT-1 的结论是“核心关系层已被 DAC/ZKM/CVA 覆盖，执行层是外部信任根”，因此 NO-GO 针对的是“再做一个通用隐私多跳授权关系”的研究命题。  
本阶段不重开该命题，而是转向场景化比较：`BEST_FIT_SCENARIOS` 不推翻 PIVOT-1，只是更准确地表达“哪些技术在哪些条件下有不可替代价值”。

### 3.3 不得越过的线

- 不声称 C 已有新密码学原语或形式化 soundness/ZK 证明。
- 不声称 ZKP 有普遍性能优势；本阶段无 proof benchmark。
- 不声称 ZKM/ZKM-NF 已部署或可激活非金融 profile。
- 不声称 DelegateGuard 解决合法可见 sink 上的内容泄露。
- 不声称回执、日志、TEE/RA 单独证明外部副作用真实发生。
- 不进入实现、不写电路、不做 PAPER_GO。

---

## 4. 若下一轮继续，必须先补什么

1. 选定 S3 或 S5 中的一个，不允许同时覆盖两个。
2. 写出单一联合接受关系，明确共享承诺、context、nonce、revocation root 与 policy version。
3. 证明 C 不是两个独立验证器各自 accept：给出拼接反例与防拼接约束。
4. 明确 observable sink 的 declassification/output monitoring 策略。
5. 明确 backend/TEE/ledger 能证明什么、不能证明什么。
6. 给出最小成本测量计划；在测量前不得声称性能优势。

未完成这些之前，C 只保留为 `CANDIDATE_TRADEOFF + REQUIRES_MORE_EVIDENCE`。
