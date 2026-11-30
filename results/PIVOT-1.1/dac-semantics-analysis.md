# PIVOT-1.1 — DAC 语义边界分析

**对象**：BCCKLS DAC（CRYPTO 2009）及近邻工作  
**证据**：P6 `FULL TEXT`；P7 `ABSTRACT`  
**任务要求**：不得夸大 DAC；必须分别讨论四项能力。

---

## 1. 四项能力逐项判定

| 命题 | 判定 | 证据 | 不能外推的部分 |
|---|---|---|---|
| D1：能否证明属性来自合法委托链 | **YES（在形式模型内）** | BCCKLS §1/§3：`CredVerify` 验证某 pseudonym 持有来自 root 的 level-L 凭证；§3.1 unforgeability 要求委托链真实发生，anonymous 与不可链接。 | 只说明存在一个真实发生的 root→…→holder 凭证链；不说明 root 策略对现实主体是否合法，也不说明当前请求是否由该 holder 提出。 |
| D2：语义偏序下子权限是否未扩大 | **PARTIAL / NO** | BCCKLS 的基础关系是 level-L 与凭证随机化/匿名性，不是一般 `R_child⊆R_parent` 的语义蕴含证明。 | 若要把 `read:finance` 收窄为 `read:sales`，必须另定义 operation/resource 的可比较语义并在凭证/证明中编码；不能因“有委托链”就声称语义子集成立。 |
| D3：预算消费与资源范围收窄 | **NO（BCCKLS 本身）** | BCCKLS 没有可消费状态、nullifier 或 cap conservation；DAAC-CR 摘要覆盖深度/属性/撤销，但未给预算守恒。 | 预算正确写法是 consumable-state transfer 或 `B_{i+1}≤B_i-consumed_i`；这是 ZKM 通过 cap/nullifier 处理的层，不是基础 DAC 的结论。资源范围的低熵隐藏还需 blinding（ZKM-NF §3.2）。 |
| D4：Agent 工具调用强制执行 | **NO** | DAC 是凭证验证关系；工具调用强制执行需要 PEP/gateway/reference monitor。 | CredVerify 不会调用工具网关、检查当前上下文/nonce，也不阻止适配器执行另一个副作用。B.1.1 E2.2 是“授权/回执有效但执行不符”的具体反例。 |

---

## 2. DAC 在什么意义上是强基线

BCCKLS 解决的是非常明确的难题：

```text
匿名获取凭证
→ 匿名委托凭证
→ 向陌生人证明持有来自 root 的 level-L 凭证
→ 隐藏主体身份与委托链，且不可伪造未发生的链
```

这在 PIVOT-1 中已经作为强反证：任务最初提出的“隐藏完整身份、委托关系和权限属性，同时让独立验证者确认多跳链有效”，在形式化凭证层已有正式定义和构造。

因此本阶段不能把 DAC 写成“只是老工作、不足为虑”。它在 S2 跨组织场景中是新验证者无需 federation/bilateral agreement 仍能验证链合法性的基础能力。

---

## 3. DAC 在什么意义上不是完整 Agent 授权系统

### 3.1 链合法 ≠ 语义收窄

`level-L` 表示层级距离/委托次数，不自动表示权限集合变小。即使后续凭证随机化并隐藏 lineage，验证者得到的核心信息仍更接近：

```text
∃ 一条从 root 出发的 length/level 合规链
```

而不是：

```text
∀ 资源 r, 操作 o：child 可做的 (r,o) 都是 parent 可做的 (r,o)
```

后者需要：

- 明确的 operation/resource lattice；
- 子权限关系的可验证编码；
- 或 ZKM-NF 的 `att-06 resource_scope preserved or proven narrower`、`att-07 purpose_scope preserved or proven narrower`。

### 3.2 链合法 ≠ 预算守恒

若父节点与子节点都保留同一上限，可能出现双花：

```text
B_parent = 10, B_child = 10, consumed_parent = 0
child spends 10, parent spends 10 → 总消费 20 > root 10
```

DAC 本身没有解决这一问题。ZKM 的 transition invariant 才是针对 authority consumption 的守恒关系。

### 3.3 链合法 ≠ 当前请求绑定

CVA 的 Eq.(3) 已明确：

```text
Delegate(U, A_i, κ) ⇏ AuthZ(q_i)
```

DAC 证明 holder 持有凭证；CVA/ZKM-NF 的 artifact binding/request binding 才处理具体请求。即便如此，请求绑定仍不等于外部执行。

### 3.4 链合法 ≠ 强制执行

凭证验证通常发生在服务方/网关；若恶意工具持有合法回执密钥并能绕过网关，凭证证明无法阻止虚假回执。P12 的 E2.2 100/100 C 类就是边界证据。

---

## 4. 近邻工作的约束

- DAAC-CR / FDAAC-CR：`ABSTRACT`。摘要称细粒度属性委托、限制可委托属性和深度、链式撤销、凭证大小与链长/属性数无关。因未取得最终版全文，本阶段只用于说明“隐藏链 + 撤销 + 属性约束”已有持续研究，不用于证明其完整 Agent 语义。
- Bruse et al. 2022：`ABSTRACT`。摘要称限制再委托、有效期与公开可验证撤销。
- Constant-Size Decentralized DAC 2024：`ABSTRACT`。摘要称常数大小凭证、隐藏签发者/委托者、深度/次数/时间限制。

这些近邻强化 D1，但不自动强化 D2/D3/D4。

---

## 5. 场景定位

| 场景 | DAC 单独适配度 | 说明 |
|---|---|---|
| S1 企业内部 Agent | **NO/PARTIAL** | 内部已有可信 gateway，DAC 的匿名性不是主要需求。 |
| S2 跨组织 Agent 协作 | **YES（关系层）** | 隐藏 principal/链并提供陌生验证者可验证的链合法性。 |
| S3 高合规工作流 | **PARTIAL** | 可隐藏主体与关系，但语义偏序、预算、审计与执行仍需外部机制。 |
| S4 高频工具调用 | **UNKNOWN/PARTIAL** | 无本阶段可比的 per-call 成本证据；运行时门控更直接。 |
| S5 高影响操作 | **NO（单独）** | 不绑定当前请求状态、不守恒预算、不证明执行。 |

---

## 6. 结论

DAC 是一个强关系层基线，但不能被扩大解释为完整 Agent 授权系统。正确表述是：

```text
DAC: 隐藏的合法委托链
+ 显式语义偏序证明：ZKM-NF att-06/att-07 或自定义 lattice
+ 可消费预算守恒：ZKM cap/nullifier
+ 当前请求绑定：CVA / ZKM artifact binding
+ 执行锚：backend / TEE / 可信观察点
```

这条组合链中的每一环都有现有工作；本阶段的贡献不是宣称 DAC 不足，而是把各环的边界写清楚，避免把某一环的性质错误归因给另一环。
