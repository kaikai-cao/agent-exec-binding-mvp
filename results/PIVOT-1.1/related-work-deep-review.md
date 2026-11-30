# PIVOT-1.1 — 五组相关工作深审

**基线**：`def72f1`  
**方法**：只读比较，不把论文设计写成部署事实，不把摘要写成全文结论，不把“没有找到反例”写成“没有反例”。  
**来源编号**：见 `primary-source-index.md` 的 P1–P13。

---

## 0. 本阶段比较原则

这轮的目标不是再制造一个 NO-GO，而是把“哪类系统适合哪类场景、为什么”写清楚。为此先固定四个区分：

1. **授权关系层**：凭证/证明是否说明请求来自合法链、满足策略。
2. **运行时执行层**：执行点是否真的只执行被授权的动作。
3. **隐私层**：验证者看到什么，主体、委托图、属性、预算是否隐藏。
4. **信任根层**：必须信任谁，以及信任错了会怎样。

这四层不能互相替代：

```text
合法委托链证明  ⇏  具体请求授权
具体请求授权    ⇏  外部实际执行
有效回执        ⇏  工作真的发生
```

---

## 1. 第一组：Agent 运行时能力

### 1.1 AgentCap（P2，FULL TEXT）

**已解决**：

- 把“模型提出动作”和“是否允许执行”分开；每个工具调用经 MCP wrapper/policy engine/gateway。
- token 绑定 agent、session、action、resource、intent、expiry、budget、prerequisite、provenance。
- session-bound parent-child 委托：`a'=a`、`r'=r`、`b'≤b`、`e'≤e`、`d'<d`。
- 参数 provenance 可阻止“高层的合法支付意图 + 来自被污染内容的攻击者收款人”这类调用实例化。
- AgentDojo/InjecAgent 与受控场景给出 ASR 下降；GPT-5.4 在两个基准 ASR 0%；受控场景 ASR 0%。

**未解决 / 不能外推**：

- 信任 policy engine、MCP wrapper、gateway、keys、transport；对手不能绕过 mediated tool interface。
- 不隐藏 principal、委托图、属性。
- budget 当前值依赖可信网关；`b'≤b` 是上限衰减，不是可消费状态守恒。
- 不证明外部副作用真实发生。

**场景含义**：S1、S4 的强候选；S5 需要再叠执行证明/审批；S2/S3 的陌生人隐私需求不满足。

### 1.2 DelegateGuard（P1，FULL TEXT）

**已解决**：

- 五维能力 `purpose/labels/operations/sinks/depth`，Eq.(4) 只允许衰减，父 inactive 或 depth zero 禁止委托。
- `revoke(c)` 做 subtree invalidation，祖先撤销后代也拒绝。
- 模型外置 reference monitor，覆盖 tool calls、memory writes、inter-agent messages、delegation requests。
- 形式化 trace-level safety invariant：每个已执行 data-moving event 都有到 user grant 的活跃、逐跳衰减链。
- 在五个 workflows、三种 topologies、450 executions 中保持 utility；per-decision check 约 1–2 μs。

**未解决 / 不能外推**：

- connector labels、workflow schema、root grant 在 TCB；adapter overgrant 时监控器忠实执行坏策略（30/45 attacks）。
- monitor 只看 holder/purpose/label/operation/sink/lineage，不看 payload content/volume。
- 合法但外部可见 sink（public review comment）上，Proposition 1 证明无内容治理必然存在泄露执行。
- JSON envelope、结构化模板、open-ended collaboration、frontier long-horizon 不在实验范围内；没有硬件配置。

**场景含义**：S1/S4 的最强当前候选；S5 需要内容治理与执行锚；不提供 S2/S3 的陌生人隐藏证明。

### 1.3 ScopeGate / Progent / MiniScope / RTBAS（P13）

- ScopeGate 是 arXiv:2606.28679 中的系统，不是独立论文；五阶段 PDP/PEP 做逐参数 fail-closed 授权。
- Progent 用符号策略 + SMT 判定单调收窄；MiniScope 做任务中心分层最小权限。
- RTBAS 是 label-flow IFC 代表；DelegateGuard §5.6 的 Table 2 表明 label-flow IFC 能挡未授权 sink，但不能表达 holder、depth、revocation lineage。

**共同边界**：都是运行时/策略层能力，不提供隐藏委托图或陌生验证者的密码学证明。

---

## 2. 第二组：传统能力与委托凭证

### 2.1 Macaroons（P3，FULL TEXT）

- 嵌套 HMAC caveat 链，holder 可派生更窄凭证，只能增加约束；第三方 caveat 可要求外部 discharge。
- 目标服务可以不知道某些断言；这是特定字段不暴露，不是隐藏完整委托图。
- caveat 可能被攻击者用于探测私有信息（原文 §III-C 承认）。

**场景含义**：适合服务方控制的去中心化授权，适合 S1/S4 的凭证表达；不适合不共享验证上下文的 S2。

### 2.2 OCAP（P4，FULL TEXT）

- 引用即权限；attenuation 是最小权限包装；撤销需要 caretaker/membrane。
- 权限拓扑不能看到通过对象行为实现的间接访问。

**场景含义**：提供 DelegateGuard 的能力语汇基础，但没有密码学隐藏与陌生可验证性。

### 2.3 SPKI/SDSI 与 X.509 Proxy Certificate（P5，FULL TEXT）

- SPKI 把授权证书与身份验证分开；delegation bit、`AIntersect` 链归约、有效期与在线检查。
- RFC 3820 定义 proxy certificate、path length constraint、timed CRL/revalidation；策略语言语义交给使用方。

**场景含义**：公开主体/公开权限字符串的链式委托已成熟；S2 的隐私需求不满足。

---

## 3. 第三组：隐私委托凭证

### 3.1 BCCKLS DAC（P6，FULL TEXT）

**能证明**：

- 用户可匿名获取、匿名委托，并可让验证者确认某 pseudonym 持有来自 root 的 level-L 凭证。
- anonymity 与 unforgeability 有正式定义；对手不能伪造未真实发生的委托链。
- 证明大小与时间随等级线性增长（原文 §1 `O(Lk)`）。

**不能证明 / 不能直接外推**：

- level-L 是层级深度，不等于任意语义偏序 `R_child⊆R_parent`。
- 没有可消费预算守恒；不能直接表达 `B_{i+1}≤B_i-consumed_i`。
- 不绑定 Agent 的工具调用、上下文、nonce 或外部执行。
- root 授权本身是否合法仍是外部信任根。

**场景含义**：S2 的核心关系层候选；必须与后端授权和请求绑定组合，不能单独用于 S5。

### 3.2 DAC 近邻（P7，ABSTRACT）

DAAC-CR/FDAAC-CR、Bruse et al. 2022、Constant-Size Decentralized DAC 的摘要共同表明：细粒度属性委托、再委托限制、链式撤销、公开撤销状态、常数大小凭证已有持续研究。它们只作补证，不单独承担强判断。

**场景含义**：S2/S3 中“隐藏链 + 撤销 + 限制再委托”不是空白；但未改变“执行层仍是外部锚”的边界。

---

## 4. 第四组：ZK 授权与隐藏状态

### 4.1 CVA（P10，FULL TEXT）

- 贡献是把 `Identity Evidence / Authorization Evidence / Execution Evidence` 分开，并给出可证伪关系 `R_CVA`。
- PoC 在 Groth16/Circom/snarkjs/bn128 上实例化选定元素；context binding 与 runtime execution binding 均 Open；无 benchmark；未部署。
- 因此不能把 CVA 写成“已完成 ZK 授权系统”。它是问题定义与部分 PoC。

**场景含义**：S2/S3 的问题定义价值高，S5 执行绑定仍缺。

### 4.2 ZKM 基础规范与 Non-Financial Profiles（P8/P9，FULL TEXT）

- 基础规范隐藏 principal、original cap、prior history；stranger verifiable；cap conservation；principal-only revocation。
- 但 base issuance 是 self-issued，不证明外部主体授权；holder 仍可走普通 ZKA transfer 绕过 mandate；只定义 value transfer effect。
- 非金融 profile 框架把 resource/purpose scope、depth、duration、monotone narrowing、低熵字段 blinding 纳入规范；所有非金融 profile 仍 `reserved`，公开快照不能激活。
- 对非金融访问，mandate proof `necessary and never sufficient`；resource owner/backend 独立拥有访问决策与 effect 执行。
- 无 arbitrary-effect exactly-once、无 universal capability registry、无 public delegation lineage。

**场景含义**：S2/S3 最接近的规范级关系层；S5 只能覆盖 authority consumption，不覆盖真实 effect。

### 4.3 zk-creds / HE-ABAC（P13，承接 B.1）

- 现有身份基础设施 + zkSNARK 匿名凭证、同态加密 + 隐私 ABAC 已覆盖“隐藏属性下的密码学授权验证”。
- 因此“用 ZKP 隐藏属性做访问控制”本身不是新增贡献。

---

## 5. 第五组：执行可信与审计

### 5.1 TEE / RA（P11c，FULL TEXT）

- RFC 9334 标准化 Attester/Verifier/Relying Party 与 Evidence/Result/Claims。
- freshness 依赖 reference time 与最大 age；Relying Party 必须信任 Verifier；TEE 时钟常在可信边界外。
- TEE/RA 证明代码、平台、TCB，不自动证明应用级语义。

### 5.2 Execution Receipt / Transparency Log（P11a/P11b，FULL TEXT）

- AER-1 只绑定记录字节；签发者认证不在规范内；attribution profile 明确签名不证明工作发生、结果正确或密钥归属预期主体。
- SCITT Receipt 证明日志注册和包含性；§8.3 要求 relying party 信任 Receipt Issuer 的密钥和身份；不证明日志外副作用。

### 5.3 SentinelAgent / VET（P11d，FULL TEXT）

- SentinelAgent 用 hash 链与 DAS 签名做结构上的意图保持检查，安全归约到可信 DAS；复杂改写 TPR 仅 13%。
- VET 只绑定输出与 Agent Identity Document；不支持层级 Agent、缺少 freshness、依赖 honest-but-curious notary。

### 5.4 本地 E2.1/E2.2（P12，IMPLEMENTATION）

- E2.1：10/10 执行后检测，副作用已发生。
- E2.2：100/100 持有合法密钥的适配器签出自洽虚假回执，网关 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0。
- 这说明“有效签名回执”不能作为真实执行证据。

---

## 6. 五组深审后的技术定位

| 技术族 | 最强能力 | 最弱环节 | 最适场景 |
|---|---|---|---|
| Agent 运行时能力 | 执行点强制、低延迟、可撤销 | 陌生人隐私、跨信任域证明 | S1/S4；S5 加执行锚 |
| 传统能力/委托凭证 | 成熟衰减、服务方验证 | 隐藏关系、陌生验证 | S1/S4；部分 S2 服务方内部 |
| 隐私委托凭证 | 隐藏身份/链、正式匿名性 | 语义偏序、预算、执行 | S2；S3 关系层 |
| ZK 授权/隐藏状态 | 隐藏属性、独立验证、cap 守恒 | 外部执行、部署成熟度 | S2/S3；S5 仅 authority 层 |
| 执行可信/审计 | 后端观察、记录完整性 | 应用语义、freshness 根 | S5；S3 的审计补充 |

**结论**：现有技术的差别不是“谁更好”，而是各自解决的层不同。下一步应按场景选择最小充分组合，而不是追求一个覆盖所有保证的超级系统。
