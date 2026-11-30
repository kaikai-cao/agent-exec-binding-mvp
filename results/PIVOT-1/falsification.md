# PIVOT-1 — 十条证伪问题

**阶段**：多跳委托授权研究可行性审查  
**纪律**：逐条主动尝试推翻“多跳委托交叉问题值得用密码学解决”的假设；不把“没搜到相同论文”当作 GO。

---

## 1. 多跳委托权限衰减是否已经被成熟的能力系统充分解决？

**回答**：在执行/门控模型下基本解决；在“隐私独立的密码学证明”意义下未完全解决。

**证据**：

- Macaroons：嵌套 HMAC caveat 派生更窄凭证，third-party caveat 可递归 discharge（FULL TEXT）。
- SPKI/SDSI：子证书可传播权限或其 subset；`AIntersect` 使授权交集只能更严；有效期与在线撤销标准化（FULL TEXT）。
- OCAP：access abstraction、caretaker、membrane 支持衰减和撤销（FULL TEXT）。
- AgentCap：session-bound parent-child，`b'≤b,e'≤e,d'<d`，且 action/resource 保持相等；由可信网关执行（FULL TEXT）。

**证伪结果**：作为“多跳衰减本身”的研究缺口被证伪。需要补的是隐藏关系证明，而这由 DAC/ZKM 覆盖，不是由能力系统单独承担。

---

## 2. 现有系统是否已经提供独立验证的多跳授权链？

**回答**：是，在密码学关系层面已经提供。

**证据**：

- SPKI：证书链可归约为最终授权，陌生人可验证签名和归约规则。
- BCCKLS DAC：`CredVerify` 让验证者确认某 pseudonym 持有来自 root 的 level-L 凭证，且证明不泄露委托链身份（FULL TEXT）。
- DAAC-CR：摘要声称细粒度委托属性与 chainable revocation（ABSTRACT，仅佐证）。
- ZKM：stranger verifiability 是设计目标，隐藏 delegation graph 同时可验证 mandate（FULL TEXT）。

**证伪结果**：“独立验证多跳链没人做”被证伪。注意仍不能推出“真实执行可信”。

---

## 3. 是否已有 ZK 方案能够隐藏委托主体和权限属性，同时证明逐跳权限约束？

**回答**：是。

**证据**：

- BCCKLS DAC 的 anonymity 定义明确要求 pseudonyms、credentials、proofs 与身份和委托链无关；`unforgeability` 要求委托链真实发生（FULL TEXT）。
- ZKM §1.1 明确公开 disclosure 集合，隐藏 principal、original/remaining cap、policy parameters 与 delegation graph；§4–§5 处理 split/delegate/spend 守恒（FULL TEXT）。
- ZKM 非金融框架把 resource/purpose scope 盲化、禁止 profile switch、binding switch、resource/purpose widening、unit increase（FULL TEXT）。

**证伪结果**：任务的核心密码学假设被直接证伪。这不是“没有完全相同的论文”的推断，而是有全文正式模型和规范条款。

---

## 4. 如果只证明最终权限小于根权限，是否足够？中间委托的撤销、过期和责任归属怎么办？

**回答**：不够，但这些中间问题已有代表机制。

**证据**：

- DAAC-CR 摘要：链中任一凭证撤销后所有下游凭证无效（ABSTRACT）。
- ZKM：principal-only revocation kills delegation subtree；non-revocation 在 accepted accumulator root 下执行时评估（FULL TEXT）。
- SPKI：validity dates、CRL、re-validation、one-time tests、short-lived certificates（FULL TEXT）。
- AgentCap：trust-triggered revocation/sandboxing，TTL/budget/depth 衰减（FULL TEXT）。

**证伪结果**：“只看根与末端”确实不充分，但把它包装成新研究缺口不成立；它已是撤销和匿名凭证数据库的成熟设计维度。责任归属与完全匿名有张力，但可用条件披露/escrow，不构成新 ZK 原语。

---

## 5. 如果策略由不可信 Agent 自行声明，ZKP 能否解决策略真实性问题？

**回答**：不能。

**证据**：

- ZKM 基础规范：base issuance 是 self-issued；只证明 knowledge of issuance material；agent can be its own principal；不是外部授权的证据。
- ZKM 非金融框架：backend 必须把 proof 视为 necessary and never sufficient，并独立确认 principal 是否真有资源权限。
- SPKI/OCAP/Macaroons 都依赖 issuer/ACL/root key 或资源 owner 决策。

**证伪结果**：ZKP 必要性在该情形下被证伪。信任根必须外置，不能靠证明消除。

---

## 6. 委托链是否必须逐层验证？是否能通过累积承诺或递归证明压缩？

**回答**：可以压缩，已有工作。

**证据**：

- BCCKLS DAC：level-L 证明大小和计算 `O(Lk)`，验证只检查 root 与 level。
- DAC from legacy credentials 2026 摘要：递归 zk-SNARK、恒定凭证大小、与委托深度无关（ABSTRACT）。
- ZKM：nullifier/commitment/recursion 与 ZKA 体系承接，减少线性公开历史依赖（FULL TEXT）。

**证伪结果**：“必须逐层公开验证”不是必要设计；“递归压缩”也不是新颖点。

---

## 7. 如何防止旧委托证明被重放？如何处理撤销和策略版本变化？

**回答**：用 nonce/nullifier、执行时撤销根、策略/profile registry 绑定与 maximum staleness；已有方案覆盖。

**证据**：

- ZKM：nullifier、revocation accumulator、epoch pattern、future-epoch rejection、max staleness；`profile_set_id` 与 `statement_set_id` 双钉扎。
- ZKM 非金融框架：禁止 blinding reuse，禁止 profile/binding switch。
- SPKI：online validity tests、CRL、short-lived certificates。
- AgentCap：nonce/budget/expiry/revocation 由网关检查。

**证伪结果**：这是工程与部署纪律问题，不是新密码学问题。

---

## 8. 如何把最终授权证明绑定到具体工具调用，而不只是抽象动作描述？

**回答**：关系层已有请求/artifact 绑定机制；真实执行层仍需外部锚。

**证据**：

- CVA：request-bound authorization，构造 `hplan=SHA256(plan)`，binding principal/request/context/policy（FULL TEXT）。
- ZKM 非金融框架：effect profile、artifact binding、resource/purpose scope commitment；禁止 binding switch（FULL TEXT）。
- AgentCap/MCP wrapper：按 tool call 取 capability，参数 provenance 检查（FULL TEXT）。
- B.1.1：合法密钥签自洽虚假回执 100/100 未检出，说明执行真实性不能由回执与关系证明替代。

**证伪结果**：“抽象动作绑定”已被覆盖；“具体副作用”不属于新 ZK 委托关系，而是执行信任根问题。

---

## 9. 相较于 Macaroons、AgentCap、CVA、TEE 等方案，增加 ZKP 究竟增加了什么可验证安全性质？

**回答**：ZKP 增加的是“隐藏属性/关系谓词的陌生人可验证性”，不是执行真实性。

**证据**：

- CVA：私有授权属性保密，同时验证 request/policy 关系。
- DAC：隐藏身份与委托链，验证 level-L 链。
- ZKM：隐藏 principal/cap/history，陌生人可验证 cap/expiry/policy/non-revocation。
- Macaroons/AgentCap/TEE 本身不提供同等隐私关系证明；TEE 提供执行平台/代码证据但需应用语义绑定。

**证伪结果**：ZKP 的增量真实存在，但已经被上述工作展示；当前问题不能据此宣称新贡献。

---

## 10. 是否存在一个可量化、可实验、且不是简单工程拼接的贡献？

**回答**：未找到。

可量化方向只剩：

- 比较 ZKM/DAC/CVA 组合与 MAC/JWT 链在 proof size、verify time、setup/update cost 上的差异；
- 在非金融 effect profile 上做 backend 集成与 conformance benchmark；
- 评估低熵 resource/purpose 盲化与撤销 accumulator 的实际成本。

这些都属于系统评测、标准化实现或工程拼接。没有新的安全性质、没有无法由现有组件表达的 relation、没有新的不可组合性证据。

**证伪结果**：研究贡献门槛未通过。

---

## 汇总表

| # | 候选假设 | 证伪结论 |
|---|---|---|
| 1 | 多跳衰减没人解决 | 被证伪 |
| 2 | 独立多跳链没人验证 | 被证伪（关系层） |
| 3 | 隐藏主体/属性 + 逐跳 ZK 没人做 | 被直接证伪 |
| 4 | 只看最终权限不够所以有新问题 | 不充分但已有机制，未形成缺口 |
| 5 | ZKP 能解决策略真实性 | 被证伪 |
| 6 | 必须逐层验证/递归是新问题 | 被证伪 |
| 7 | 重放/撤销/版本是新问题 | 被证伪，属工程与状态 |
| 8 | 具体工具调用绑定是新问题 | 关系层被证伪，执行层外部 |
| 9 | ZKP 增量未被展示 | 被证伪 |
| 10 | 存在可量化非拼接贡献 | 未找到 |

**总体结果**：任务假设 `P`：

> 多 Agent 委托链中，权限衰减、隐私保护和实际执行绑定之间存在现有方案未解决且值得用密码学解决的交叉问题。

在关系层被 DAC/ZKM/CVA 证伪；在执行层退化为 B.1.1/B.2.1 已确认的外部信任根问题。故 PIVOT-1 决策为 `NO-GO`。
