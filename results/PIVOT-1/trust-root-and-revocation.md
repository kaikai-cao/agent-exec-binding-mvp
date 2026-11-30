# PIVOT-1 — 信任根、撤销与策略版本

**阶段**：多跳委托授权研究可行性审查  
**硬边界**：ZKP 可以证明“给定输入满足关系”，不能凭空建立输入本身的可信性、新鲜性或外部执行真实性。

---

## 1. 信任根清单

| 编号 | 信任根 | 负责什么 | 能否由 ZKP 消除 |
|---|---|---|---|
| R1 | 根发行者 / 策略权威 | 根授权是否合法、principal 是否真有资源权限 | 不能；只能验证签名或凭证链 |
| R2 | 中间委托者签名/证明 | 每一跳是否确实由持有者发出 | 能证明知识/签名有效，不能证明其外部权限 |
| R3 | 证明系统参数与 VK | proof 对应哪个关系 | 不能；需参数/VK 绑定与审计 |
| R4 | 撤销/状态权威 | 当前是否撤销、epoch 是否新鲜 | 不能；需 accumulator/CRL/日志/在线检查 |
| R5 | nonce/session/预算状态 | 防重放、防双花、防跨会话复用 | 状态本身需原子维护；ZKP 只证明声明 |
| R6 | 资源 owner / backend | 非金融 effect 是否真被允许与执行 | 不能；ZKM 非金融框架明确 necessary not sufficient |
| R7 | 执行环境/TEE | 回执密钥是否绑定真实代码与观察点 | RA 只能证明平台/measurement，应用语义仍需绑定 |
| R8 | 身份/追责 escrow | 完全匿名下如何追责 | 需条件披露或额外制度/密码机制 |

---

## 2. ZKP 不能解决策略真实性

典型谬误：

```text
zk proof that "principal satisfies policy P"
  ⇒ principal legitimately holds the resource right
```

该蕴含不成立。证明只能说明 prover 知道满足关系的 witness；若 witness 中 principal 身份或资源权利是自行声明的，证明不会把它变成外部事实。

ZKM 基础规范对此非常明确：

- base issuance 是 self-issued；
- 只证明 knowledge of issuance material；
- “an agent may be its own principal”；
- 因此 base profile 的 proof 不证明除 holder 外的任何一方授予了权威。

ZKM 提供 credential-bound issuance 变体，但规范也限定：

- 需要目标 registry 启用对应 statement；
- 整个 mandate tree 历史中 base self-issuance 必须关闭；
- 后续 spend 不揭示是哪种 issuance statement 或哪个 registry snapshot；
- 不证明 credential 当前仍有效，也不证明 principal 与 agent 不同。

因此，策略真实性/资源权利始终需要外部信任根。

---

## 3. 撤销语义必须分层

不能把以下概念混用：

| 类型 | 语义 | 代表机制 |
|---|---|---|
| 自然过期 | `expiry < current_time` 后失效 | AgentCap TTL、SPKI validity dates、ZKM expiry |
| 主动撤销 | 父/权威显式撤销某个凭证 | SPKI CRL/revalidation、AgentCap trust-triggered revocation |
| 链式撤销 | 撤销某节点使其所有下游失效 | DAAC-CR 摘要、ZKM revocation kills subtree |
| 策略版本失效 | 策略/profile 更新后旧语义不被接受 | ZKM `profile_set_id` / `statement_set_id`、policy registry root |
| 密钥撤销 | 发行密钥本身被撤销 | SPKI key revocation service、PKI CRL |
| 预算耗尽 | 可消耗状态归零 | ZKM cap consumption/nullifier、AgentCap budget state |
| 托管退出 | holder 可不经 mandate 移动/退出价值 | ZKM 明确不冻结托管价值 |

一个可执行验证必须至少绑定：

```text
revocation_root
current_time / epoch
max_staleness
policy_registry_root
profile_set_id
statement_set_id
```

并拒绝未来 epoch 或超 staleness 的证明。

---

## 4. 新鲜性不是链内部连续性

链内部连续性证明：

```text
δ_{i+1} 确实由 δ_i 派生
```

不能推出：

```text
δ_0..δ_n 在 t_now 仍有效
```

后者需要外部状态：撤销根、策略注册根、当前时间、会话状态。ZKM 明确把 non-revocation 定义为“不在 deployment 接受的新鲜度策略下的 accumulator root 中”，不是瞬时召回。

SPKI 在 1999 年已经把 online CRL、re-validation 与 one-time tests 建模为 validity conditions；RFC 3820 进一步给出 timed CRL、revalidation、short-lived cert 与阈值撤销。由此，新鲜性不是新的研究空白。

---

## 5. 匿名性与可撤销性

完全匿名会让“撤销某个主体”变得困难，因为验证者不知道主体是谁。可行路径：

1. **撤销凭证/root/subtree，而非真名**  
   DAC/DAAC-CR/ZKM 方向；验证者检查 accumulator/serial 状态。

2. **条件披露**  
   只在争议或审计时由 escrow 揭示身份；属于匿名凭证生态的标准折中。

3. **策略级失效**  
   更新 policy/profile registry，使整个语义版本失效。

4. **状态化 one-show / nullifier**  
   防重放和双花，但不直接提供追责身份。

这些机制都有代表工作；把它们用于 Agent 委托是系统集成，不是新密码学原语。

---

## 6. 对 PIVOT-1 问题的直接回答

任务问题要求“验证者不必获知完整身份、委托关系或敏感策略属性”。若同时要求“移除对策略真实性、撤销状态和执行层的信任”，答案是否定的：

```text
ZK 能隐藏并证明关系；
ZK 不能使根权威合法；
ZK 不能使撤销状态新鲜；
ZK 不能使 backend 执行真实。
```

因此，可信根不能消失，只能被明确放置：

- 根发行者/registry；
- 撤销与策略状态源；
- 证明系统参数；
- 资源 owner/backend；
- 必要的执行观察点。

ZKM 非金融框架已把这些边界写明；CVA 与 B.1.1 也从不同角度得到同样结论。

---

## 7. 判断

| 命题 | 结论 |
|---|---|
| 委托链合法性可由密码学证明 | YES，已有 |
| 根策略真实性可由 ZKP 证明 | NO |
| 撤销/过期/版本可作为执行时条件 | YES，已有 |
| 完全匿名与完全可追责可同时无代价成立 | NO |
| 这构成新的密码学缺口 | NO |
