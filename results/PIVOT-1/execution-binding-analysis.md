# PIVOT-1 — 执行绑定分析

**阶段**：多跳委托授权研究可行性审查  
**核心分离**：权限链验证成功，不代表实际工具执行可信；执行回执有效，也不代表委托链本身合法。

---

## 1. 三个层次

| 层 | 命题 | 符号 | 可由什么建立 |
|---|---|---|---|
| D 委托链 | 存在从可信根出发、逐跳不扩权的链 | `VerifyDelegation=1` | DAC / SPKI / Macaroons / ZKM |
| A 授权绑定 | 当前抽象动作属于末跳权限且绑定上下文/nonce/版本 | `a_auth ∈ Auth(D_n)` | CVA 请求绑定、ZKM effect-profile artifact binding |
| E 外部执行 | 工具/数据库/执行环境确实按该动作产生副作用 | `E(a_auth)=1` | TEE/RA、backend 内观察、可信 trace、DB 内执行证据 |

以下蕴含均不成立：

```text
VerifyDelegation = 1  ⇏  a_auth ∈ Auth(D_n)
VerifyDelegation = 1 ∧ a_auth ∈ Auth(D_n)  ⇏  E(a_auth) = 1
VerifyReceipt = 1  ⇏  VerifyDelegation = 1
VerifyReceipt = 1  ⇏  E(a_auth) = 1
```

---

## 2. 抽象动作绑定需要什么

即使只做到 A 层，也必须绑定：

```text
action_commitment = HidingCommit(canonical(action, params); θ_a)
action ∈ O_n
resource(action) ∈ R_n
policy_version(action) = V_n
session(action) = Session(D_n)
nonce fresh
ctx_hash = H(session, tenant, tool_id, schema_hash, time_bounds, ...)
```

并让委托证明与动作证明共享：

- `Com(D_n)` 或末跳凭证承诺；
- `ctx_hash`；
- `nonce`；
- `policy/profile id`；
- `revocation_root / epoch`；
- `root_id`。

否则可拼接攻击成立：证明一个合法链、证明另一个合法动作，但二者不属于同一次授权。

---

## 3. 真实执行绑定为什么不能只靠 ZKP

ZKP 证明的是关系：

```text
∃ witness : R(public, witness) = 1
```

如果 `witness` 中的“执行事实”来自不可信适配器声明，则证明只说明“适配器知道一组声称执行的字节并满足关系”，不说明外部副作用真实发生。

B.1.1 原始实验给出直接证据：

| 实验 | 攻击 | 结果 | 含义 |
|---|---|---|---|
| E2.1 | 适配器真实查询 Finance，但签诚实回执 | 10/10 B 类，执行后 `RECEIPT_INVALID` | 能事后检测，但副作用已发生 |
| E2.2 | 适配器真实查询 Finance，丢弃诚实回执，用合法密钥签绑定原 Sales 授权的自洽回执 | 100/100 C 类，`ALLOW_EXECUTED`，PR=DR=0、UER=1.0 | 回执有效完全不等于执行真实 |

B.1.1 已明确这些攻击超出原 MVP 的 T0 可信工具假设，属于 T1 信任边界压力测试；不能写成生产漏洞，但足以说明“合法密钥 + 自洽回执”无法建立 E 层。

---

## 4. 与相关工作的一致性

### CVA

CVA Eq.8 分离 identity、authorization、execution evidence；§4.5 明确：

```text
VerifyAuth = 1  ⇏  q_exec = q_auth
```

并把 runtime execution binding 列为 Open。

### ZKM

ZKM 基础规范只保证携带 ZKM 证据的支付受 cap/expiry/policy/revocation 约束；Custody threat model 明确holder 可以不带 mandate 走普通有效 transfer 转走全部托管价值。非金融框架进一步规定：

```text
mandate proof is necessary and never sufficient for access
```

资源 owner/backend 必须独立确认 principal 是否真有被声明的权限。

### TEE / Execution Receipt

- TEE/RA 证明代码、平台、TCB；应用级语义仍需绑定。
- Execution Receipt / Transparency Log 证明记录未被篡改或包含性；不证明外部副作用真实发生。
- 若执行环境不可信且回执密钥被恶意适配器掌握，任何纯密码学授权证明都无法弥合 E 层。

---

## 5. 反例

### CE1 委托合法但执行漂移

```text
Chain(D0,D1,D2)=1
C 被授权 query Sales
适配器实际调用 Finance 工具
```

D 层仍为真，A 层若只绑定抽象描述可能为假，E 层必假。需要工具边界参数绑定或 backend 观察。

### CE2 自洽虚假回执

```text
Chain=1
receipt.signature valid under legitimate tool key
receipt.action == authorization.action
actual side effect != receipt.action
```

B.1.1 E2.2 中 100/100 落入 C 类。回执通过不能推出链合法或执行真实。

### CE3 预算重复消费

```text
B_parent = 10
B_child = 10 (≤ B_parent)
parent spends 10; child spends 10
```

只检查 `B_child≤B_parent` 无法阻止总消费 20。需要 consumable state/nullifier/网关状态。

### CE4 旧链重放

```text
Chain valid at t0
revoked at t1
replayed at t2 > t1
```

没有执行时撤销根、epoch 与 staleness bound 时验证仍通过。

### CE5 权限翻译

```text
V0 policy says read:/sales
V1 profile reinterprets "query" as read:/finance
```

没有 profile/artifact binding 与 proven narrowing 时可能把旧权限翻译为新语义。

---

## 6. 执行绑定需要的最小外部条件

若未来任何方案声称解决 E 层，至少需要明确：

1. **执行观察点**：谁看到真实副作用？工具、backend、TEE、DB 内核还是日志系统？
2. **观察点可信根**：为什么该观察点不会被恶意适配器伪造？
3. **密钥约束**：回执密钥是否绑定 measurement/代码/profile，而不是被任何调用者持有？
4. **上下文绑定**：observation 是否绑定 nonce、session、policy version、root_id、action hash？
5. **副作用前/后**：检测是前置阻断还是事后发现？
6. **并发状态**：预算/nonce/revocation 是否原子消费或可序列化？
7. **恢复语义**：检测失败后回滚、补偿或仅记录？

ZKM 非金融框架把 effect 执行和恢复交给 resource owner/backend，并明确不提供 arbitrary-effect exactly-once。这与 B.1.1/B.2.1 的结论一致。

---

## 7. 判断

| 问题 | 结论 |
|---|---|
| ZKP 能否证明隐藏多跳链？ | YES，DAC/ZKM 已有 |
| ZKP 能否证明抽象动作属于末跳权限？ | YES，标准共享承诺合取即可 |
| ZKP 能否单独证明真实执行？ | NO |
| 执行回执能否补足？ | 仅在 trusted observation/密钥约束下 PARTIAL |
| 这是新的密码学缺口吗？ | NO；是执行信任根和 backend 强制问题 |
