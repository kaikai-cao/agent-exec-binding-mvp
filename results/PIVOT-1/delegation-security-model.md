# PIVOT-1 — 委托安全模型

**阶段**：多跳委托授权研究可行性审查  
**用途**：把任务包给出的初步逐跳约束写成可证伪关系，明确哪些只是必要而非充分条件。

---

## 1. 对象与记号

委托链：

```text
A = D_0  --d_1-->  D_1  --d_2-->  ...  --d_n-->  D_n = C
```

每个委托节点：

```text
D_i = (P_i, R_i, O_i, B_i, T_i, V_i)
```

| 字段 | 含义 | 最小可验证表示 |
|---|---|---|
| `P_i` | 主体 / pseudonym / holder key | 主体承诺 `Com(P_i)` 或匿名凭证 pseudonym；不是必须在验证时公开真名 |
| `R_i` | 资源范围 | 资源集合、资源层级子树或 hidden resource-scope commitment |
| `O_i` | 操作集合 | 允许的 action/verb 集合或 profile 允许的操作类型 |
| `B_i` | 预算 / 可消耗额度 | 标量或向量；必须区分“上限”与“剩余可消费状态” |
| `T_i` | 有效期 | `[not_before_i, expiry_i]`，并绑定当前时间与最大 staleness |
| `V_i` | 策略 / effect profile 版本 | policy id + version + effect profile id; 不允许静默切换 |

委托产物 `δ_i` 至少绑定：

```text
δ_i = (
  parent_id = H(δ_{i-1}),
  child_commitment = Com(D_i),
  attenuation_proof = π_narrow_i,
  context_hash = H(ctx_i),
  nonce_i,
  revocation_ref,
  signature_or_pok
)
```

`ctx_i` 应包含 session、tenant、目标 tool/resource 的规范化描述、策略版本和当前时间边界。

---

## 2. 初步逐跳约束不是完整定义

任务包给出的初步条件：

```text
R_{i+1} ⊆ R_i
O_{i+1} ⊆ O_i
B_{i+1} ≤ B_i
T_{i+1} ⊆ T_i
```

这些只能作为最小必要条件。原因：

1. **资源与操作需要可比较语义**  
   `⊆` 必须由明确定义的资源层级或 operation lattice 支持。SPKI 的 `AIntersect` 证明位置匹配的授权交集只能更严，但语义由应用定义；RFC 3820 把策略语言语义交给使用方。没有统一量纲时，“⊆”只是口号。

2. **预算不能只写 `≤`**  
   若父节点保留 `B_i`，子节点又获得 `B_{i+1}≤B_i`，两边都可能消费，导致总消费超过根授权。正确写法至少是：

   ```text
   B_{i+1} ≤ B_i - consumed_i
   ```

   或把预算建成 consumable state，以 split/delegate/spend 的原子转移守恒。ZKM 以 cap consumption + nullifier 处理这一点；AgentCap 的 `b'≤b` 是上限约束，实际剩余预算依赖网关状态。

3. **有效期要与执行时状态绑定**  
   `T_{i+1}⊆T_i` 只防时间扩大，不防父节点在 `t` 时刻被撤销后子节点旧证明继续使用。必须加入执行时撤销根、epoch、max-staleness 与 nullifier。

4. **策略版本必须固定或可证明收窄**  
   允许 `V_{i+1}` 任意变化会让子节点把旧权限翻译到新策略语义。ZKM 非金融 profile 明确禁止 profile switch 和 artifact binding switch；这是比简单 `V_{i+1}=V_i` 更严谨的做法。

5. **定性权限可以缩小但不一定必须相等**  
   AgentCap 的 `a'=a, r'=r` 只允许 action/resource 相等；预算、TTL、深度收缩。Macaroons/SPKI 则允许通过 caveat 或授权交集缩小资源/操作。完整模型应同时支持 equality 与 proven narrowing，而不是把二者混为一谈。

---

## 3. 改进的逐跳关系

定义偏序 `δ_{i+1} ≼ δ_i` 当且仅当：

```text
RootId(δ_{i+1}) = RootId(δ_i)
Session(δ_{i+1}) = Session(δ_i)
Profile(δ_{i+1}) = Profile(δ_i) ∨ ProvenNarrowerProfile(δ_{i+1}, δ_i)
ArtifactBinding(δ_{i+1}) = ArtifactBinding(δ_i)

R_{i+1} ⊆ R_i              // 或 proven_narrower
O_{i+1} ⊆ O_i              // 或 proven_narrower
B_{i+1} ≤ B_i - consumed_i // 或 consumable-state transfer
expiry_{i+1} ≤ expiry_i
not_before_{i+1} ≥ not_before_i
depth_{i+1} < depth_i      // 对真实委托跳；ROTATE 可不增加深度
nonce_{i+1} fresh
ctx_{i+1} bound
```

撤销与策略更新另列为执行时条件：

```text
Revoked(root_id, revocation_root, epoch) = false
PolicyVersionAcceptable(V_i, registry_snapshot) = true
```

---

## 4. 最小委托验证关系

```text
VerifyDelegation(
  public  vk_root, root_id, Com(D_n), ctx_hash,
          revocation_root, current_time, policy_registry_root,
  private D_0..D_n, δ_1..δ_n, openings, witnesses,
          si, si_rev, si_policy
) = 1
```

当且仅当：

```text
∃ D_0..D_n, δ_1..δ_n :
    RootAnchor(vk_root, D_0, root_id) = 1
  ∧ ∀ i ∈ [0,n-1] : δ_{i+1} ≼ δ_i
  ∧ ChainLink(δ_i, δ_{i+1}) = 1
  ∧ RevocationStatus(root_id, revocation_root, epoch, π_rev) = 0
  ∧ PolicyRegistryAccepts(V_n, policy_registry_root, π_policy) = 1
  ∧ ctx_hash = H(canonical(ctx))
```

该关系能证明的是：

- 存在一个从可信根出发、逐跳不扩权的委托链；
- 末端凭证的隐藏属性满足链上约束；
- 在给定撤销根和策略注册根下尚未被撤销或拒绝。

它**不能**单独证明：

- 根授权本身合法；
- 当前工具调用与末端凭证绑定；
- 工具/数据库/外部系统真的执行了该调用；
- 当前状态没有被另一侧并发消费。

---

## 5. 与执行关系的联合验证

最终动作 `a_exec` 的绑定关系：

```text
VerifyAction(
  public  Com(D_n), action_commitment, ctx_hash,
          nonce, revocation_root, registry_root,
  private action, params, action_opening, execution_witness
) = 1
```

要求：

```text
action_commitment = HidingCommit(action, params; θ_a)
action ∈ O_n
resource(action) ∈ R_n
session(action) = Session(D_n)
policy_version(action) = V_n
nonce fresh
```

非拼接联合关系：

```text
VerifyJoint =
  VerifyDelegation(...)
∧ VerifyAction(...)
∧ SameCommitment(Com(D_n))
∧ SameContext(ctx_hash)
∧ SameNonce(nonce)
∧ SamePolicyVersion(V_n)
```

这正是标准 NIZK 合取 + 共享承诺/上下文。它解决的是 `Q_exec ≡ Q_auth` 的关系层版本，不解决外部副作用。

---

## 6. 三层命题必须分开

| 层级 | 命题 | 可由什么证明 |
|---|---|---|
| D：委托链合法 | `Chain(D_0..D_n)=1` | DAC / SPKI / Macaroons / ZKM 类凭证关系 |
| A：授权绑定 | `a_auth ∈ Auth(D_n) ∧ ctx/nonce/version bound` | CVA 请求绑定、ZKM effect-profile artifact binding |
| E：实际执行 | `tool/db/environment performed a_auth` | TEE/RA、backend observation、可信 trace、DB 内执行证据 |

非蕴含关系：

```text
D = 1  ⇏  A = 1
D = 1 ∧ A = 1  ⇏  E = 1
E_receipt = 1  ⇏  D = 1
```

B.1.1 的 E2.2 实测给出 `E_receipt=1` 但 `A` 与 `E` 不一致的具体反例：合法密钥签出的自洽虚假回执被 `ALLOW_EXECUTED`。

---

## 7. 反例

- **CE1 预算双花**：父 `B=10`，子 `B'=10` 且父保留 10；两方各花 10。若只检查 `B'≤B`，验证通过；若检查 consumable transfer，则失败。
- **CE2 定性扩大**：父仅允许 `read:/sales`，子声明 `a'=a, r'=r` 但把 `a` 定义为更抽象的 `query`，从而覆盖 `finance`。需要 profile/artifact binding 与 operation lattice 防翻译。
- **CE3 陈旧证明**：撤销后旧 `π_delegation` 仍被验证；缺少执行时 revocation root/staleness 检查。
- **CE4 执行漂移**：C 获得合法链授权查询 Sales，适配器实际调用 Finance；D 与 A 层证明仍可成立。
- **CE5 回执伪造**：适配器用合法密钥签一条与原始授权相符的回执，实际副作用不同；回执有效不代表链合法或执行真实。

---

## 8. 本模型的结论

任务包的形式化关系可以写成安全、可证伪的密码学关系；但其关键性质已经被 DAC、ZKM 等非金融/金融授权凭证体系覆盖。模型本身没有产生一个新的原语或新的不可组合安全性质，只给出了把现有组件正确拼接时的必要约束。
