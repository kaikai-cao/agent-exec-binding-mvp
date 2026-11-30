# B.2 — 授权—执行断层分析

**核心问题**：现有可验证数据库查询证明能证明“查询被正确执行”，但它们能否证明“这个查询就是当前 Agent 被授权的那个查询”？

**直接回答**：在本次可核验资料范围内，**不能**。现有系统能分别覆盖授权正确性（A）与查询执行正确性（B），或以 TEE/工具网关/收据形式部分覆盖执行绑定（C），但没有一篇给出“隐藏查询/策略/身份条件下，A 与 B 使用同一执行实例证据且对外可验证”的完整方案。

---

## 1. 三个命题必须分开

| 命题 | 形式化问题 | 已有工作 |
|---|---|---|
| **A Authorization correctness** | `VerifyAuth(pk_issuer, principal, Q_auth, ctx, policy, nonce)=1`？ | CVA (W14)、AgentCap (W15)、NiyamAI (W19)、RLS/ABAC (W40/W39) |
| **B Query execution correctness** | 给定 `Q` 与承诺数据库 `D_S`，证明 `R = Q(D_S)`，且结果完整/正确 | ZKSQL (W1)、PoneglyphDB (W2)、TruthTable (W3)、vSQL (W6)、CorrectDB (W7)、ADS (W8/W9)、V3DB (W21) |
| **C Authorization–execution binding** | `Q_exec = Q_auth`，且同一 `ctx/policy version/session/nonce/snapshot` 下执行，并使验证者可核验 | CVA 明确 Open (W14 §4.5/§5.3)；EnclaveDB/CorrectDB/MtDB 部分覆盖但依赖 TEE/静态白名单；VET/Actions with Receipts 部分覆盖轨迹/收据但无 DB 查询证明 |

**关键错误**：`B ∧ A` 不推出 `C`。因为 B 证明的是某个查询与结果的关系，A 证明的是某个查询被授权；若两个证明没有共享同一隐藏 witness 或公开承诺，恶意代理可以提供“被授权的查询 A 的授权证明”与“另一个查询 B 的正确执行证明”，并把它们拼接成看似完整的证据包。

---

## 2. 现有系统为什么不能自然覆盖 C

### 2.1 ZK 查询证明：查询是验证者/客户端输入

- **ZKSQL (W1)**：§3.1 明确查询、DAG、答案双方公开；证明 P 按 V 的查询在承诺库上正确执行。查询由 V 提交，不是 Agent 授权令牌中的查询。
- **PoneglyphDB (W2)**：§1/§3.1 客户端发查询，host 决定是否回答；§3.3 明确访问控制需与 ZKP 外部组合。ZKP 绑定电路/输出，不绑定 Agent 身份或策略版本。
- **TruthTable (W3)**：官方摘要为“correct execution of the **verifier's** SQL query over the prover's committed database”；摘要级已说明查询由 verifier 指定。全文未取得，不能强判，但没有证据支持 Agent 绑定。

因此这类系统证明的是 **B**，不是“实际执行查询就是被授权查询”。

### 2.2 Agent 授权证明：不接触数据库执行结果

- **CVA (W14)** 明确把 runtime execution binding 列为 Open：`VerifyAuth=1 ⇏ q_exec=q_auth`。
- **AgentCap (W15)/ScopeGate (W18)** 在工具边界验证能力/参数，但信任下游执行器；不证明数据库如何执行查询。
- **NiyamAI (W19)** 用 ZK 证明策略分类后再放行，但证明对象不是 DB 查询结果。
- **Data Agents Under Attack (W12)** 实证指出共享 DB 账号使数据库无法知道真实发起用户；这是身份传播缺口，不是 DB 引擎没有强制能力。

### 2.3 TEE / DB 执行端：结构性绑定但不是对外可验证联合证明

- **EnclaveDB (W10)** 有远程证明、measurement、公钥白名单和预定义存储过程授权；这是目前最接近“执行端授权绑定”的工作，但绑定对象是预编译存储过程与静态用户集合，动态授权变更为未来工作，且信任硬件与 enclave 代码。
- **CorrectDB (W7)** 签名摘要绑定 `Cid‖Qc‖Nonce`，有 nonce 防重放；但 `Cid` 不是 Agent 身份/委托/策略版本，查询与结果不隐藏。
- **MtDB (W32)** 在 SGX 内用 owner 策略改写查询并与查询合并执行；是 TEE 结构绑定，不是可对外验证的密码学授权—执行联合证明。

### 2.4 执行轨迹/收据：绑定“声称与执行”，但缺查询证明

- **VET (W24)** 绑定 Agent 配置与可验证执行轨迹，但明确缺 freshness，且不证明数据库查询。
- **Governing Dynamic Capabilities (W25)** 给出 G1/G2/G3，TEE 满足 G2 但不满足 G1/G3；DV-SNARK 贡献隐私，无 DB 查询正确性。
- **Actions with Receipts (W26)** 绑定 claim、source span、执行前缀、版本与访问状态，但不证明授权策略，也不证明 SQL 查询结果。

---

## 3. 断层的最小刻画

设：

```text
grant = Sig_issuer(H(principal, tenant, session, Q_auth, params_constraint,
                     policy_id, policy_version, snapshot_id,
                     nonce, expiry, operation))

exec  = QueryProof(Q_exec, D_commit(snapshot_id), R, aux)
receipt = Sig_executor(H(Q_exec, R, nonce, ctx, ...))
```

现有工作通常只验证以下之一：

1. `grant` 有效且策略满足（A，W14/W19）；
2. `exec` 对某个 `Q_exec` 正确（B，W1/W2/W3）；
3. `receipt` 与声称一致（C 的部分痕迹，W24/W26）；
4. TEE 内确实运行了某段代码（W5/W10/W32）。

真正缺失的联合性质是：

> 验证者在不获知完整 `Q_auth/Q_exec/principal/policy attributes/DB rows` 的前提下，能够确认 `Q_exec` 与 `Q_auth` 是同一个查询实例，并且该查询在指定策略版本、会话、nonce 与数据库快照下被正确执行，且无重放/替换/状态漂移。

这要求至少同时建立四类相等/蕴含关系：

```text
H(Q_exec) = H(Q_auth)                  // 查询实例同一性
ctx_exec  = ctx_auth                   // 会话/租户/主体上下文同一性
policy_exec_version = policy_auth_version
snapshot_exec = snapshot_auth           // 数据状态同一性或 freshness
```

---

## 4. 为什么“把 policy hash 加到公开输入”有时够、有时不够

### 4.1 公开查询场景：可能够，但贡献不足

如果验证者本来就知道完整查询 `Q`，并且就是它指定查询（W1/W2/W3 的模型），那么：

```text
public input = (Q, H(policy), nonce, D_commit, R)
```

再加一个授权签名验证，确实能把策略版本与查询公开绑定。若这就是目标，**普通签名 + 承诺即可，ZKP 增量很小**，应标记为创新不足。

### 4.2 隐藏查询/属性场景：不够

如果验证者不能知道完整查询或策略属性，只看到承诺/结果，则两个独立证明：

```text
π_auth   proves  Auth(H(Q), hidden principal/policy)
π_query  proves  QueryCorrect(Q, D_commit, R)
```

无法自动保证二者 witness 中的 `Q` 相同。除非：

- 两者使用同一公开承诺 `H(Q)` 且证明系统强制 witness 与承诺一致；或
- 用证明组合/递归证明把共享 witness 显式约束在一个关系中；或
- 由可信 TEE 在执行端强制并签名绑定（但引入硬件信任根）。

这才是剩余问题的技术核心；它不是简单把 `policy_hash` 拼到公开输入。

---

## 5. 剩余缺口是否足以形成论文问题

**有缺口，但必须收缩。** 不能声称“Agent 数据库查询授权—执行绑定”整体空白，因为 A、B、C 的部分机制都已存在。可论证的窄缺口是：

> **在不可信工具适配器/DB 代理下，面向隐藏查询与隐藏策略属性的授权—执行联合绑定**：验证者只见承诺、结果证明与绑定证据；系统证明同一隐藏查询实例既满足授权策略，又在指定数据库快照上被正确执行，并防止跨会话/跨策略版本/跨快照重放。

该缺口成立需要同时满足：

1. 查询或关键参数对验证者隐藏；
2. 授权方不可信或至少验证者不能看到全部策略属性；
3. 工具适配器/DB 代理可替换查询；
4. 数据库快照/freshness 必须进入绑定；
5. 不能只靠 TEE 信任根，或必须明确 ZKP 相对 TEE 的隐私/可验证增量。

若任一条件不满足，缺口会退化为已有工作组合。

---

## 6. 证据结论

- **已有方案已充分解决**：DB 执行正确性与结果完整性（B）；一般 Agent 工具边界授权（A）；DB 执行端行列级强制（A）；TEE 内策略与查询的结构性绑定（C 的 TEE 版本）。
- **未发现充分解决**：隐藏查询/策略条件下，A 与 B 的对外可验证密码学绑定（C 的 ZK 版本）。
- **不能据此直接 GO**：因为该缺口可能只是 CVA 授权证明 + TruthTable/PoneglyphDB 查询证明 + 共享承诺的组合；是否有实质贡献取决于共享 witness 绑定、隐私模型与 freshness 是否能产生新的安全性质或重要权衡。

详见 `falsification-analysis.md` 与 `research-decision.md`。
