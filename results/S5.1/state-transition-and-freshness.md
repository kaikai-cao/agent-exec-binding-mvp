# S5.1 — 状态转换与新鲜度

**阶段**：S5.1 高影响 Agent 权限变更联合信任审查  
**核心对象**：

\[
R_{\mathrm{new}} = \operatorname{Apply}(R_{\mathrm{old}},\Delta)
\]

其中 \(R_{\mathrm{old}}\) 与 \(R_{\mathrm{new}}\) 是生产权限策略状态的旧/新承诺或根。

---

## 1. ST 层要解决什么

ST 层不是问“审批是否合法”，而是问：

```text
这次变更是否对应一个从当前状态出发的合法状态转换？
```

必须回答：

1. 转换前的状态是否确实是当前策略状态；
2. \(\Delta\) 是否被正确应用到该状态；
3. 转换后的状态是否被正确承诺；
4. 转换是否绑定策略版本、审批链版本、撤销状态、nonce 和上下文；
5. 是否能发现回滚、分叉和故障恢复后的不一致。

证据等级：本节关系定义为 `INFERRED`；相关边界由 ADR-0030、ZKM-NF、SCITT 原文支持（`FULL TEXT`）。

---

## 2. 最小状态转换语句

\[
R_{ST} = \operatorname{VerifyST}(\pi_{ST}, R_{\mathrm{old}}, R_{\mathrm{new}}, Com(\Delta), policy\_v, revoke\_root, nonce, ctx)=1
\]

其中：

- \(Com(\Delta)\)：权限变更承诺；
- `policy_v`：应用变更时的策略版本；
- `revoke_root`：撤销状态承诺；
- `nonce`：防止旧转换重放；
- `ctx`：租户、会话、工具 schema、时间边界等上下文摘要。

注意：\(R_{ST}=1\) 不等于生产 IAM 已经采用 \(R_{\mathrm{new}}\)。

---

## 3. 与 R6 B1/B2 的可比关系

任务包要求只读分析：

> B1 的状态转换证明机制，是否能够作为生产权限策略状态更新的一个可比较设计？

### 3.1 可以比较的部分

R6 B1/B2 提供了：

- 状态根；
- 单步状态转换；
- 旧/新状态绑定；
- 证明验证器；
- 对抗输入回归；
- 链连续性与重放边界分析。

这些机制在结构上可类比：

```text
R_old --Delta--> R_new
```

因此，它可以作为“状态转换证明”设计参照。

### 3.2 不能直接外推的部分

R6 的状态转换证明不等于：

- Agent 授权证明；
- 管理员审批链证明；
- 生产 IAM 真实状态生效证明；
- 权限语义正确性证明；
- 并发策略更新串行化证明。

证据等级：`INFERRED`。不修改 R6 仓库、不复制代码、不启动 R6 实验。

---

## 4. 新鲜度变量必须分享

| 变量 | 防什么问题 | 应由谁产生/维护 | A 是否覆盖 | B 是否覆盖 | C 必须如何做 |
|---|---|---|---|---|---|
| `action_digest` | 参数替换 | 执行边界重算 | YES | 可证明 | 同一 Com_Delta |
| `policy_v` | 旧策略下授权 | 策略服务 | YES | 可证明 | 共享公开/承诺输入 |
| `chain_v` | 旧审批链版本 | 审批服务 | YES | 部分 | 共享公开/承诺输入 |
| `revoke_root` | 撤销后旧证明 | 策略/撤销服务 | PARTIAL | 可证明但根外部 | 共享并做 freshness |
| `nonce` | 证明/声明重放 | 请求发起方或服务 | PARTIAL | 可证明 | 所有证明与 Receipt 共享 |
| `txn` / `txn_id` | Transaction Token 重用 | TTS/请求方 | PARTIAL | 不直接 | 需服务侧原子记录 |
| `exp` / `t_exp` | 超期执行 | 审批/策略服务 | YES | 可证明 | 明确区分审批有效期与角色到期时间 |
| `R_old` | 基于旧状态授权 | 生产 IAM | PARTIAL | 可承诺 | 必须来自可信状态观察 |
| `R_new` | 状态根替换 | 生产 IAM | PARTIAL | 可承诺 | Receipt_E 必须绑定 |

证据等级：`INFERRED`；ADR-0030、OAuth Txn-Tokens、ZKM-NF 为 `FULL TEXT`。

---

## 5. 八类失败场景的状态层分析

### 5.1 重放

同一审批经 `action_digest + policy_v + chain_v + nonce + consume` 防重用。  
Transaction Tokens 自身不抗 replay；workload 可记录 `txn`，但多实例无共享状态时可能不可行。

判定：A 设计上 PARTIAL/YES，B 可防 proof 重放，C 必须共享 nonce 并原子消费。

### 5.2 并发

两个 Agent 基于同一 \(R_{\mathrm{old}}\) 同时授权：

```text
R_old --Delta1--> R_new1
R_old --Delta2--> R_new2
```

若没有服务端串行化，可能产生分叉或覆盖。ADR-0030 的一次性 consume 只保护同一 approval request；不自动串行化不同审批对同一策略状态的更新。

判定：A 设计有 consume，真实并发证据 UNKNOWN；B 不提供状态串行化；C 必须依赖服务端 CAS/事务/共识。

### 5.3 TOCTOU

审批完成后、执行前策略变化：

```text
approve(policy_v=1)
policy_v -> 2
execute(policy_v=2)
```

ADR-0030 执行前检查当前 policy/chain version，可以拒绝。  
若检查通过后到 IAM 写入前又变化，则需要写入点原子条件更新。

判定：A PARTIAL/YES；C 需要执行点原子绑定。

### 5.4 撤销

撤销发生在审批后、执行前：

```text
approve at t0
revoke at t1
execute at t2 > t1
```

ADR-0030 可处理 cancel/deny/expire，但若撤销不是它的协议字段，必须外部策略服务触发重新决策。ZKP 若只证明旧 revocation_root，仍会接受旧证明。

判定：需执行时读取最新 revoke_root。

### 5.5 回滚

生产环境恢复旧策略状态：

```text
R_new committed
later R_old restored
```

若只有单次 proof，审计者无法区分“从未更新”和“更新后回滚”。需要 append-only 状态日志、一致性证明或外部观察者。

SCITT 可提供日志包含性和一致性，但不能证明日志中的状态声明为真。

### 5.6 分叉

两个执行节点报告不同 \(R_{\mathrm{new}}\)：

```text
node1: R_new1
node2: R_new2
```

ZKP 可分别证明各自关系成立，但不能消除分叉。需要日志 non-equivocation、共识或多节点观察。

### 5.7 故障恢复

变更已提交但响应丢失：

```text
StateUpdated = 1
ResponseLost = 1
```

必须以幂等键、nonce 和状态查询判断真实结果，不能重新执行 \(\Delta\)。审批 consume 与 IAM 提交应处于同一事务或幂等边界。

### 5.8 虚假回执

后端签发合法签名但状态未更新：

```text
Receipt_E valid
StateUpdated = 0
```

必须从独立状态观察点读取 \(R_{\mathrm{new}}\)，并让 receipt 绑定该读取结果。否则只是签名声明。

---

## 6. 最小外部状态观察条件

任何声称覆盖 ST 的方案必须说明：

1. \(R_{\mathrm{old}}\) 从哪里读取；
2. 读取是否绑定时间/版本/nonce；
3. \(R_{\mathrm{new}}\) 由谁计算并承诺；
4. Apply 关系的语义由谁定义；
5. 状态更新是否原子消费审批和 nonce；
6. 回滚/分叉如何被发现；
7. 故障恢复时如何判断“已提交但响应丢失”；
8. Receipt_E 是否绑定 \(R_{\mathrm{new}}\) 与 Com(\(\Delta\))。

证据等级：`INFERRED`。

---

## 7. 结论

```text
ST_LAYER_STATUS = DESIGN_REQUIREMENT_IDENTIFIED
R6_B1_B2_REUSE = COMPARABLE_DESIGN_ONLY
PRODUCTION_STATE_UPDATE_PROVEN = NO
FRESHNESS_WITHOUT_EXTERNAL_STATE = IMPOSSIBLE_CLAIM_NOT_ALLOWED
```

本阶段没有任何实现或实验能证明生产权限策略状态更新已经被完整解决。C 若继续，必须先把状态根来源、合并/串行化规则和回滚发现机制写清楚。
