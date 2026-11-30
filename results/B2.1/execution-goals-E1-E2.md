# B.2.1 — 执行目标 E1 与 E2 的正式区分

**核心原则**：计算正确性、请求一致性、生产数据库真实执行是三个不同命题。不得用一个证明替代另一个。

---

## 0. 记号

| 记号 | 含义 |
|---|---|
| `C_D` | 数据库快照承诺/认证摘要 |
| `D_S` | 与 `C_D` 对应的数据库快照 |
| `v_S` | 快照版本或标识 |
| `Q` | 查询文本或规范化查询表示 |
| `Q_auth` | 授权凭证覆盖的查询实例 |
| `Q_submit` | 网关/适配器提交给数据库的请求 |
| `Q_exec` | 数据库执行引擎实际处理的查询 |
| `R` | 查询结果 |
| `Com_R` | 结果承诺（可选） |
| `Grant` | 授权凭证 |
| `Ctx` | principal/delegation、tenant/session、policy ID/version、nonce/expiry 等上下文 |

---

## 1. E1：可验证查询计算（Verifiable Query Computation）

### 1.1 定义

给定公开输入 `C_D`、`Q`（或 `Com_Q`）、`R`（或 `Com_R`）、`v_S`，证明者给出 `π_query`，使验证者接受：

```text
VerifyQuery(vk_query, (C_D, v_S, Q/Com_Q, R/Com_R), π_query) = 1
  ⇒ ∃ D_S, ω_D :
       C_D = Commit(D_S, v_S; ω_D)
       ∧ R = Eval(Q, D_S)
```

若系统同时声称查询完整性，还需：

```text
Completeness(R, Q, D_S) = 1
```

即所有满足谓词的元组均被包含，而非只证明返回元组真实存在。

### 1.2 E1 必须回答的五个问题

1. **快照由谁构造和认证？**  
   数据所有者/DB owner 构造 `D_S` 并签名或承诺 `C_D`；验证者信任该签名者或认证结构根。ZKSQL/PoneglyphDB 属此类；MtDB 则由 enclave 管理 IPFS 分区与索引元数据。

2. **查询语义由谁定义？**  
   SQL 语义与 `Eval` 实现由具体 DB 引擎/证明电路定义。证明的是“在该语义下的 `Eval`”，不是自然语言意图。

3. **结果正确性与完整性是否都证明？**  
   CorrectDB 明确区分 correctness 与 completeness；ZKSQL 声称 correct and sound/complete w.r.t. committed DB；但不同工作的 completeness 强度不同，不可混同。

4. **更新/删除/快照版本如何处理？**  
   若只证明某个已承诺快照 `C_D`，更新必须产生新的 `C_D`/`v_S`；是否阻止回滚取决于验证者是否有可信最新状态或 append-only log。

5. **是否要求实时数据库状态？**  
   本阶段不要求。只要求证明“某个已认证快照”。声称“生产数据库真实执行”超出 E1。

### 1.3 E1 能证明/不能证明

**能证明**：

- 结果 `R` 是查询 `Q` 在承诺 `C_D` 对应快照上的正确执行；
- 若系统支持，证明完整性/无遗漏；
- 若 `Q` 隐藏且证明系统支持，可隐藏数据记录和部分查询信息。

**不能证明**：

- `Q` 是 Agent 被授权的那个查询；
- 网关实际提交了 `Q`；
- 生产 DB 真的执行了 `Q`；
- 该快照是最新状态；
- 策略合法或主体有权访问。

---

## 2. E2：运行时授权—执行绑定（Runtime Authorization–Execution Binding）

### 2.1 核心同一性

```text
Q_exec ≡ Q_auth
```

并绑定上下文：

```text
Ctx = (principal, delegation, tenant/session,
       policy_id, policy_version, nonce, expiry,
       C_D, v_S, operation/resource constraints)
```

### 2.2 三种“实际执行”定义，不得混用

| 层级 | 名称 | 命题 | 能证明什么 | 不能证明什么 |
|---|---|---|---|---|
| A | 计算关系正确 | `∃ D_S : R = Eval(Q_exec, D_S)` | 某个查询计算关系的正确性 | 该查询被授权；该请求被提交/执行 |
| B | 网关提交一致 | `Q_submit = Q_auth` 且 `Ctx` 一致 | 网关/适配器向 DB 提交的请求与被授权请求一致 | DB 引擎按该请求执行；结果来自该执行 |
| C | 生产执行一致 | `Q_db = Q_auth` 且 `R = Eval(Q_db, D_live)` | 生产数据库确实执行该请求并返回对应结果 | 完全不依赖任何执行端/硬件/日志信任根 |

**关键判断**：

- E1 ≈ 层级 A。
- 大部分“执行绑定”系统（CorrectDB、EnclaveDB、MtDB）在层级 B/C 之间，但依赖 TEE/SCPU。
- 纯密码学承诺与证明无法直接观察外部副作用；层级 C 必须有可信观察点、可信执行环境、可验证执行轨迹或数据库内部机制。

### 2.3 E2 的证据类型

| 证据 | 可达到层级 | 主要信任根 |
|---|---|---|
| 签名 `Sig(policy_hash || Q_hash || nonce || C_D || v_S)` | B（请求一致），非 C | 签名者；查询公开或可枚举 |
| TEE quote + enclave 内请求验证（EnclaveDB） | B/C（在 TEE 信任模型内） | Intel SGX、measurement、客户端验证逻辑 |
| SCPU 签名 `H(Cid||Qc||Nonce||H(R))`（CorrectDB） | B/C（在 SCPU 信任模型内） | IBM 4764/SCPU、客户端公钥分发 |
| enclave 内策略改写后执行（MtDB） | B/C（在 SGX 信任模型内） | SGX、rewriter 代码、链上元数据写入方 |
| 共享隐藏 witness 的联合 ZK 证明 | B（关系一致），C 仍需外部执行观察 | 证明系统、策略根、快照根；执行端只提供 witness |

---

## 3. 反例：E1 成立但 E2 不成立

### 反例 CE1：授权 Sales，执行 Finance

```text
Grant 授权 Q_auth = SELECT sales WHERE tenant=A AND amount<100
恶意适配器提交 Q_submit = SELECT finance WHERE tenant=A
DB 对 Q_submit 给出 R，并生成 E1 证明 π_query
VerifyQuery(C_D, Q_submit, R, π_query)=1
```

- E1 成立：`R = Eval(Q_submit, D_S)`。
- E2 不成立：`Q_submit ≠ Q_auth`。
- 这是 B.1.1 E2.2 实测的抽象形式：回执可以自洽，执行却偏离授权。

### 反例 CE2：CorrectDB 式签名绑定“被提交的查询”，但不绑定“被授权的查询”

```text
Client/Adapter 拿到合法签名：
D(R)=H(Cid||Qc||Nonce||H(t1)||...)
其中 Qc = Q_submit，不是 Q_auth
```

- E1 成立：结果对 `Qc` 正确且完整。
- CorrectDB 式绑定成立：`Qc`、`Nonce`、`R` 一致，防重放。
- E2 仍失败：授权证明没有被纳入同一 witness；验证者不知道 `Qc` 是否等于 `Q_auth`。
- 这说明“结果—请求绑定”不等于“授权—执行绑定”。

### 反例 CE3：旧快照上的正确执行

```text
授权要求 v_S = 10
证明者用 C_D(v_S=7) 证明 R = Eval(Q_auth, D_7)
```

- E1 成立：相对于已认证旧快照，计算正确。
- E2/freshness 不成立：执行实例未绑定授权要求的快照版本。
- 若没有可信最新状态，验证者无法区分“合法历史查询”与“当前回滚查询”。

---

## 4. E1/E2 与 B.2 的 A/B/C 对应

| B.2 命题 | 对应本文件 | 说明 |
|---|---|---|
| A 授权正确性 | E2 的 `Grant`/`Ctx` 部分 | 只说明主体和策略条件；不说明执行 |
| B 查询执行正确性 | E1 | 承诺快照上的计算关系 |
| C 授权—执行绑定 | E2（层级 B/C） | 要共享查询实例与上下文；最难 |

核心仍是：**`A ∧ B ⇏ C`**。

---

## 5. 本阶段结论

1. E1 不应被写成“生产执行证明”；它只是承诺快照上的计算证明。
2. E2 必须明确选择层级 A/B/C；只有层级 C 才接近“生产数据库确实执行”的直观含义。
3. 现有 TEE/SCPU 系统在层级 B/C 上有强机制，但把信任根放在硬件与度量代码上。
4. 现有 ZK 查询证明在 E1 上强，但不自动给出 E2。
5. 任何候选联合方案若只给层级 A 或 B，就不能宣称解决“真实执行绑定”。
