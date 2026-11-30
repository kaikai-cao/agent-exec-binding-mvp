# B.2.1 — 最小候选安全关系

**目标**：写出一个足以表达“隐藏查询与策略下的授权—执行绑定”的最小验证关系，并判断它是否超出简单组合。  
**原则**：本文件是关系定义，不是已实施协议，不是最终电路设计。

---

## 0. 结论先行

最小关系可以写成：

```text
VerifyJoint = VerifyPolicyRoot ∧ VerifyAuth ∧ VerifyQuery ∧ VerifyFreshness
```

其中 `VerifyAuth` 与 `VerifyQuery` 必须对**同一个隐藏查询承诺** `Com_Q` 和同一上下文摘要 `ctx_hash` 开放。

这比“CVA 授权证明 + ZKSQL 查询证明的并列验证”多了一个关键语义：**共享 witness 的同一性**。但它仍然可以由通用 ZK 工具链通过“共享承诺 + 两个关系的合取”实现；本阶段没有发现必须发明新密码学原语才能得到的性质。这是后续 NO-GO 判断的核心技术依据。

---

## 1. 抽象对象

| 对象 | 类型 | 说明 |
|---|---|---|
| `Grant` | private | 授权凭证，包含 principal、delegation、policy 引用、有效期等 |
| `Q` | private | 实际查询的规范化表示（SQL AST/规范字节） |
| `θ_Q` | private | `Com_Q` 的随机化 opening salt |
| `Com_Q` | public | 隐藏查询承诺 |
| `Com_P` | public | 策略承诺或策略 ID+version 的承诺 |
| `C_D` | public | 数据库快照承诺 |
| `v_S` | public | 快照版本 |
| `R` | private/public | 查询结果；可公开结果或公开 `Com_R` |
| `Com_R` | public | 结果承诺（可选） |
| `π_query` | public | 查询正确性证明 |
| `π_auth` | public | 授权满足性证明 |
| `π_bind` | public/optional | 若两证明分开，可用它证明两个查询承诺打开到同一 `Q` |
| `Ctx` | mixed | tenant/session、policy ID/version、nonce、expiry、operation/resource constraints |
| `σ_issuer` | public | 策略发行者对 `Com_P`、版本、有效期等的签名 |
| `σ_snap` | public | 快照权威对 `(C_D, v_S)` 的签名 |
| `π_fresh` | public | append-only log/一致性证明或单调状态证明 |

---

## 2. 最小验证关系（伪代码）

```text
JointRelation(
  public:
    pk_issuer, pk_snap,
    Com_P, policy_id, policy_version, expiry,
    Com_Q, C_D, v_S, Com_R,
    ctx_hash, session_id, nonce, tenant_id,
    pi_auth, pi_query, sigma_issuer, sigma_snap, pi_fresh
  private:
    Grant, Q, theta_Q,
    principal_attrs, delegation_chain, policy_witness,
    D_S, omega_D, query_intermediates,
    R, omega_R
):
  // 1. 策略根合法性（不是 ZKP 自己建立）
  assert VerifySig(pk_issuer,
        (policy_id, policy_version, Com_P, expiry), sigma_issuer)

  // 2. 快照根与 freshness（不是 ZKP 自己建立）
  assert VerifySig(pk_snap, (C_D, v_S), sigma_snap)
  assert VerifyFresh(log_root, v_S, pi_fresh)  // 或可信单调状态检查

  // 3. 隐藏查询承诺
  assert Com_Q = HidingCommit(Q, theta_Q, domain="B21_QUERY")

  // 4. 上下文摘要必须包含同一会话与 nonce
  ctx = (tenant_id, session_id, policy_id, policy_version,
         nonce, expiry, Com_Q, Com_P, C_D, v_S, operation_constraints)
  assert H(canonical(ctx)) == ctx_hash

  // 5. 授权满足性：Grant 覆盖同一 Com_Q 与 ctx
  assert VerifyAuth(vk_auth,
        (Com_Q, Com_P, ctx_hash, principal_commitment), pi_auth) = 1
    -> ∃ Grant, principal_attrs, delegation_chain, policy_witness:
         Grant valid under pk_issuer
         ∧ delegation_chain links principal to Grant
         ∧ Q satisfies policy(Com_P)
         ∧ Q is within operation/resource constraints
         ∧ nonce/expiry/session/tenant match ctx

  // 6. 查询执行正确性：同一 Com_Q 在 C_D 上执行
  assert VerifyQuery(vk_query,
        (Com_Q, C_D, v_S, Com_R, ctx_hash), pi_query) = 1
    -> ∃ D_S, omega_D, R, omega_R, query_intermediates:
         C_D = Commit(D_S, v_S; omega_D)
         ∧ Com_R = Commit(R; omega_R)
         ∧ R = Eval(Q, D_S)
         ∧ completeness condition (若系统支持)

  return 1
```

若 `π_auth` 与 `π_query` 使用不同证明系统但都公开同一 `Com_Q` 与 `ctx_hash`，则 `π_bind` 不是额外的密码学证明，而是验证器同时检查这两个公开输入相等。若两者使用不同承诺，则需要：

```text
VerifyBind(vk_bind, (Com_Q_auth, Com_Q_query, ctx_hash), pi_bind) = 1
  -> ∃ Q, θ1, θ2 :
       Com_Q_auth = HidingCommit(Q, θ1)
       ∧ Com_Q_query = HidingCommit(Q, θ2)
```

---

## 3. 八项关键问题逐条回答

### 3.1 `π_auth` 与 `π_query` 是否必须共享同一个隐藏查询 witness？

**若目标是阻止拼接攻击：必须。**

- 公开查询 + 签名摘要场景：可用公开 `Q_hash` 共享，不必 ZK。
- 隐藏查询场景：两个证明必须打开到同一个 `Q`。可有两种实现：
  1. 单一联合证明同时执行授权与查询电路；
  2. 两个证明共享 `Com_Q` 与 `ctx_hash`，且承诺具有绑定性。

仅分别验证 `π_auth` 和 `π_query` 而不共享查询实例，会重新引入 B.2 的 `A∧B⇏C` 断层。

### 3.2 共享承诺必须绑定哪些字段？

至少绑定：

- 规范化查询 `Q`（AST/字节码，含参数）；
- tenant/session；
- principal/delegation 摘要；
- policy ID/version；
- nonce/expiry；
- `C_D` 与 `v_S`；
- operation/resource constraints；
- result commitment `Com_R`；
- 域分隔符与编码版本。

不要把 unbounded 自然语言意图直接当承诺对象；承诺对象必须是验证电路可解析的规范形式。

### 3.3 普通哈希是否会因查询空间小而遭受字典枚举？

**会。**

例如 `SELECT * FROM sales WHERE tenant=A` 这类查询空间很小，`H(Q)` 可直接枚举。若哈希公开：

- 外部验证者可恢复查询；
- 可跨会话关联同一查询；
- 若参数空间小，可恢复参数。

因此隐藏查询场景不能只用普通哈希；需要随机化/隐藏承诺。

### 3.4 是否需要随机化承诺、隐藏承诺或零知识证明？

**条件性需要。**

- 查询公开、策略公开，且验证者本来就知道查询：普通哈希 + 签名足够。
- 查询/参数/策略属性需隐藏：需要隐藏承诺 + ZK 证明关系。
- 只隐藏数据记录但查询公开：ZKSQL 类查询证明可能足够。
- 只隐藏策略属性但执行端策略检查可信：可依赖 TEE/ABAC，不必 ZK。

随机化承诺带来新问题：验证者不能仅凭 `Com_Q` 跨会话关联同一查询，除非会话/nonce/策略根提供额外语义。

### 3.5 策略版本由谁发布，验证者如何知道组织认可？

由**策略发行者/组织策略根**发布：

```text
σ_issuer = Sig(pk_issuer, (policy_id, policy_version, Com_P, expiry))
```

验证者必须信任 `pk_issuer` 或通过 transparency log/组织 PKI 确认公钥。ZKP 只能证明“存在满足该 `Com_P` 的策略 witness”，不能证明该策略本身是合法、最新或组织认可的。

### 3.6 谁能更新数据库快照承诺？如何阻止回滚？

由 DB owner/notary/snapshot service 签名：

```text
σ_snap = Sig(pk_snap, (C_D, v_S, log_root))
```

阻止回滚不是 ZK 的任务，而要求：

- 验证者有可信最新 `v_S` 或 append-only log；
- `v_S` 严格递增或链上承诺可验证；
- 旧签名不能冒充当前状态。

若验证者只拿到一个孤立的 `σ_snap`，无法判断它是否最新。

### 3.7 谁生成执行绑定证据？如果生成者恶意，验证者依赖什么？

生成者可能是网关、DB proxy、TEE enclave 或通用 prover。若生成者恶意：

- 不能伪造有效 ZK 证明；
- 不能把 `π_auth` 的查询换成 `π_query` 的查询，前提是共享 `Com_Q` 绑定且承诺抗碰撞；
- 不能伪造策略根或快照根签名；
- 但可以向验证者提供一个与“真实生产执行”无关的合法关系证明。

因此验证者依赖：证明系统 soundness + 承诺绑定 + 策略/快照根 + 对层级 C 的额外执行观察。

### 3.8 查询正确性证明与运行时请求绑定之间是否仍有外部执行问题？

**有，且不可由密码学消除。**

关系证明验证的是：

```text
Com_Q 对应的 Q 在 C_D 上执行得到 R
```

它不能验证：

- 生产数据库真的收到了 `Q`；
- 网络/网关没有把请求换成另一个请求；
- 真实用户副作用由这次执行产生；
- enclave 外 I/O 的因果链。

若需要层级 C，必须增加 TEE 内部观察、可验证执行轨迹、DB 内部签名的 query digest 或可信审计日志。CorrectDB 的 `H(Cid||Qc||Nonce||H(R))` 和 EnclaveDB 的 enclave 内请求验证正是这类外部观察点，但它们都以硬件/代码信任为前提。

---

## 4. 与简单组合的关系

### 4.1 超出简单并列的部分

- 共享同一个 `Com_Q`；
- 共享 `ctx_hash`；
- 承诺字段与规范编码必须一致；
- 策略根与快照根进入同一验证上下文；
- 需要一个 `VerifyJoint` 验证器而不是分别信任两个证明。

### 4.2 未超出标准密码学工具的部分

- 两个 NIZK 的合取是标准构造；
- 隐藏承诺 + ZK opening 是标准构造；
- nonce/session/version 是标准工程机制；
- 策略签名与快照签名是标准 PKI/log 机制；
- 没有出现新的困难问题、新的证明系统或新的不可组合性质。

因此本关系的贡献是**安全语义与系统接口定义**，不是新密码学原语。

---

## 5. 最小关系是否值得继续？

若后续目标是写一篇“新密码学构造”论文：本关系不足以支撑，见 `research-decision.md` 的 `NO-GO`。

若后续目标仅是系统实现或工程标准：可以考虑在已有 ZK 工具链上实现共享承诺合取，但这应被定位为系统集成，而不是本阶段要推进的研究方向。
