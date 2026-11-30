# S5.1 — D / A / ST / E 四层保证分解

**阶段**：S5.1 高影响 Agent 权限变更联合信任审查  
**核心纪律**：不得把授权层、状态转换层和执行层混成一个证明结论。

---

## 1. 四层定义

| 层 | 名称 | 需要验证的关系 | 不能自动推出什么 | 主要证据来源 |
|---|---|---|---|---|
| D | Delegation | Agent 获得了合法的上游委托权限 | 具体变更一定被允许 | ADR-0030 approval chain、DAC、ZKM、Macaroons、SPKI |
| A | Authorization | 本次 \(\Delta\) 满足策略与审批条件 | 生产系统已经更新 | ADR-0030 ActionBinding、CVA request binding、ZKM artifact binding |
| ST | State Transition | \(\Delta\) 对应合法的旧状态到新状态转换 | 目标系统实际采用新状态 | R6 B1/B2 状态转换证明设计、后端状态根、透明日志 |
| E | Effective Execution | 生产权限控制面已经应用变更 | 系统未来不会被绕过或再次篡改 | IAM 状态观察、TEE/RA、受限回执密钥、可信 trace |

证据等级：分层定义为 `INFERRED`；ADR-0030/CVA/ZKM/SCITT/RFC 相关边界为 `FULL TEXT` 或 `IMPLEMENTATION`，见 `primary-source-index.md`。

---

## 2. 三个核心关系

### 2.1 D 层：\(R_D\)

\[
R_D = \operatorname{VerifyDelegation}(\pi_D, root\_id, agent\_id, policy\_v, ctx)=1
\]

含义：

- 存在一个来自可信 root 的委托链；
- 链允许 Agent 在给定策略版本和上下文下请求权限变更；
- 不表示具体 \(\Delta\) 已被批准。

可用机制：

- ADR-0030 approval chain entry 的 hash-linked 结构（`FULL TEXT + IMPLEMENTATION`）；
- DAC 的匿名 level-L 委托链（`FULL TEXT`）；
- ZKM 的 mandate 有效、未撤销、cap 内、未过期、策略满足（`FULL TEXT`）；
- Macaroons / SPKI / OCAP 的公开能力链（`FULL TEXT`）。

### 2.2 A 层：\(R_A\)

\[
R_A = \operatorname{VerifyAuthorization}(\pi_A, action\_digest, policy\_v, chain\_v, expiry, nonce, ctx)=1
\]

含义：

- 当前 \(\Delta\) 与审批时看到的动作一致；
- 参数、目标、主体、工具 schema version 和资源没有被替换；
- 策略版本与审批链版本未变；
- 审批是 terminal allow 且未消费/未过期。

ADR-0030 明确要求执行前原子重校七项条件，包含 action digest、policy version、chain version、chain entries、one-time consume（`FULL TEXT + IMPLEMENTATION`）。

### 2.3 ST 层：\(R_{ST}\)

\[
R_{\mathrm{new}} = \operatorname{Apply}(R_{\mathrm{old}},\Delta)
\]

\[
R_{ST} = \operatorname{VerifyStateTransition}(\pi_{ST}, R_{\mathrm{old}}, R_{\mathrm{new}}, Com(\Delta), policy\_v, revoke\_root, nonce, ctx)=1
\]

含义：

- 存在从旧策略状态到新策略状态的合法转换；
- 转换绑定的正是当前 \(\Delta\)，不是另一个变更；
- 策略版本、撤销根、nonce 与上下文共享；
- 不表示生产系统真的采用了 \(R_{\mathrm{new}}\)。

R6 B1/B2 的状态转换证明机制可作为设计参照，但只能作为**状态转换证明**比较，不等于 Agent 授权证明或生产系统真实状态生效证明。

### 2.4 E 层：\(E\)

\[
E = \operatorname{EffectivePermissionObserved}(target\_iam, \Delta, R_{\mathrm{new}}, Observation)=1
\]

含义：

- 生产权限控制面已经应用变更；
- 观察点能区分“收到声明”“写入状态”“权限实际生效”；
- 证据可绑定到当前 \(\Delta\)、nonce、策略版本和状态根。

E 层不能仅由后端成功响应推出。后端可能签名成功但未更新，也可能更新后回滚，还可能两个节点报告不同状态。

---

## 3. 严禁的无条件推论

任务包明确禁止把下式写成立：

\[
R_D \land R_A \land R_{ST} \Rightarrow E
\]

除非补充可信执行或目标状态观察机制：

\[
R_D \land R_A \land R_{ST} \land \operatorname{TrustedObservation}(E) \Rightarrow E
\]

同样不成立：

```text
ApprovalConsumed        ⇏ StateUpdated
StateUpdated            ⇏ EffectivePermission
ReceiptValid            ⇏ StateUpdated
SCITTRceiptValid        ⇏ StatementTrue
VerifyAuth=1            ⇏ q_exec = q_auth
```

证据：

- ADR-0030：consume 是审批一次使用保护，不是状态更新证明（`FULL TEXT + IMPLEMENTATION`）。
- CVA：runtime execution binding 仍 Open（`FULL TEXT`）。
- ZKM-NF：authorization/reservation/consumption/dispatch 不是 delivery evidence，ZKM serializes authority consumption, not effects（`FULL TEXT`）。
- SCITT：注册声明只证明它由 Issuer 产生，不证明陈述内容为真（`FULL TEXT`）。
- B.1.1：合法密钥签自洽虚假回执 100/100 通过（`IMPLEMENTATION`）。

---

## 4. 三阶段必须分开记录

| 阶段 | 变量 | 证明/证据 | 失败模式 |
|---|---|---|---|
| ApprovalConsumed | \(C_{approval}=1\) | ADR-0030 consume | 审批被消费但执行服务宕机 |
| StateUpdated | \(R_{\mathrm{old}}\to R_{\mathrm{new}}\) | IAM 状态根、事务提交记录 | 声明成功但状态未变；写入后回滚 |
| EffectivePermission | \(E=1\) | IAM 权限查询、策略求值观察、受约束执行证据 | 权限表已变但策略缓存未刷新；旁路生效 |

三者满足：

\[
C_{approval} \neq StateUpdated \neq EffectivePermission
\]

---

## 5. 各层可公开/隐藏的信息

| 层 | 可公开 | 可隐藏 / 选择性披露 | 不能牺牲的绑定 |
|---|---|---|---|
| D | 委托链有效、root_id 域、策略版本 | Agent/主体身份、链路细节 | root_id、ctx、chain_v |
| A | action digest、未过期、terminal allow | \(p,r,o\) 明文、审批者身份 | action_digest、policy_v、chain_v、nonce |
| ST | \(R_{\mathrm{old}},R_{\mathrm{new}}\) 承诺、转换有效 | 完整策略状态、具体资源内容 | Com(\(\Delta\))、revoke_root、nonce |
| E | effect 生效断言、状态观察摘要 | 完整 IAM 记录 | 观察点身份、状态根、\(\Delta\) 绑定 |

证据等级：`INFERRED`；低熵字段隐藏要求由 ZKM-NF `fc-08` 支持（`FULL TEXT`）。

---

## 6. 最小联合关系

如果方案 C 试图提供单一接受关系，至少需要：

\[
\operatorname{VerifyJoint}(\pi_D,\pi_A,\pi_{ST},ctx)=1
\]

并满足共享绑定：

```text
SameDelta      : Com_D(Delta) == Com_A(Delta) == Com_ST(Delta)
SameContext    : ctx_D == ctx_A == ctx_ST == ctx_E
SameVersions   : policy_v, chain_v, t_exp
SameFreshness  : nonce, revocation_root, epoch
SameState      : R_new from ST == R_new observed in E
```

否则“分别 accept”的拼接攻击仍成立。

该联合关系在结构上可视为标准 NIZK 合取 + 共享承诺，不是新密码学原语；本阶段没有实现、没有 proof、没有 soundness/ZK 声明。

---

## 7. 判定

- A 强于 D/A，若执行端可信且审计者信任运行时视图，A 可满足本场景。
- B 强于隐藏关系，但不能单独满足 ST/E。
- C 只有在单一联合接受关系与独立 E 观察点同时成立时，才有明确优势假设。
- 任何方案若只展示 proof 或只展示审批 consume，都不能宣称覆盖完整信任链。
