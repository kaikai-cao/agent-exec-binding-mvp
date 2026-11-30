# S5.1 — 混合方案 C

**方案定义**：

\[
C = A + B + \text{独立状态与执行证据}
\]

但本阶段明确：**不能把 C 理解为三个组件简单相加**。若没有单一联合接受关系和共享绑定变量，C 只是拼接。

---

## 1. C 要解决的问题

C 只在以下条件同时出现时才有讨论价值：

```text
C1: 外部审计者不应看到 p/r/o 完整值；
C2: 外部审计者仍要独立验证授权关系与状态一致性；
C3: 变更是高影响操作，必须从可信执行观察点确认生产 IAM 已生效；
C4: 必须防止“合法委托证明 + 合法授权证明 + 合法日志声明”被拼接到同一次审计叙事中却并非同一事件。
```

C 不解决：

- root policy 现实正确性；
- 执行观察点自身的诚实性；
- 证明系统实现漏洞；
- 业务效果 exactly-once；
- 内容经合法可见 sink 泄露的问题。

证据等级：`INFERRED`；边界来自 ADR-0030、CVA、ZKM-NF、SCITT、DelegateGuard 原文（`FULL TEXT`）。

---

## 2. 单一联合接受关系

C 至少需要：

\[
\operatorname{VerifyJoint}(\pi_D,\pi_A,\pi_{ST},ctx)=1
\]

并额外验证独立执行证据：

\[
\operatorname{VerifyExecutionEvidence}(Receipt_E, \Delta, R_{\mathrm{new}}, ctx)=1
\]

完整接受语句应写成：

\[
\begin{aligned}
\text{Accept} ={}& \operatorname{VerifyJoint}(\pi_D,\pi_A,\pi_{ST},ctx) \\
&\land \operatorname{VerifyExecutionEvidence}(Receipt_E,\Delta,R_{\mathrm{new}},ctx) \\
&\land \operatorname{Fresh}(policy\_v, chain\_v, revoke\_root, nonce, t_{\mathrm{exp}})
\end{aligned}
\]

这不是新密码学原语；结构上是标准关系合取与共享承诺，真正难点是共享绑定和信任根治理。

---

## 3. 共享绑定变量

必须共享：

```text
Com_Delta      = 当前权限变更的唯一承诺
Com_p, Com_r, Com_o = 主体、资源、操作隐藏承诺
policy_v       = 策略版本
chain_v        = 审批链版本
revoke_root    = 撤销状态根
nonce          = 本次操作唯一值
ctx_hash       = 租户/会话/工具 schema/时间边界/agent 的上下文摘要
R_old, R_new   = 旧/新策略状态根
t_exp          = 被授予角色的到期约束
```

### 3.1 防拼接约束

| 攻击 | 缺少的绑定 | C 中的约束 |
|---|---|---|
| 用合法 D 证明配另一个 \(\Delta\) | Com_Delta 不共享 | 三个 π 都约束同一 Com_Delta |
| 用旧版本审批配新变更 | 版本不共享 | policy_v、chain_v 进入同一联合关系 |
| 撤销后旧 proof 仍接受 | revocation 不共享 | revoke_root / epoch 绑定并需 freshness |
| 两事件日志混用 | nonce/ctx 不共享 | nonce、ctx_hash 进入所有证明和 Receipt_E |
| 证明状态根但观察另一个状态 | 状态根不共享 | Receipt_E 绑定 R_new 与 Com_Delta |
| 合法声明但生产副作用未发生 | 观察点缺失 | 独立 IAM 状态读取/受约束后端签名 |

证据等级：`INFERRED`；CVA/ZKM-NF/SCITT 提供边界依据（`FULL TEXT`）。

---

## 4. A、B、执行证据在 C 中的角色

### 4.1 A 的角色

A 负责：

- 运行时 action digest 重算；
- policy/chain version 校验；
- 审批 terminal allow 与一次性消费；
- 执行前 fail-closed；
- 把网关看到的真实请求变成可观察的动作。

A 不负责隐藏 \(p,r,o\)，也不负责对外证明 \(R_{old}\to R_{new}\)。

### 4.2 B 的角色

B 负责：

- 隐藏主体、资源、操作范围；
- 让外部审计者验证授权谓词；
- 在合适时证明状态转换关系；
- 将低熵字段用 hiding commitment + blinding 处理。

B 不负责证明生产 IAM 真实生效。

### 4.3 独立状态与执行证据角色

执行证据可来自：

- 生产 IAM 的状态根与查询结果；
- 受代码/measurement 约束的后端签名；
- TEE/RA 证明（只证明平台/代码边界，不自动证明应用语义）；
- Transparency Log Receipt（只证明声明注册/包含）；
- 多节点一致性观察。

C 必须明确每个证据“证明了什么”和“依赖谁”。

---

## 5. SCITT 在 C 中的正确位置

RFC 9943 SCITT（任务包指定对照）：

- Receipt 是“signed proofs of VDS properties”；
- 证明 Signed Statement 已注册并包含在 Transparency Service 的 VDS 中；
- Receipt 可离线验证；
- §7.1：Relying Party 必须信任至少一个 Receipt Issuer 的 verification key/certificate 及相关身份；
- §5.1.3：VDS 必备 append-only、non-equivocation、replayability；
- §9.2：Issuer 可以有意或无意做 false Statement；注册只证明 Statement 由 Issuer 产生；
- §9.3：Issuer 可以不提交全部 Statement，RP 不应接受找不到可信 TS Receipt 的 Statement。

**结论**：SCITT 可作为 C 的日志与包含性证据，不能作为生产权限变更真实发生的证明。

证据等级：`FULL TEXT`。本阶段不沿用 PIVOT-1.1 中对 §8.3 的定位；本次读取的 RFC 9943 文本中，相关 MUST 位于 §7.1。

---

## 6. DelegateGuard 在 C 中的正确位置

DelegateGuard 可承担运行时能力层：

- purpose/labels/operations/sinks/depth 五维衰减；
- subtree revocation；
- tool calls、memory writes、inter-agent messages、delegation requests 的调解。

但它不提供：

- 外部审计者隐藏关系证明；
- 生产 IAM 状态转换证明；
- 合法可见 sink 的内容治理。

Proposition 1 明确：若 monitor 谓词独立于 payload content/volume，则任何 authorized 且 externally observable sink 都可能泄露秘密内容。因此 C 若涉及可见输出，必须加 declassification/output monitoring。

证据等级：`FULL TEXT`（承接 PIVOT-1.1）。

---

## 7. C 是否只是拼接？

### 7.1 是拼接的情况

若 C 仅表现为：

```text
ADR-0030 验证通过
+ 某个 ZK proof 验证通过
+ SCITT Receipt 验证通过
```

但没有：

- 共同 Com_Delta；
- 共同 ctx/nonce；
- 共同 policy_v/chain_v/revoke_root；
- 共同 R_new；
- 防替换的联合语句；

则 **YES，C 只是拼接**，不能作为研究候选。

### 7.2 不是拼接的最低条件

若满足：

```text
J1: 所有证明与 Receipt_E 共享同一承诺域；
J2: 单一 VerifyJoint 检查 D/A/ST 的非拼接关系；
J3: E 层证据绑定同一个 Com_Delta 与 R_new；
J4: D/A/E 的非蕴含关系显式写入安全定义与失败测试；
J5: 内容治理和审计视图不依赖同一个未绑定可信组件；
```

则 C 是一个架构级候选取舍，但仍不是已验证系统。

---

## 8. 成本与优势假设

C 的潜在优势：

```text
隐藏 p/r/o
+ 陌生人可验证授权/状态关系
+ 运行时 fail-closed 执行
+ 独立执行生效证据
```

额外成本：

- proof 生成/验证；
- VK/CRS/承诺域管理；
- 状态根与撤销根维护；
- 后端观察点可信治理；
- 日志与审计基础设施；
- 低熵字段 blinding；
- 内容治理策略。

本阶段没有新测量，不能声称成本可接受或性能优于 A。

---

## 9. 阶段判定

```text
C_STATUS = CANDIDATE_TRADEOFF
C_EVIDENCE = REQUIRES_MORE_EVIDENCE
C_NOVELTY = NO_NEW_PRIMITIVE_CLAIMED
C_IMPLEMENTATION = NO
C_BENCHMARK = NO
```

C 只有在外部审计者确实不信任网关视图、且必须独立验证隐藏关系与状态转换时才值得继续。若 A1–A5 条件成立，应直接选择 A，不为使用 ZKP 制造复杂方案。
