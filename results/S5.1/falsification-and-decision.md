# S5.1 — 十问、证伪与最终决策

**允许决策**：`A_SUFFICIENT / B_ADVANTAGE / C_CANDIDATE_TRADEOFF / PIVOT / NO_GO`  
**本阶段最终决策**：**`C_CANDIDATE_TRADEOFF`**  
**PAPER_GO**：**NO**  
**IMPLEMENTATION_GO**：**NO**

---

## 1. 十个必答问题

### Q1 — AIMS-01 和 ADR-0030 是否已经覆盖了我们想做的 action-bound authorization？

**判定：ADR-0030 基本覆盖；AIMS-01 只覆盖概念框架。**

ADR-0030 的 ActionBinding 覆盖 subject、resource、operation、parameters、tool schema version，并用 JCS SHA-256 形成 action digest；执行前检查 action/policy/chain version、expiry、consume 与链完整性。  
AIMS-01 是 Internet-Draft，明确“rather than defining new protocols”，通过 WIMSE/OAuth/Transaction Tokens 组织身份、授权与人工审批，但不是统一 action-bound approval 协议。

证据：AIMS-01 `FULL TEXT`；ADR-0030 `FULL TEXT + IMPLEMENTATION`。

---

### Q2 — 它们是否能够完整绑定审批、实际状态转换与生产环境有效状态？

**判定：NO。**

ADR-0030 绑定审批动作和版本，但不证明 \(R_{old}\to R_{new}\)，也不观察生产 IAM。  
AIMS-01 关注身份、授权、监控与整改，不定义 IAM 状态转换证明。  
Transaction Tokens 传播事务上下文，但自身不抗 replay，也不证明外部状态更新。

证据：`FULL TEXT`。

---

### Q3 — ZKP 在这个场景中究竟保护哪些必要的隐私？

**判定：可保护 \(p,r,o\) 与关系细节，但需要 hiding commitment/blinding。**

ZKP/匿名凭证可以隐藏：

- 被授权主体 \(p\)；
- 资源 \(r\) 与操作 \(o\) 的完整值；
- 委托关系与审批链细节；
- 策略属性；
- 部分历史与预算信息。

但 \(r,o\) 低熵，不能只给普通 hash；ZKM-NF `fc-08` 要求 blinding。时间戳也可只披露“未过期/在窗口内”。

证据：DAC/ZKM/ZKM-NF `FULL TEXT`；场景映射 `INFERRED`。

---

### Q4 — 这些隐私是否真的不能通过选择性披露、分离审计视图等方式实现？

**判定：取决于审计者是否信任视图生成者。**

- 若审计者信任网关或内部审计视图，选择性披露与分离视图足够；此时不需要 ZKP。
- 若审计者不信任网关，但需验证隐藏关系，则分离视图只是另一个声明，不能提供独立保证。

因此不能宣称“隐私必须 ZKP”，也不能忽略“不信任视图时 ZKP 有真实价值”。

证据：`INFERRED`；由 A/B 信任边界推导。

---

### Q5 — 能否证明授权变更满足策略，而不公开完整主体和资源属性？

**判定：YES（关系层），但不是现成部署。**

可构造：

\[
\operatorname{VerifyAuth}(\pi, Com(p),Com(r),Com(o),t_{\exp},policy\_v,ctx)=1
\]

DAC/ZKM/CVA 提供关系层基础；ZKM-NF 提供 resource/purpose scope 的 blinding 与单调衰减规范。  
但当前没有本场景完整实现，ZKM-NF 非金融 profile 仍 `reserved`。

证据：`FULL TEXT`；可行性判断 `INFERRED`。

---

### Q6 — 能否在不信任日志签发者的情况下验证状态转换和日志一致性？

**判定：PARTIAL。**

SCITT Receipt 可离线验证 VDS 包含性，且依赖 RP 信任至少一个 Receipt Issuer 的 key/identity；不要求信任单一中心化 TS，但也不是“无信任根”。  
状态转换证明可验证 \(R_{old}\to R_{new}\) 的关系，但状态根来源仍需观察点。  
因此“不信任日志签发者”只能转化为选择可信 TS/issuer 集合与多日志比较，不是无根验证。

证据：RFC 9943 `FULL TEXT`。

---

### Q7 — 生产系统实际生效的状态需要依赖什么独立观察机制？

**判定：必须依赖 IAM 状态观察、受约束后端签名、TEE/RA、可信 trace 或多节点一致性中的至少一种，并绑定 Com(\(\Delta\))/R_new/nonce/ctx。**

不能依赖：

- Agent 自称；
- 合法密钥签出的自洽回执；
- SCITT Receipt 单独；
- ZKP 单独；
- 后端裸 success。

证据：B.1.1 `IMPLEMENTATION`；SCITT/CVA/ZKM-NF `FULL TEXT`。

---

### Q8 — 相比 A，B 或 C 到底提供了什么额外保证？

**判定：**

- B 提供：隐藏 \(p,r,o\)、陌生人可验证关系、可能的状态转换证明。
- B 不提供：E 层。
- C 提供（条件性）：在单一 VerifyJoint 下，把 D/A/ST 绑定为同一事件，并接独立 E 证据。
- C 不提供：新密码学原语、已测性能优势、生产状态真实性本身。

因此额外保证不是“更多证明”，而是“在不可信审计视图条件下，隐藏关系与联合一致性可独立验证”。

证据：`INFERRED` + `FULL TEXT` 边界。

---

### Q9 — 这种额外保证是否值得增加证明、状态管理和系统运维成本？

**判定：条件性 YES，但当前未证实。**

值得的条件：

```text
外部审计者不信任网关视图；
p/r/o 必须隐藏；
需要陌生人可验证；
需要联合状态一致性而非运营日志；
可接受 VK/CRS、blinding、状态根、执行观察点的运维成本。
```

不值得的条件：

```text
同信任域内部审计；
审计者接受网关视图；
p/r/o 可公开或只需运营级 selective disclosure；
不需要对外证明状态转换。
```

本阶段无 proof 与系统成本测量，所以只能列为 `CANDIDATE_TRADEOFF + REQUIRES_MORE_EVIDENCE`。

---

### Q10 — 能否用合理基线、攻击测试及量化指标证明方案的价值？

**判定：本阶段不能，但可给出后续测量设计。**

已有证据：

- ADR-0030 源码与测试覆盖 digest/version/expiry/consume/tamper；
- B.1.1 E2.2 证明回执有效不等于执行真实；
- DelegateGuard 给出 per-decision 1–2 μs；
- CVA/ZKM 无 benchmark；
- SCITT 有规范级保证但无本场景价值测量。

缺失：

- 同条件 A/B/C 端到端延迟；
- proof 生成/验证成本；
- 并发 consume 与状态更新测试；
- 撤销传播时间；
- 故障恢复与虚假回执检出率；
- 外部审计者验证成本。

因此不能给出价值已证明的结论。

---

## 2. 证伪项

### F1 — “AIMS-01/ADR-0030 已完全解决本场景”

**证伪成立：不完全。**  
它们覆盖运行时 action-bound approval，但不覆盖隐藏独立验证、ST 与 E。

### F2 — “ZKP 能证明生产权限真实生效”

**证伪成立：不能。**  
CVA runtime execution binding Open；ZKM-NF 明确 authority consumption ≠ effect；SCITT Receipt 不证明声明为真；B.1.1 100/100 反例。

### F3 — “只需公开 digest，就能隐藏 \(p,r,o\)”

**证伪成立。**  
低熵资源与操作字段可被枚举。ZKM-NF `fc-08` 要求 hiding commitment + blinding。

### F4 — “A 没有价值，因为不能隐藏”

**证伪成立。**  
在可信内部审计条件下，A 的 action digest、policy/chain version、consume、fail-closed 是最直接的方案。

### F5 — “B 没有价值，因为不能证明执行”

**证伪成立。**  
B 在陌生人可验证隐藏关系层有明确价值；只是不能越界承担 E 层。

### F6 — “C 一定只是拼接”

**部分成立。**  
没有联合接受关系时是拼接；有共享 Com_Delta/ctx/nonce/version/revoke_root/R_new 与单一 VerifyJoint 时是架构级候选，但仍未验证。

### F7 — “ZKM-NF 已可部署”

**证伪成立。**  
所有 non-financial profiles 仍 `reserved`；`specified` 不授权实现或部署。

### F8 — “SCITT Receipt 证明生产变更发生”

**证伪成立。**  
SCITT 证明注册与包含，不证明 Statement 内容真实。

### F9 — “ADR-0030 已证明并发安全”

**证伪成立。**  
设计与内存实现有原子 consume，但未发现真正并发测试，也未在所查源码中发现生产 durable backend。

### F10 — “本阶段已经能宣布论文或实现方向”

**证伪成立。**  
缺失证据包括 proof 成本、联合证明实现、状态观察设计、真实并发与恢复实验。

---

## 3. 决策矩阵

| 决策 | 是否采用 | 理由 |
|---|---|---|
| `A_SUFFICIENT` | **条件采用** | 当审计者信任网关视图且 \(p/r/o\) 无强隐藏需求时，A 足够，应停止。 |
| `B_ADVANTAGE` | **不采用为总决策** | B 仅在关系隐私层有优势，不覆盖 ST/E。 |
| `C_CANDIDATE_TRADEOFF` | **采用（主决策）** | 在外部审计者不信任视图且需隐藏 \(p/r/o\) 时，C 有明确优势假设。 |
| `PIVOT` | 不采用 | 固定场景本身合适，不需要换题。 |
| `NO_GO` | 不采用 | 不能把所有现有机制加总后说无空间；但要明确空间是条件性架构取舍。 |

---

## 4. 最终决策

```text
PRIMARY_DECISION = C_CANDIDATE_TRADEOFF
CONDITIONAL_DECISION = A_SUFFICIENT under A1-A5
B_RELATION_LAYER_ADVANTAGE = YES under B1-B5
EVIDENCE_STATUS = REQUIRES_MORE_EVIDENCE
PAPER_GO = NO
IMPLEMENTATION_GO = NO
```

### 4.1 决策含义

本阶段没有发现一个无条件优于 A 的密码学方案。  
但在固定高影响权限变更场景中，如果外部审计者必须独立验证隐藏关系与状态一致性，A 单独不足，B 单独不足，C 提供了一个清晰的架构取舍：

```text
运行时 A：执行边界与审批消费
密码学 B：隐藏关系与陌生人验证
状态/执行证据：生产 IAM 生效观察
共同接受关系：防拼接
```

该取舍尚未实现、尚未测量、尚未形式化证明，因此不能进入论文或实现阶段。

---

## 5. 停止条件

本阶段完成后停止，不自动开始下一阶段。若未来独立批准后续阶段，必须先完成：

1. 明确 A1–A5 与 B1–B5 中哪一组条件真实成立；
2. 写出单一 VerifyJoint 的公开输入、witness 与共享承诺；
3. 明确状态根来源、Apply 语义、撤销新鲜度和并发串行化；
4. 明确 E 层观察点与密钥约束；
5. 设计 A/B/C 同条件测量；
6. 重新做 PAPER_GO / IMPLEMENTATION_GO 判断。

在这些完成前，C 只保留为 `C_CANDIDATE_TRADEOFF`，不是项目立项。
