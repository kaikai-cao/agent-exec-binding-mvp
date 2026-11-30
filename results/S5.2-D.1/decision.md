# S5.2-D.1 — 最终判断

**允许判断**：GO / HOLD / NO-GO  
**总体判断**：**HOLD**  
**系统路线**：`CONDITIONAL_GO_TO_SPEC_TEST`  
**密码学路线**：`HOLD`  
**PAPER_GO**：**NO**  
**IMPLEMENTATION_GO**：**NO**

---

## 1. 六个研究问题逐项回答

### Q1 — B 是否能通过持久化记录解决响应恢复？

**YES，前提是强化 B。**

draft-09 的 fingerprint 是 `MAY compute`，响应重试只要求“consistent with the request being completed”，并不要求原样返回第一次响应全部头部。  
本阶段 B 已定义为强制持久化：

```text
Key + 请求指纹 + 原事务标识 + 处理结果
```

同 Key 同请求重试返回原事务结果；同 Key 异请求拒绝；不同 Key 分别处理。因此 B 能解决响应丢失恢复，但不是所有 SCIM Provider 的现有默认行为。

证据：draft-09 §2.4/§2.6/§2.7 `FULL TEXT`；方案定义 `INFERRED`。

---

### Q2 — B 是否能让不信任本地 Journal 的第三方验证审批与执行的对应关系？

**NO / PARTIAL。**

B 的 Provider 内部映射可以支持运维查询和重试恢复，但签名 SET 未携带 `request_ref/request_digest`。外部审计者若不能查询并信任 Provider 映射接口，仍无法从事件本身判断它属于哪个审批。

证据：`INFERRED`。

---

### Q3 — C 相比 B 是否增加了独立可验证的安全性质？

**YES，在非隐私模型中增加 P1/P2；P3 仍部分依赖 replay ledger。**

C 把 `request_ref` 与 `request_digest` 放入 Provider 签名事件，使审计者无需 Gateway Journal 即可验证：

```text
E.request_ref == Approval.request_ref
E.request_digest == Approval.request_digest
```

因此两份内容相同但 \(k_1\neq k_2\) 的审批不会互相串用。  
这不是“更多 ZK”，而是把请求实例归属变成 Provider 签名事实。

证据：`INFERRED`；RFC 8417/9967 字段语义 `FULL TEXT`。

---

### Q4 — C 的 `request_ref` 是否只是工程字段扩展？

**字段本身是工程扩展；作为 Provider 签名事实后，构成独立验证证据，但不是 ZKP 创新。**

- 若 `request_ref` 只在 Gateway Journal 中，是工程字段；
- 若只作为未签名 HTTP header，是工程字段；
- 若进入 Provider 签名 SET 并绑定 digest/outcome，则改变验证者信任边界，提供新的安全性质；
- 这仍不是新密码学原语，不能包装成 ZKP 论文贡献。

---

### Q5 — 能否用已有 ZK JWT 方案完成 P4？

**PLAUSIBLE，但不能现成直接完成，且增量价值未证明。**

Crescent 等方案支持 JWT/mDL possession proof、选择性披露和不可链接展示，原则上可证明：

```text
知道一份 Provider 签名事件
∧ request_ref/digest 匹配隐藏审批
∧ 不公开 member_id/group_id
```

但需解决：

- SET 嵌套 claim 结构；
- 签名算法与成本；
- replay ledger/nullifier；
- 不能证明状态真实变化。

证据：Crescent README `IMPLEMENTATION`；报告 `ABSTRACT/DRAFT`；本阶段无实现/测量。

---

### Q6 — 如果需要前后状态证明，Provider 必须额外输出哪些信息？

至少需要：

```text
state_before_commitment
state_after_commitment
delta_commitment
对应成员/集合的 opening 或包含证明
Apply(PatchOp, B_before, B_after) 的可验证关系
```

可选的 `old_version/new_version` 只能辅助定位，不能替代承诺。`prov:patch:full` 的 PATCH 命令与结果 ETag 都不是前后状态承诺。

证据：RFC 9967 §2.2/§2.4.2、RFC 7644 §3.5.2 `FULL TEXT`。

---

## 2. 最终状态判断

```text
INSTANCE_BINDING_GAP = PLAUSIBLE
PROVIDER_EXTENSION_VALUE = TESTABLE
ZK_INCREMENTAL_VALUE = UNPROVEN
PAPER_GO = NO
IMPLEMENTATION_GO = NO
FINAL = HOLD
```

### 2.1 为什么不是 GO

- C 的非隐私版有明确工程—安全增量，但尚未实现、尚未测试；
- P4 只证明技术上可表达，没有成本或可行性测量；
- 状态关系证明是另一个范围，未纳入本阶段；
- 不能提前进入电路设计或论文写作。

### 2.2 为什么不是 NO-GO

- B 无法满足外部审计者的独立验证需求；
- C 的签名 request_ref/digest 确实改变了信任边界；
- P1/P2 已可形式化，六条攻击中 T1/T3/T4 明确可由 C 阻断；
- 因此不能把方向整体否定。

---

## 3. 路线判断

| 路线 | 判断 | 下一步条件 |
|---|---|---|
| 系统路线：Provider 事件与审批实例抗重放绑定 | `CONDITIONAL_GO_TO_SPEC_TEST` | 先把最小 Provider 扩展规范做成可测协议，明确 replay ledger 与 NO_CHANGE 语义。 |
| 密码学路线：隐藏成员/Group 身份下的独立验证 | `HOLD` | 先证明现有 ZK JWT/凭证方案不能以同等成本完成 P1–P4；再决定是否进入电路。 |
| 前后状态证明 | `SEPARATE_ENHANCEMENT` | 不并入 P1–P3；需单独定义承诺和 Apply 证明。 |

---

## 4. 停止点

本阶段完成后停止。不得自动进入：

- Halo2/Groth16 电路；
- Provider 实现；
- 论文写作；
- 通用 IAM 状态证明系统。

若后续独立批准下一阶段，必须先完成：

1. Provider 扩展字段的威胁模型与协议测试计划；
2. replay ledger 的部署形态；
3. ZK JWT 候选方案的成本对照；
4. 明确 A/B/C 在同条件下的攻击检出率与延迟测量；
5. 单独决定是否纳入状态关系证明。

在此之前保持：

```text
FINAL = HOLD
PAPER_GO = NO
IMPLEMENTATION_GO = NO
```
