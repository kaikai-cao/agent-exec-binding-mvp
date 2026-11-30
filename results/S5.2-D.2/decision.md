# S5.2-D.2 — 最终决策

**阶段性质**：只读研究审查与协议规范补全。  
**总判断**：D.2 的非隐私协议规范已闭合，但不进入实现、部署或论文写作。

---

## 1. 用户指定验收字段

```text
APPROVAL_AUTHENTICITY = DEFINED
REQUEST_INSTANCE_BINDING = DEFINED
REPLAY_SCOPE = DEFINED
PROVIDER_CRASH_RECOVERY = DEFINED
IF_MATCH_SEMANTICS = DEFINED
OUTCOME_SEMANTICS = DEFINED
REJECTION_EVIDENCE = DEFINED
COMMAND_VS_DESIRED_STATE = COMPARED
SPEC_CLOSURE = PASS
```

说明：

- `DEFINED` 表示规范对象、字段、验证条件和失败语义已写清；
- 不表示已实现、已部署、已测量或通过安全证明；
- `SPEC_CLOSURE = PASS` 只覆盖本阶段指定的八个规范边界；
- 隐私版本与 ZK 增量价值仍未闭合。

---

## 2. 路线决策

```text
FINAL = SPEC_CLOSURE_PASS
SYSTEM_ROUTE = CONDITIONAL_GO_TO_PROTOCOL_TEST
CRYPTO_ROUTE = HOLD
PAPER_GO = NO
IMPLEMENTATION_GO = NO
PRODUCTION_GO = NO
```

---

## 3. 为什么是 PASS

1. 审批真实性已定义 `VerifyApproval(A, ctx, t_now)` 的字段、签名、权限、新鲜度、撤销和版本条件；
2. 请求实例绑定已区分 `approval_nonce`、`request_ref` 和 `Idempotency-Key`；
3. Replay 已按 Provider request ledger、Event Inbox、Approval consumption ledger、Auditor verification state 四类职责拆分；
4. Provider 崩溃恢复已定义本地事务、RequestRecord、Outbox 和重试终态；
5. If-Match 已选强比较、条件为假返回 CONFLICT/412、禁止 2xx 歧义；
6. Outcome 已定义 `APPLIED`、`NO_CHANGE`、`CONFLICT`、`REJECTED`；
7. REJECTED 证据已比较 R0–R5，并选择 R2 作为最小规范；
8. 命令语义与目标状态语义已比较，方案 D 已纳入且明确不能替代 C。

---

## 4. 仍然不成立的内容

本阶段不得声称：

```text
APPROVAL 已实现
PROVIDER 扩展已实现
OUTBOX 已做故障注入测试
跨 Provider 原子提交成立
exactly-once delivery 成立
Provider 签名事件等同真实执行
NO_CHANGE 等同 APPLIED
目标状态满足等同审批实例绑定
P4 隐私验证已证明
ZK 有已测量增量价值
论文贡献成立
```

---

## 5. 与 D.1 的关系

D.1 的结论是：

```text
FINAL = HOLD
SYSTEM_ROUTE = CONDITIONAL_GO_TO_SPEC_TEST
```

D.2 完成了 D.1 要求的规范测试前置条件，因此：

```text
D.1 的 HOLD 不再由“规范缺口”支撑
但系统路线仍只是 CONDITIONAL_GO_TO_PROTOCOL_TEST
```

后续若独立授权协议测试，必须至少测试：

1. 同 request_ref 同 digest 重试；
2. 同 request_ref 异 digest 冲突；
3. 提交后响应丢失恢复；
4. Outbox 重复投递；
5. 陈旧 If-Match；
6. NO_CHANGE 与 APPLIED 的签名语义；
7. REJECTED Decision Evidence；
8. A1/A2 实例串用攻击。

---

## 6. 停止点

本阶段完成后停止。不得自动进入：

- Provider 实现；
- Outbox/Event Inbox 代码；
- Halo2/Groth16 电路；
- 论文写作；
- 生产部署；
- 通用 IAM 状态证明系统。

维持：

```text
PAPER_GO = NO
IMPLEMENTATION_GO = NO
CRYPTO_ROUTE = HOLD
```
