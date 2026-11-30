# S5.2-D.1 — 状态语义与额外输出需求

**核心问题**：`request_ref/request_digest` 能绑定请求实例，但不能证明成员集合发生了哪一种变化。

---

## 1. RFC 9967 事件实际携带什么

RFC 9967 §2.4.2：

- `prov:patch:full` 的 `data` 是 Provider 处理的 SCIM PATCH 命令；
- `version` 是结果资源 ETag；
- 没有定义前后成员集合快照；
- 没有定义 `request_ref` 或 `request_digest`。

因此：

```text
prov:patch:full ≠ 前后状态快照
version/ETag   ≠ Merkle Root
PATCH command  ≠ 状态变化结果证明
```

证据等级：`FULL TEXT`。

---

## 2. RFC 7644 NO_OP 语义

RFC 7644 §3.5.2.1：添加已存在成员时，可不改变资源并返回成功。  
RFC 7644 §3.5.2.2：删除不存在成员时，可不改变资源并返回成功。

所以 HTTP 成功不等于 `APPLIED`。Provider 必须显式计算：

```text
B_before = 成员集合变更前
B_after  = 成员集合变更后

APPLIED   ⇔ 请求接受 ∧ B_after ≠ B_before ∧ 目标成员在 B_after 中
NO_CHANGE ⇔ 请求接受 ∧ B_after = B_before
REJECTED  ⇔ 请求未接受
```

证据等级：`FULL TEXT`。

---

## 3. 与 P1–P3 的分离

| 目标 | P1–P3 是否覆盖 | 原因 |
|---|---|---|
| 事件属于哪个审批 | YES（C 非隐私版） | `request_ref` 绑定实例。 |
| 请求内容是否被替换 | YES（C 非隐私版） | `request_digest` 绑定完整 Canon(Q)。 |
| SET/txn/request_ref 是否重用 | PARTIAL | 需 replay ledger。 |
| 成员集合是否实际变化 | NO | 需要 `outcome` 或状态承诺。 |
| 前后成员集合关系 | NO | 需要前后状态承诺/delta 证明。 |

---

## 4. Provider 若要做状态增强，必须输出什么

### 4.1 最小 outcome 扩展

```text
outcome ∈ {APPLIED, NO_CHANGE, REJECTED}
```

这只能证明 Provider 声明的结果语义，不足以让不信 Provider 的审计者独立验证状态变化。

### 4.2 更强状态承诺

若要从“Provider 声明”升级为“可验证状态关系”，至少需要：

```text
state_before_commitment = Commit(B_before)
state_after_commitment  = Commit(B_after)
delta_commitment        = Commit(APPLIED_DELTA)
membership/opening      = 对应成员在承诺中的包含证明
```

并证明：

\[
B_{after}=Apply(B_{before}, PatchOp)
\]

例如：

\[
VerifyStateDelta =
  VerifyOpening(B_{before}, m_{old})
  ∧ VerifyOpening(B_{after}, m_{new})
  ∧ VerifyApply(PatchOp, B_{before}, B_{after})
\]

这不是 ETag 比较。

---

## 5. 为什么本阶段不纳入主目标

纳入前后状态证明会引入：

- 成员集合承诺结构；
- Provider 状态根生成与签名；
- opening witness 生成；
- 旧/新状态根新鲜度；
- 回滚与分叉检测；
- 承诺低熵字段 blinding；
- 证明电路与成本测量。

这会把研究范围扩展为通用 IAM 状态证明系统，与用户要求收敛 P1–P3 的方向冲突。

---

## 6. 结论

```text
STATE_OUTCOME_EXTENSION = REQUIRED for distinguishing NO_CHANGE
STATE_RELATION_PROOF    = INDEPENDENT ENHANCEMENT, NOT IN P1-P3
ETAG_IS_STATE_COMMITMENT = NO
PATCH_FULL_IS_SNAPSHOT   = NO
```

若未来进入密码学路线，必须单独定义状态承诺、Apply 关系与 witness，不得把 `version` 包装成 Merkle Root。
