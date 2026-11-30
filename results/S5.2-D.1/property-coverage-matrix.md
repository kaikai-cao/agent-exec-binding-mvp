# S5.2-D.1 — A/B/C 性质覆盖矩阵

**判定值**：`YES / PARTIAL / NO / UNKNOWN`  
**重要维度**：证据能否脱离发起请求的 Gateway 与本地 Journal，被独立审计者验证。

---

## 1. 主矩阵

| 性质 / 能力 | A：RFC 9967 + PoE Journal | B：A + Provider 持久化 Idempotency-Key | C：B + 签名 SET 中 request_ref/digest | 证据等级 |
|---|---|---|---|---|
| P1 Approval Instance Binding | PARTIAL：Journal 可本地映射，但外部无法独立验证 | PARTIAL：Provider 内部映射可区分 k，但外部需信任查询接口 | YES（非隐私版）：签名事件显式绑定 k，审计者独立比较 | `INFERRED`；RFC 8417/9967 `FULL TEXT` |
| P2 Request Integrity | PARTIAL：事件 data 可显示 PATCH 命令，但不绑定审批请求摘要 | PARTIAL / YES（Provider 内部）：强制 fingerprint 后同 Key 异 Body 被拒；外部仍不可独立验证 | YES（非隐私版）：request_digest 覆盖完整 Canon(Q) 并被 Provider 签名 | `INFERRED`；Idempotency draft-09 §2.4 `FULL TEXT` |
| P3 Replay Resistance | PARTIAL：jti/txn 可发现重复 SET，但不足以绑定审批实例 | PARTIAL：Provider 映射支持同 Key 重试与冲突处理；外部不可验证 | PARTIAL / YES：跨不同审批可拒；对同一验证者多次提交仍需 replay ledger/nullifier | `INFERRED`；RFC 8417 `FULL TEXT` |
| P4 Privacy-Preserving Verification | NO：Journal 和 SET sub_id 通常暴露成员/Group | NO：同 A，且 Provider 映射仍是明文 | PARTIAL：字段签名后可作为 ZK JWT 类证明的输入；本阶段未实现 | `UNKNOWN / INFERRED` |
| 响应丢失恢复 | PARTIAL：Set-Txn/txn 可轮询完成事件；依赖事件可得 | YES（强化基线）：同 Key 重试返回原事务结果 | YES：继承 B | RFC 9967 `FULL TEXT`；draft-09 `FULL TEXT` |
| 同 Key 异 PATCH Body | UNKNOWN：A 未定义 | YES（强化基线）：422；若 fingerprint 未启用会错误当重复 | YES：继承 B，再检查 digest 不匹配 | draft-09 §2.2/2.4/2.7 `FULL TEXT` |
| 异 Key 同 PATCH Body | PARTIAL：Journal 视为不同审批 | YES：草案明确分别处理 | YES：两个 k 得到两份不同签名事件；第二份可能 outcome=NO_CHANGE | draft-09 §2.4 `FULL TEXT` |
| 脱离 Gateway/Journal 独立验证 | NO | NO / PARTIAL（需信任 Provider 查询） | YES（非隐私版）：只需 Provider VK、Approval、SET | `INFERRED` |
| 证明成员集合真实变化 | NO | NO | NO：除非额外输出前后状态承诺；version 不是 Merkle Root | RFC 9967 §2.2/2.4.2 `FULL TEXT` |
| 区分 APPLIED / NO_CHANGE | NO | NO（HTTP 成功不足） | PARTIAL：需 Provider 扩展 outcome 且可信计算 | RFC 7644 §3.5.2.1/2 `FULL TEXT` |
| 部署成本 | 低：沿用现有 Journal/SET | 中：Provider 需持久化映射与冲突处理 | 中高：Provider 需签名扩展字段，审计者需验证 | `INFERRED` |
| 成熟度 | SPECIFIED / 内部实现未知 | 强化实现基线，非标准默认行为 | 草案级扩展，无实现、无 benchmark | `UNKNOWN` |

---

## 2. 证据独立性是分界线

A 与 B 都可能在实际工程中“看起来能关联”，但审计者要信任：

```text
Gateway Journal 的 approval↔event 映射
或 Provider 持久化映射查询接口
```

C 的区别不是增加了一个随机字段，而是让 Provider 把客户端请求实例 \(k\) 与请求承诺 \(d\) 放进自己签名的 SET。验证者因此可以把“请求实例归属”作为 Provider 签名事实验证，而不是从本地 Journal 推断。

---

## 3. 字段语义不能混用

| 字段 | 代表 | 能替代什么 | 不能替代什么 |
|---|---|---|---|
| `jti` | 单个 SET token | 检测同一 token 重复接收 | 不能代表 Provider 事务或客户端请求实例 |
| `txn` | Provider 事务 | 关联异步请求完成与同一事务的多个 SET | 不能证明这是哪个审批请求实例 |
| `request_ref` / Idempotency-Key | 客户端请求实例 | 绑定审批实例与重试 | 不能证明状态真实变化 |
| `request_digest` | 请求语义承诺 | 绑定完整请求内容 | 不能证明 Provider 真的按该内容执行 |
| `version` | 结果资源 ETag | 指示结果版本 | 不是前后状态 Merkle Root |

证据：RFC 8417 §2.2；RFC 9967 §2.2/§2.4.2/§3；RFC 7644 §3.7/§3.5.2。

---

## 4. 关键判定

```text
B 可解决响应恢复：YES，前提是强化实现。
B 可让不信任 Journal 的第三方验证审批—执行对应：NO / PARTIAL。
C 相对 B 增加独立可验证性质：YES，P1/P2 在非隐私模型中成立。
C 的 request_ref 是否只是工程字段：字段本身是工程扩展；其价值是作为 Provider 签名事实，构成可独立验证的归属证据，不是 ZKP 创新。
P4 能否由 ZK JWT 完成：PLAUSIBLE，但本阶段未实现、未测量，且仍需状态语义扩展。
状态前后关系证明：需要 Provider 认证前后状态承诺；ETag/version 不足。
```

---

## 5. 方案排序

- **响应恢复与重复处理控制**：B 足够；C 不提供必要增量。
- **独立审计的请求实例归属**：C 是首个具备非隐私版 P1/P2 的方案。
- **隐藏身份的独立审计**：需要 C + ZK JWT 类证明；当前仅 `UNPROVEN`。
- **真实状态变化证明**：A/B/C 都不够；需要独立状态语义扩展。

---

## 6. 停止条件对照

| 条件 | 是否触发 | 说明 |
|---|---|---|
| B 在明确信任模型下已满足所有目标 | NO | B 不满足脱离 Journal/Provider 查询的独立验证，也不满足 P4。 |
| C 只有工程证据关联价值，无新隐私或安全性质 | PARTIAL | 非隐私版 C 有新的独立验证性质；隐私版 ZKP 增量仍未证明。 |

因此阶段判断是 `HOLD`：系统路线可继续形式化验证，密码学路线不得提前宣称创新。
