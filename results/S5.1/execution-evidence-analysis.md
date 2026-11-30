# S5.1 — 执行证据分析

**核心问题**：外部审计者凭什么相信生产权限控制面已经应用 \(\Delta\)？  
**核心分离**：

\[
ApprovalConsumed \neq StateUpdated \neq EffectivePermission
\]

---

## 1. 执行证据的四种层级

| 层级 | 证据 | 能证明 | 不能证明 |
|---|---|---|---|
| L0 声明 | Agent/tool 说“已执行” | 存在一个声明 | 副作用真实发生 |
| L1 回执 | 合法密钥签名的 receipt | 某密钥签过某些字节 | 字节描述的业务事实为真 |
| L2 日志 | append-only log / SCITT Receipt | 声明已注册、包含、日志一致 | 声明内容为真，外部副作用发生 |
| L3 状态观察 | 生产 IAM 状态根/查询结果/受约束后端观察 | 在某个观察点看到状态已变化 | 未来不会被绕过；观察点永远诚实 |
| L4 语义生效 | 策略求值/权限检查实际使用新状态 | 变更在权限决策路径中生效 | 无未来篡改、无所有旁路永久排除 |

本阶段不把 L1/L2 写成 L3/L4。

证据等级：层级定义为 `INFERRED`；SCITT、B.1.1、CVA、ZKM-NF 为 `FULL TEXT` 或 `IMPLEMENTATION`。

---

## 2. 后端返回成功为何不足

后端“success”可能表示：

- 请求已受理；
- 幂等键已记录；
- 状态已写入但缓存未刷新；
- 状态写入后回滚；
- 另一节点未同步；
- 签名服务成功但 IAM 更新失败；
- 回执由持有合法密钥的恶意适配器伪造。

B.1.1 E2.2 给出直接实验证据：合法密钥签出自洽虚假回执，100/100 落入 C 类，网关 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0。该结果是测试夹具下的 T1 压力测试，不是生产漏洞，但足以否定“回执有效 ⇒ 执行真实”。

证据等级：`IMPLEMENTATION`。

---

## 3. RFC 9943 SCITT 的正确边界

SCITT 可提供：

- Signed Statement 的透明登记；
- Receipt 作为 VDS 属性的签名证明；
- inclusion proof；
- 离线验证；
- append-only、non-equivocation、replayability；
- 审计者复现注册检查和查看 Transparent Statements。

SCITT 不提供：

- Statement 内容为真的证明；
- 外部生产副作用发生证明；
- 对未登记 Statement 的发现保证；
- 对 Issuer 恶意或错误的防护，只能问责。

关键原文：

- §9.2：`Issuers can make false Statements either intentionally or unintentionally; registering a Statement only proves it was produced by an Issuer.`
- §7.1：RP 必须信任至少一个 Receipt Issuer 的 verification key/certificate 及关联身份。
- §5.1.3：VDS 必须具备 append-only、non-equivocation、replayability。

证据等级：`FULL TEXT`。

**结论**：SCITT 适合作为 C 的“日志与包含性证据”，不是 E 层本身。

---

## 4. TEE / 远程证明的边界

TEE/RA 可以证明：

- 某代码在某平台/TCB 中运行；
- quote/attestation 与 measurement 绑定；
- 某些输入/输出在 enclave 内处理。

不能自动证明：

- 应用级语义正确；
- \(\Delta\) 与真实 IAM 状态绑定；
- 后端没有被旁路；
- 时钟和 freshness 必然在可信边界内。

本阶段只记录边界，不设计新 TEE 机制。证据承接 PIVOT-1.1 P11c（`FULL TEXT`）。

---

## 5. 执行观察点的最低要求

若某方案声称覆盖 E，至少必须回答：

1. **观察点是谁**：IAM 内核、策略引擎、工具网关、TEE、数据库，还是日志服务？
2. **观察点看到什么**：请求字节、状态写入、策略求值结果，还是仅回执？
3. **密钥约束**：签名密钥是否绑定 measurement/code/profile，而非任何调用者持有？
4. **上下文绑定**：receipt 是否绑定 Com(\(\Delta\))、nonce、policy_v、chain_v、R_new、ctx_hash？
5. **前置还是后置**：是执行前阻断，还是执行后检测？
6. **并发原子性**：consume、state update、effect dispatch 是否在同一事务/幂等边界？
7. **恢复语义**：响应丢失后如何判断真实状态？
8. **旁路覆盖**：是否有直接 socket、缓存策略、旁路管理员路径？

证据等级：`INFERRED`；B.1.1、ZKM-NF、SCITT 支持边界。

---

## 6. 八类攻击的 E 层判定

| 场景 | 只用回执 | 只用 SCITT | 只用 ZKP | 需要什么 |
|---|---|---|---|---|
| 重放 | 若 nonce 绑定则可发现 | 可审计重复声明但需策略 | proof nonce 可防证明重放 | 原子消费 + nonce |
| 并发 | 不能保证 | 日志可排序但不一定业务原子 | 不能保证 | 服务端事务/CAS |
| TOCTOU | 若执行前重校可部分 | 可记录但不一定阻断 | 绑定版本可部分 | 执行点重校 + 原子写入 |
| 撤销 | 旧回执仍有效 | 旧声明仍在日志 | 旧 proof 仍有效 | 执行时 fresh revoke_root |
| 回滚 | 旧回执仍有效 | 日志一致可发现 | 状态根可绑定但根来源外部 | append-only 状态观察 |
| 分叉 | 两个回执都合法 | SCITT non-equivocation 限于同一 TS/VDS | 可证明两个关系都成立 | 多 TS/共识/审计比较 |
| 故障恢复 | success 丢失难判断 | 查日志可辅助 | 不说明 effect | 幂等键 + 状态查询 |
| 虚假回执 | 不能发现 | 只证明声明登记 | 不能发现 | 独立状态观察 + 密钥约束 |

---

## 7. 结论

```text
RECEIPT_VALID                ⇏ EFFECTIVE_PERMISSION
SCITT_RECEIPT_VALID          ⇏ STATEMENT_TRUE
ZKP_VERIFY_OK                ⇏ PRODUCTION_STATE_UPDATED
BACKEND_SUCCESS              ⇏ EFFECTIVE_PERMISSION
```

在高影响权限变更场景中，E 层必须有独立观察点。A 的执行网关可以提供运营级控制，B 的证明可以提供隐藏关系证据，C 只有在二者共享绑定且执行证据独立时才可能有优势。任何方案都不能用 proof 或日志替代生产状态观察。
