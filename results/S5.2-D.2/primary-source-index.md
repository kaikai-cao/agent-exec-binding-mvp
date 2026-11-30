# S5.2-D.2 — 原始资料索引

**说明**：本索引只列本阶段实际用于规范闭合的一手资料或内部冻结基线。  
**口径**：`FULL TEXT` 表示已核对正文相关段落；`SUMMARY` 表示仅按摘要或文档页使用；`INTERNAL` 表示仓库内冻结产物。

---

## 1. IETF / RFC

| ID | 资料 | 核对点 | 用途 | 状态 |
|---|---|---|---|---|
| P1 | RFC 9110, HTTP Semantics, §13.1.1 If-Match | If-Match 使用强比较；服务器必须在执行方法前评估；条件为假时不得执行请求方法；412 与 2xx 歧义 | If-Match 语义闭合 | FULL TEXT |
| P2 | RFC 9110, HTTP Semantics, §15.5.13 412 Precondition Failed | 条件请求失败的响应语义 | CONFLICT/412 规范选择 | FULL TEXT |
| P3 | RFC 9967, SCIM System for Cross-domain Identity Management Event Extension | SET 表达已发生的状态变化；事件接收者决定本地后续动作；`jti`/`txn`/`version` 语义 | State-change SET 与 Decision Evidence 区分 | FULL TEXT（承接 D.1） |
| P4 | RFC 7644, SCIM 2.0 Protocol | PATCH 操作、ETag/version 与资源状态语义；已存在成员添加/不存在成员删除可能导致无状态变化 | NO_CHANGE 与 APPLIED 区分 | FULL TEXT（承接 D.1） |
| P5 | RFC 8417, SCIM 2.0 Event Extension | SET token 与事件标识语境 | jti 与 Event Inbox 去重 | FULL TEXT（承接 D.1） |
| P6 | draft-ietf-httpapi-idempotency-key-header-09 | Idempotency-Key 的请求重试/重复处理语义；fingerprint 非强制；不表达审批事实 | request_ref 与 Idempotency-Key 边界 | FULL TEXT（承接 D.1） |
| P7 | RFC 7519, JSON Web Token | `jti` 作为 JWT ID 的一般语义 | token instance 命名边界 | FULL TEXT（承接既有材料） |
| P8 | RFC 9943, SCITT | 透明日志/包含证明的能力边界 | R4 方案排除理由 | FULL TEXT（承接 S5.1） |

---

## 2. 系统与工程资料

| ID | 资料 | 核对点 | 用途 | 状态 |
|---|---|---|---|---|
| P9 | Microsoft Azure Architecture Center, Transactional Outbox pattern | 业务数据与消息在同一本地数据库事务写入；至少一次投递；消费者需幂等；不是分布式事务 | Provider 本地事务与 Outbox 规范 | FULL TEXT |
| P10 | OAuth Transaction Tokens draft | 请求/事务令牌的实例绑定语境 | request_ref 与 txn 区分 | FULL TEXT（承接 S5.1） |
| P11 | Microsoft ADR-0030 | 高影响动作审批与状态变化分离 | D.2 与 S5.1 衔接 | FULL TEXT（承接 S5.1） |
| P12 | AIMS-01 draft | 高影响 Agent 权限变更中的授权与状态语义 | D.2 与 S5.1 衔接 | FULL TEXT（承接 S5.1） |

---

## 3. 仓库内部基线

| ID | 资料 | 用途 | 状态 |
|---|---|---|---|
| I1 | `reports/S5.2-D.1-formalize-approval-effect-instance-binding.md` | D.1 固定场景、P1–P4、六条攻击与 A/B/C 基线 | INTERNAL |
| I2 | `results/S5.2-D.1/decision.md` | D.1 的 HOLD 与 CONDITIONAL_GO_TO_SPEC_TEST | INTERNAL |
| I3 | `results/S5.2-D.1/provider-extension-draft.md` | D.2 扩展的字段起点 | INTERNAL |
| I4 | `results/B1.1/e2-metrics.md` | 执行证据不可信边界；不把签名回执等同真实执行 | INTERNAL |
| I5 | `results/S5.1/guarantee-decomposition-D-A-ST-E.md` | D/A/ST/E 分层，禁止推出真实执行 | INTERNAL |

---

## 4. 未作为强结论依据的资料

- 厂商博客、二手解读、新闻稿：仅用于定位资料，不作为规范依据；
- 闭源或不可全文获取的论文摘要：标 `SUMMARY`，不支持强结论；
- 任何声称 exactly-once 的系统宣传：不进入本阶段规范，除非给出协议级证明。

---

## 5. 本阶段结论与资料边界

```text
PRIMARY_SOURCE_COVERAGE = SUFFICIENT_FOR_SPEC_CLOSURE
PROVIDER_IMPLEMENTATION_EVIDENCE = ABSENT
FAULT_INJECTION_EVIDENCE = ABSENT
PRIVACY_PROOF_EVIDENCE = ABSENT
PERFORMANCE_MEASUREMENT = ABSENT
```
